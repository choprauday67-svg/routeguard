"""The runner against a tiny app whose behaviour each test chooses."""

import asyncio

import pytest
from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import RedirectResponse, StreamingResponse
from helpers import make_policy

from routeguard.dbstate import DatabaseUnreadable
from routeguard.discovery import discover_routes
from routeguard.errors import RouteGuardError
from routeguard.hooks import Hooks
from routeguard.oracle import Outcome
from routeguard.planner import make_plan
from routeguard.runner import started

PASS, INCONCLUSIVE = Outcome.PASS, Outcome.INCONCLUSIVE


class FakeDatabase:
    """One table, whose content is whatever `rows` holds."""

    def __init__(self):
        self.rows: list = []
        self.broken = False

    async def find_tables(self):
        pass

    async def fingerprint(self):
        if self.broken:
            raise DatabaseUnreadable("reading it failed")
        return {"notes": repr(self.rows)}


class Site:
    """An app with a `/me` route, plus hooks for it. The login is simply the user's name in a header."""

    def __init__(self):
        self.app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
        self.dead: set[str] = set()  # names the app no longer accepts
        self.resets = 0
        self.database = FakeDatabase()
        self.hooks = Hooks(login=lambda user: {"X-User": user.name}, reset=self.reset)
        self.app.get("/me")(self.me)

    def reset(self):
        self.resets += 1

    def user(self, name: str | None) -> str:
        if name is None or name in self.dead:
            raise HTTPException(401)
        return name

    def me(self, x_user: str | None = Header(None)):
        return self.user(x_user)

    def scan(self, rules: dict, seconds: float = 5, **policy) -> dict[str, tuple[Outcome, str]]:
        """Outcomes by role, for the routes in `rules`."""
        made = make_policy(rules, **policy)
        routes = [route for route in discover_routes(self.app) if route.key in rules]
        assert len(routes) == len(rules)
        cases = make_plan(routes, made)

        async def go():
            async with started(self.app, self.hooks, made, self.database, seconds) as runner:
                return await runner.run(cases), runner.not_applicable

        results, self.not_applicable = asyncio.run(go())
        return {self.label(result.case): (result.outcome, result.detail) for result in results}

    @staticmethod
    def label(case) -> str:
        """The two owners of a list have the same role, so use their names there."""
        return case.user.name if case.rule.list_of and case.user else case.who


@pytest.fixture
def site():
    return Site()


def outcomes(results) -> dict[str, Outcome]:
    return {who: outcome for who, (outcome, _) in results.items()}


CLERK_ONLY = {"GET /x": {"allow": {"clerk": "any"}}}


def test_a_correct_route_passes(site):
    @site.app.get("/x")
    def x(x_user: str | None = Header(None)):
        if site.user(x_user) != "clerk":
            raise HTTPException(403)

    assert set(outcomes(site.scan(CLERK_ONLY)).values()) == {PASS}


def test_an_open_route_is_a_finding_for_everyone_who_is_denied(site):
    site.app.get("/x")(lambda: "secret")
    assert outcomes(site.scan(CLERK_ONLY)) == {
        "clerk": PASS,
        "admin": Outcome.ACCESS_ALLOWED,
        "buyer": Outcome.ACCESS_ALLOWED,
        "logged out": Outcome.ACCESS_ALLOWED,
    }
    assert site.resets == 4  # once at the start, and after each request that should have been refused


def test_a_blocked_allowed_user_is_a_finding_and_proves_nothing_about_the_others(site):
    @site.app.get("/x")
    def x():
        raise HTTPException(403)

    results = site.scan(CLERK_ONLY)
    assert outcomes(results) == {
        "clerk": Outcome.OVER_RESTRICTED,
        "admin": INCONCLUSIVE,
        "buyer": INCONCLUSIVE,
        "logged out": INCONCLUSIVE,
    }
    assert "no other allowed user succeeded" in results["admin"][1]


@pytest.mark.parametrize("status", [422, 500])
def test_an_unclear_status_is_never_a_pass(site, status):
    @site.app.get("/x")
    def x(x_user: str | None = Header(None)):
        if x_user != "clerk":
            raise HTTPException(status)

    results = site.scan(CLERK_ONLY)
    assert outcomes(results)["buyer"] is INCONCLUSIVE
    assert f"returned {status}" in results["buyer"][1]


def test_a_crash_in_the_app_is_a_500_and_the_scan_goes_on(site):
    @site.app.get("/x")
    def x(x_user: str | None = Header(None)):
        if x_user == "admin":
            raise RuntimeError("bug")
        if x_user != "clerk":
            raise HTTPException(403)

    results = site.scan(CLERK_ONLY)
    assert "returned 500" in results["admin"][1]
    assert results["buyer"][0] is PASS


def test_404_counts_as_blocked_only_with_a_working_control(site):
    @site.app.get("/x")
    def x(x_user: str | None = Header(None)):
        if x_user != "clerk" or site.broken:
            raise HTTPException(404)

    site.broken = False
    assert set(outcomes(site.scan(CLERK_ONLY)).values()) == {PASS}
    site.broken = True
    assert set(outcomes(site.scan(CLERK_ONLY)).values()) == {INCONCLUSIVE}


def test_a_login_that_never_works_is_inconclusive_even_if_the_app_answers_403(site):
    """Without the check on auth_probe, buyer's 403 would look like a correct refusal."""

    @site.app.get("/x")
    def x(x_user: str | None = Header(None)):
        if x_user != "clerk":
            raise HTTPException(403)

    site.dead = {"buyer_a"}
    results = site.scan(CLERK_ONLY)
    assert results["buyer"] == (INCONCLUSIVE, "the login for buyer_a does not work on GET /me")
    assert results["admin"][0] is PASS


def expiring(site, times: int):
    """`/x` ends the buyer's session the first `times` times. A new login brings it back."""
    left = [times]

    @site.app.get("/x")
    def x(x_user: str | None = Header(None)):
        if x_user == "buyer_a" and left[0]:
            left[0] -= 1
            site.dead.add("buyer_a")
        if site.user(x_user) != "clerk":
            raise HTTPException(403)

    def login(user):
        site.dead.discard(user.name)
        return {"X-User": user.name}

    site.hooks.login = login


def test_an_expired_login_is_renewed_once(site):
    expiring(site, times=1)
    results = site.scan(CLERK_ONLY)
    assert results["buyer"] == (PASS, "returned 403")


def test_a_login_that_expires_again_is_inconclusive(site):
    expiring(site, times=2)
    assert site.scan(CLERK_ONLY)["buyer"] == (INCONCLUSIVE, "the login for buyer_a keeps expiring")


def test_a_real_401_with_a_working_login_counts_as_blocked(site):
    @site.app.get("/x")
    def x(x_user: str | None = Header(None)):
        if x_user != "clerk":
            raise HTTPException(401)

    assert set(outcomes(site.scan(CLERK_ONLY)).values()) == {PASS}


def test_a_redirect_counts_as_blocked_only_to_the_login_page(site):
    @site.app.get("/x")
    def x(x_user: str | None = Header(None)):
        return "ok" if x_user == "clerk" else RedirectResponse("/login?next=/x")

    assert outcomes(site.scan(CLERK_ONLY, login_page="/login"))["logged out"] is PASS
    assert outcomes(site.scan(CLERK_ONLY, login_page="/other"))["logged out"] is INCONCLUSIVE
    assert outcomes(site.scan(CLERK_ONLY))["logged out"] is INCONCLUSIVE


def test_an_endless_response_is_cut_off(site):
    async def forever():
        while True:
            yield b"x"
            await asyncio.sleep(0.01)

    site.app.get("/x")(lambda: StreamingResponse(forever()))
    outcome, detail = site.scan({"GET /x": {"public": True}}, seconds=0.3)["logged out"]
    assert outcome is INCONCLUSIVE and "0.3 seconds" in detail


def test_cookies_do_not_leak_from_one_user_to_the_next(site):
    @site.app.get("/x")
    def x(request: Request, response: Response, x_user: str | None = Header(None)):
        if x_user != "clerk" and "session" not in request.cookies:
            raise HTTPException(403)
        response.set_cookie("session", "clerk")

    assert set(outcomes(site.scan(CLERK_ONLY)).values()) == {PASS}


def test_each_case_gets_a_fresh_object_and_its_values_are_escaped(site):
    made, seen = [], []

    def thing(owner, marker):
        made.append((owner.name, marker))
        return {"thing_id": f"a/b?{len(made)}"}

    @site.app.delete("/x/{thing_id:path}")
    def x(thing_id: str, x_user: str | None = Header(None)):
        seen.append(thing_id)
        if site.user(x_user) != "clerk":
            raise HTTPException(403)

    site.hooks.resources["thing"] = thing
    rule = {"DELETE /x/{thing_id:path}": {"resource": "thing", "allow": {"clerk": "any"}}}
    assert set(outcomes(site.scan(rule)).values()) == {PASS}
    assert seen == ["a/b?1", "a/b?2", "a/b?3", "a/b?4"]
    assert len({marker for _, marker in made}) == 4
    assert {owner for owner, _ in made} == {"clerk"}


def test_a_visitor_sends_the_same_valid_body_as_an_allowed_user(site):
    @site.app.post("/x")
    def x(body: dict[str, str], x_user: str | None = Header(None)):
        if site.user(x_user) != "clerk":
            raise HTTPException(403)

    site.hooks.bodies["thing"] = lambda user: {"from": user.name}
    results = site.scan({"POST /x": {"body": "thing", "allow": {"clerk": "any"}}})
    assert set(outcomes(results).values()) == {PASS}


@pytest.mark.parametrize("returned", [None, {}, {"wrong": 1}])
def test_a_resource_hook_that_returns_the_wrong_thing_is_inconclusive(site, returned):
    site.app.get("/x/{thing_id}")(lambda thing_id: "ok")
    site.hooks.resources["thing"] = lambda owner, marker: returned
    results = site.scan({"GET /x/{thing_id}": {"resource": "thing", "allow": {"clerk": "any"}}})
    assert set(outcomes(results).values()) == {INCONCLUSIVE}
    assert "thing_id" in results["clerk"][1]


def test_a_failing_reset_stops_the_scan(site):
    def fail():
        raise RuntimeError("s3cret")

    site.hooks.reset = fail
    site.app.get("/x")(lambda: "ok")
    with pytest.raises(RouteGuardError) as error:
        site.scan({"GET /x": {"public": True}})
    assert "reset hook failed" in str(error.value) and "s3cret" not in str(error.value)


def test_an_app_that_does_not_start_is_an_error(site):
    async def broken_app(scope, receive, send):
        raise RuntimeError("s3cret")

    with pytest.raises(RouteGuardError, match="failed to start") as error:

        async def go():
            async with started(broken_app, site.hooks, make_policy({}), site.database):
                pass

        asyncio.run(go())
    assert "s3cret" not in str(error.value)


class Notes:
    """Notes with an owner, stored in a dictionary. Clerks can't own any, unless a test says so."""

    def __init__(self, site, owning_roles=("buyer",)):
        self.owning_roles = owning_roles
        self.rows: dict[int, tuple[str, str]] = {}
        self.next_id = 0  # never starts again, so ids are not reused after a reset
        site.hooks.resources["note"] = self.make
        site.hooks.reset = self.rows.clear

    def make(self, owner, marker):
        self.next_id += 1
        self.rows[self.next_id] = (owner.name if owner.role in self.owning_roles else "nobody", marker)
        return {"note_id": self.next_id}


OWN_NOTE = {"GET /notes/{note_id}": {"resource": "note", "allow": {"admin": "any", "buyer": "own"}}}
OWN_LIST = {"GET /notes": {"list_of": "note", "allow": {"admin": "any", "buyer": "own"}}}


def test_a_missing_role_check_is_found_although_an_ownership_check_refuses_first(site):
    notes = Notes(site, owning_roles=("buyer", "clerk"))

    @site.app.get("/notes/{note_id}")
    def read(note_id: int, x_user: str | None = Header(None)):
        if site.user(x_user) not in ("admin", notes.rows[note_id][0]):
            raise HTTPException(404)

    results = outcomes(site.scan(OWN_NOTE))
    assert results.pop("clerk, their own note") is Outcome.ACCESS_ALLOWED
    assert set(results.values()) == {PASS}  # the clerk is also refused someone else's note


def test_a_refusal_that_shows_the_object_is_a_leak(site):
    notes = Notes(site)

    @site.app.get("/notes/{note_id}")
    def read(note_id: int, x_user: str | None = Header(None)):
        user = site.user(x_user)
        owner, text = notes.rows[note_id]
        if user not in ("admin", owner):
            raise HTTPException(403, f"You may not read: {text}")
        return text

    results = site.scan(OWN_NOTE)
    assert outcomes(results) == {
        "admin": PASS,
        "buyer": PASS,
        "buyer, someone else's note": Outcome.DATA_LEAKED,
        "clerk": Outcome.DATA_LEAKED,
        "clerk, their own note": PASS,
        "logged out": PASS,
    }
    assert results["clerk"][1] == "returned 403 with data of buyer_a"


def test_repeating_the_request_is_not_a_leak(site):
    """Some apps use the text itself in the URL, and repeat it in the error."""
    owners = {}

    def make(owner, marker):
        owners[marker] = owner.name if owner.role == "buyer" else "nobody"
        return {"note_id": marker}

    @site.app.get("/notes/{note_id}")
    def read(note_id: str, x_user: str | None = Header(None)):
        if site.user(x_user) not in ("admin", owners[note_id]):
            raise HTTPException(404, f"No note called {note_id}")

    site.hooks.resources["note"] = make
    assert set(outcomes(site.scan(OWN_NOTE)).values()) == {PASS}


def list_app(site, visible):
    """`visible(user, rows)` decides which (owner, text) rows a user gets."""
    notes = Notes(site)

    @site.app.get("/notes")
    def index(x_user: str | None = Header(None)):
        user = site.user(x_user)
        if user == "clerk":
            raise HTTPException(403)
        return visible(user, list(notes.rows.values()))

    return notes


def test_a_filtered_list_passes(site):
    list_app(site, lambda user, rows: [row for row in rows if user in ("admin", row[0])])
    results = outcomes(site.scan(OWN_LIST))
    assert set(results) == {"admin", "buyer_a", "buyer_b", "clerk", "logged out"}
    assert set(results.values()) == {PASS}


def test_an_unfiltered_list_is_a_leak_for_both_owners(site):
    list_app(site, lambda user, rows: rows)
    results = site.scan(OWN_LIST)
    assert results["buyer_a"] == (Outcome.DATA_LEAKED, "returned 200 with data of buyer_b")
    assert results["buyer_b"] == (Outcome.DATA_LEAKED, "returned 200 with data of buyer_a")
    assert results["admin"][0] is PASS


@pytest.mark.parametrize("blind", ["buyer_a", "buyer_b"])
def test_if_either_owner_cannot_see_their_own_object_neither_list_passes(site, blind):
    list_app(site, lambda user, rows: [row for row in rows if user == row[0] and user != blind])
    results = site.scan(OWN_LIST)
    for name in ("buyer_a", "buyer_b"):
        assert results[name][0] is INCONCLUSIVE
        assert f"{blind} can't see their own object" in results[name][1]


def test_a_leak_is_reported_even_if_the_own_object_is_missing(site):
    list_app(site, lambda user, rows: [row for row in rows if user != row[0]])
    assert site.scan(OWN_LIST)["buyer_a"][0] is Outcome.DATA_LEAKED


def test_a_failing_hook_for_a_list_is_inconclusive(site):
    list_app(site, lambda user, rows: rows)

    def fail(owner, marker):
        raise RuntimeError

    site.hooks.resources["note"] = fail
    results = site.scan(OWN_LIST)
    assert (
        results["buyer_a"][0] is INCONCLUSIVE and 'the resource "note" hook failed' in results["buyer_a"][1]
    )


MONTHS = {"GET /notes/{note_id}/months/{month}": {"resource": "note", "allow": {"buyer": "own"}}}


def test_a_mixed_path_with_the_same_value_does_not_apply(site):
    notes = Notes(site)

    @site.app.get("/notes/{note_id}/months/{month}")
    def read(note_id: int, month: str, x_user: str | None = Header(None)):
        if site.user(x_user) != notes.rows[note_id][0]:
            raise HTTPException(403)

    site.hooks.resources["note"] = lambda owner, marker: notes.make(owner, marker) | {"month": "2026-12"}
    results = site.scan(MONTHS)
    assert set(outcomes(results).values()) == {PASS}
    assert [case.swap for case in site.not_applicable] == ["month"]


def clerk_only(site, before_refusing=lambda: None):
    @site.app.get("/x")
    def x(x_user: str | None = Header(None)):
        if x_user != "clerk":
            before_refusing()
            raise HTTPException(403)


def test_a_refusal_that_changed_data_is_a_finding(site):
    clerk_only(site, lambda: site.database.rows.append("saved"))
    results = site.scan(CLERK_ONLY)
    assert results["clerk"][0] is PASS
    assert results["buyer"] == (Outcome.DATA_CHANGED, "returned 403, changed notes")
    assert site.resets == 4  # once at the start, and after each request that changed something


def test_a_crash_or_a_timeout_after_a_change_is_still_a_finding(site):
    @site.app.get("/x")
    async def x(x_user: str | None = Header(None)):
        if x_user == "clerk":
            return
        site.database.rows.append("saved")
        if x_user == "admin":
            raise RuntimeError
        await asyncio.sleep(30)

    results = site.scan(CLERK_ONLY, seconds=0.2)
    assert results["admin"] == (Outcome.DATA_CHANGED, "returned 500, changed notes")
    assert results["buyer"][0] is Outcome.DATA_CHANGED
    assert results["buyer"][1] == "no complete answer within 0.2 seconds, changed notes"


def test_an_allowed_user_may_change_data(site):
    @site.app.get("/x")
    def x(x_user: str | None = Header(None)):
        if x_user != "clerk":
            raise HTTPException(403)
        site.database.rows.append("saved")

    assert set(outcomes(site.scan(CLERK_ONLY)).values()) == {PASS}


def test_writes_by_logins_and_hooks_are_not_blamed_on_the_request(site):
    def login(user):
        site.database.rows.append(f"session of {user.name}")
        return {"X-User": user.name}

    def body(user):
        site.database.rows.append("prepared")
        return {}

    site.hooks.login = login
    site.hooks.bodies["thing"] = body
    clerk_only(site)
    rules = {"GET /x": {"allow": {"clerk": "any"}, "body": "thing"}}
    assert set(outcomes(site.scan(rules)).values()) == {PASS}


def test_a_change_made_while_the_login_was_dead_is_not_forgotten(site):
    """The first request changes data and gets a 401. The second, with a new login, is clean."""
    tokens = iter(range(100))
    site.hooks.login = lambda user: {"X-User": f"{user.name}-{next(tokens)}"}

    @site.app.get("/x")
    def x(x_user: str | None = Header(None)):
        if x_user is None or x_user in site.dead:
            raise HTTPException(401)
        if x_user.startswith("clerk"):
            return
        if x_user.startswith("admin") and not site.dead:
            site.dead.add(x_user)
            site.database.rows.append("saved")
            raise HTTPException(401)
        raise HTTPException(403)

    results = site.scan(CLERK_ONLY)
    assert results["admin"] == (Outcome.DATA_CHANGED, "returned 403, changed notes")
    assert results["buyer"][0] is PASS


def test_an_unreadable_database_is_never_a_pass(site):
    site.database.broken = True
    clerk_only(site)
    results = site.scan(CLERK_ONLY)
    assert results["clerk"][0] is PASS
    assert results["buyer"][0] is INCONCLUSIVE
    assert "the database could not be checked" in results["buyer"][1]


@pytest.mark.parametrize(("status", "expected"), [(200, Outcome.ACCESS_ALLOWED), (403, INCONCLUSIVE)])
def test_a_database_that_breaks_during_the_request(site, status, expected):
    @site.app.get("/x")
    def x(x_user: str | None = Header(None)):
        if x_user != "clerk":
            site.database.broken = True
            return Response(status_code=status)

    site.hooks.reset = lambda: setattr(site.database, "broken", False)
    assert outcomes(site.scan(CLERK_ONLY))["admin"] is expected


def test_a_refusal_proves_nothing_if_the_owner_cannot_use_the_object_either(site):
    """The hook silently fails for the second buyer. Without asking them, this 404 would look like a pass."""
    notes = Notes(site)

    def make(owner, marker):
        made = notes.make(owner, marker)
        if owner.name == "buyer_b":
            del notes.rows[made["note_id"]]
        return made

    @site.app.get("/notes/{note_id}")
    def read(note_id: int, x_user: str | None = Header(None)):
        user = site.user(x_user)
        if note_id not in notes.rows or user not in ("admin", notes.rows[note_id][0]):
            raise HTTPException(404)

    site.hooks.resources["note"] = make
    results = site.scan(OWN_NOTE)
    outcome, detail = results.pop("buyer, someone else's note")
    assert outcome is INCONCLUSIVE
    assert detail == "buyer_b can't use their own object either (returned 404), so it proves nothing"
    assert set(outcomes(results).values()) == {PASS}


def test_the_owner_goes_second_so_a_delete_does_not_spoil_the_test(site):
    notes, asked = Notes(site), []

    @site.app.delete("/notes/{note_id}")
    def delete(note_id: int, x_user: str | None = Header(None)):
        user = site.user(x_user)
        asked.append((user, note_id, note_id in notes.rows))
        if note_id not in notes.rows or notes.rows[note_id][0] != user:
            raise HTTPException(404)
        del notes.rows[note_id]

    rules = {"DELETE /notes/{note_id}": {"resource": "note", "allow": {"buyer": "own"}}}
    assert set(outcomes(site.scan(rules)).values()) == {PASS}
    # Both asked for the same note, and it was there both times.
    note = next(note_id for user, note_id, _ in asked if user == "buyer_b")
    assert [entry for entry in asked if entry[1] == note] == [
        ("buyer_a", note, True),
        ("buyer_b", note, True),
    ]


def test_the_owner_of_a_mixed_path_uses_their_own_complete_path(site):
    notes, asked = Notes(site), []

    def make(owner, marker):
        note_id = notes.make(owner, marker)["note_id"]
        return {"note_id": note_id, "part_id": note_id * 100}

    @site.app.get("/notes/{note_id}/parts/{part_id}")
    def read(note_id: int, part_id: int, x_user: str | None = Header(None)):
        user = site.user(x_user)
        asked.append((user, part_id == note_id * 100))
        if notes.rows[note_id][0] != user or part_id != note_id * 100:
            raise HTTPException(404)

    site.hooks.resources["note"] = make
    rules = {"GET /notes/{note_id}/parts/{part_id}": {"resource": "note", "allow": {"buyer": "own"}}}
    assert set(outcomes(site.scan(rules)).values()) == {PASS}
    mixed = asked.index(("buyer_a", False))
    assert asked[mixed + 1] == ("buyer_b", True)

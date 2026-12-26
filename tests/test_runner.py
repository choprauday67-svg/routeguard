"""The runner against a tiny app whose behaviour each test chooses."""

import asyncio

import pytest
from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import RedirectResponse, StreamingResponse
from helpers import make_policy

from routeguard.discovery import discover_routes
from routeguard.errors import RouteGuardError
from routeguard.hooks import Hooks
from routeguard.oracle import Outcome
from routeguard.planner import make_plan
from routeguard.runner import run_cases

PASS, INCONCLUSIVE = Outcome.PASS, Outcome.INCONCLUSIVE


class Site:
    """An app with a `/me` route, plus hooks for it. The login is simply the user's name in a header."""

    def __init__(self):
        self.app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
        self.dead: set[str] = set()  # names the app no longer accepts
        self.resets = 0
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
        results = asyncio.run(run_cases(self.app, self.hooks, made, make_plan(routes, made).cases, seconds))
        return {result.case.who: (result.outcome, result.detail) for result in results}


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
    assert all(marker.startswith("rg_") and marker.endswith("_clerk") for _, marker in made)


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
        asyncio.run(run_cases(broken_app, site.hooks, make_policy({}), []))
    assert "s3cret" not in str(error.value)

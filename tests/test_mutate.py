import asyncio
import sys

import pytest
from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from helpers import make_policy
from test_runner import Site

from routeguard.discovery import discover_routes
from routeguard.errors import RouteGuardError
from routeguard.mutate import (
    Tap,
    Verdict,
    checks_to_remove,
    find_checks,
    judge_removal,
    pytest_arguments,
    refusals_on_route,
    remove_with_own_cases,
)
from routeguard.planner import make_plan
from routeguard.policy import Guard
from routeguard.runner import started

HERE = __name__


# judge_removal


@pytest.mark.parametrize(
    ("problem", "failed", "statuses", "deny", "verdict", "reason"),
    [
        (None, True, [200], [403], "caught", "a test failed"),
        (None, True, [403], [403], "caught", "a test failed"),
        (None, False, [], [403], "missed", "no test sends a forbidden user"),
        (None, False, [200], [403], "missed", "doesn't check the result"),
        (None, False, [404], [403], "missed", "doesn't check the result"),
        (None, False, [403, 200], [403], "missed", "doesn't check the result"),
        (None, False, [403, 401], [403], "masked", "second check"),
        (None, False, [404], [404], "masked", "the object did not exist"),
        (None, True, [], [403], "error", "not because of the missing check"),
        (None, True, [500], [403], "error", "crashed"),
        (None, False, [200, 503], [403], "error", "crashed"),
        ("it hung", True, [200], [403], "error", "it hung"),
    ],
)
def test_judge_removal(problem, failed, statuses, deny, verdict, reason):
    removal = judge_removal(problem, failed, statuses, deny)
    assert removal.verdict == verdict
    assert reason in removal.reason


def test_masked_mentions_a_missing_object_only_if_there_was_a_404():
    assert "exist" not in judge_removal(None, False, [403], [403, 404]).reason


# Guards of every kind. Each refuses everyone except "admin".


class Refused(Exception):
    def __init__(self, status_code):
        self.status_code = status_code


def who(x_user: str | None = Header(None)):
    if x_user is None:
        raise HTTPException(401)
    return x_user


def plain(user=Depends(who)):
    if user != "admin":
        raise HTTPException(403)
    return user


async def asynchronous(user=Depends(who)):
    return plain(user)


def custom_exception(user=Depends(who)):
    if user != "admin":
        raise Refused(403)
    return user


def hidden(user=Depends(who)):
    if user != "admin":
        raise HTTPException(404)
    return user


def takes_the_request(request: Request, user=Depends(who)):
    assert isinstance(request, Request)
    return plain(user)


def text_annotations(request: "Request", user: "str" = Depends(who)):
    assert isinstance(request, Request)
    return plain(user)


def only(*names):
    def guard(user=Depends(who)):
        if user not in names:
            raise HTTPException(403)
        return user

    return guard


class Only:
    def __init__(self, name):
        self.name = name

    def __call__(self, user=Depends(who)):
        return plain(user)


class AsyncOnly(Only):
    async def __call__(self, user=Depends(who)):
        return plain(user)


def outer(user=Depends(plain)):
    return user


def with_yield(user=Depends(who)):
    yield plain(user)


def guard(name, **extra):
    return Guard(call=f"{HERE}:{name}", returns="user", **extra)


def app_with(dependency, path="/x"):
    """The route is on an included router, because newer FastAPI versions treat those differently."""
    app, router = FastAPI(), APIRouter()

    @router.get(path)
    def x(user=Depends(dependency)):
        return {"user": user}

    @app.exception_handler(Refused)
    def refused(_, exc):
        return JSONResponse({}, exc.status_code)

    app.include_router(router, prefix="/api")
    return app


def ask(app, user="bob", path="/api/x", method="GET"):
    client = TestClient(app, raise_server_exceptions=False)
    return client.request(method, path, headers={"X-User": user} if user else {})


KINDS = {
    "plain": (plain, guard("plain")),
    "async": (asynchronous, guard("asynchronous")),
    "custom exception": (custom_exception, guard("custom_exception")),
    "404": (hidden, guard("hidden", deny_status=[404])),
    "own request": (takes_the_request, guard("takes_the_request")),
    "text annotations": (text_annotations, guard("text_annotations")),
    "factory": (only("admin"), guard("only")),
    "object": (Only("admin"), guard("Only")),
    "async object": (AsyncOnly("admin"), guard("AsyncOnly")),
    "inside another dependency": (outer, guard("plain")),
}


@pytest.mark.parametrize("kind", KINDS)
def test_every_kind_of_check_can_be_removed_and_comes_back(kind):
    dependency, config = KINDS[kind]
    app = app_with(dependency)
    refusal = config.deny_status[0]
    [check] = checks_to_remove(discover_routes(app), [config])

    with Tap([config]) as watched:  # watching changes nothing
        assert [ask(app, user).status_code for user in ("admin", "bob", None)] == [200, refusal, 401]
    assert watched.refused == {check.key}
    assert watched.final_statuses == []

    with Tap([config], check.key) as removed:
        assert ask(app, "bob").json() == {"user": "bob"}
        assert ask(app, "admin").json() == {"user": "admin"}
        assert ask(app, None).status_code == 401  # a missing login is another check's business
    assert removed.final_statuses == [200]

    assert ask(app).status_code == refusal
    assert app.dependency_overrides == {}


def test_only_the_configured_status_is_swallowed():
    config = guard("hidden")  # refuses with 404, but the policy says 403
    app = app_with(hidden)
    with Tap([config], ("GET /api/x", config.call, 0)) as tap:
        assert ask(app).status_code == 404
    assert tap.refused == set()


def test_a_shared_check_is_removed_from_one_route_only():
    app = FastAPI()
    app.get("/orders/new")(lambda user=Depends(plain): "new")
    app.get("/orders/{order_id}")(lambda user=Depends(plain): "one")
    app.post("/orders/new")(lambda user=Depends(plain): "post")
    config = guard("plain")
    with Tap([config], ("GET /orders/{order_id}", config.call, 0)):
        assert ask(app, path="/orders/7").status_code == 200
        assert ask(app, path="/orders/new").status_code == 403  # fits both, but the first one runs
        assert ask(app, path="/orders/new", method="POST").status_code == 403
    with Tap([config], ("GET /orders/new", config.call, 0)):
        assert ask(app, path="/orders/7").status_code == 403
        assert ask(app, path="/orders/new").status_code == 200


def test_two_checks_from_one_factory_on_a_route_are_told_apart():
    app = FastAPI()
    first, second = only("admin", "amy"), only("admin", "ben")
    app.get("/x", dependencies=[Depends(first), Depends(second)])(lambda: "ok")
    checks = find_checks(discover_routes(app), [guard("only")])
    assert [check.nth for check in checks] == [0, 1]
    with Tap([guard("only")], checks[1].key) as tap:
        assert ask(app, "amy", "/x").status_code == 200
        assert ask(app, "ben", "/x").status_code == 403
    assert tap.final_statuses == [200]


def test_apps_made_later_are_seen_too():
    """Test suites often build a new app for every test."""
    with Tap([guard("only")], ("GET /api/x", guard("only").call, 0)) as tap:
        for _ in range(3):
            assert ask(app_with(only("admin"))).status_code == 200
    assert tap.final_statuses == [200, 200, 200]


def test_a_second_check_is_seen_in_the_final_status():
    app = FastAPI()

    @app.get("/x", dependencies=[Depends(plain)])
    def x(user=Depends(who)):
        raise HTTPException(403)

    with Tap([guard("plain")], ("GET /x", guard("plain").call, 0)) as tap:
        ask(app, path="/x")
    assert tap.final_statuses == [403]


@pytest.mark.parametrize("raises", [True, False])
def test_a_crash_is_noted_and_everything_is_put_back(raises):
    app, original = FastAPI(), FastAPI.__call__

    @app.get("/x")
    def x(user=Depends(plain)):
        raise RuntimeError("bug")

    client = TestClient(app, raise_server_exceptions=raises)
    with pytest.raises(RuntimeError), Tap([guard("plain")], ("GET /x", guard("plain").call, 0)) as tap:
        client.get("/x", headers={"X-User": "bob"})
        raise RuntimeError
    assert tap.final_statuses == [500]
    assert FastAPI.__call__ is original
    assert app.dependency_overrides == {}


def test_the_users_own_overrides_survive():
    app = app_with(plain)
    app.dependency_overrides[who] = lambda: "eve"
    with Tap([guard("plain")], ("GET /api/x", guard("plain").call, 0)):
        assert ask(app).json() == {"user": "eve"}
    assert list(app.dependency_overrides) == [who]


def test_a_suite_that_clears_the_overrides_does_not_bring_the_check_back():
    app = app_with(plain)
    with Tap([guard("plain")], ("GET /api/x", guard("plain").call, 0)):
        assert ask(app).status_code == 200
        app.dependency_overrides = {}
        assert ask(app).status_code == 200


def test_a_check_replaced_by_the_suite_is_left_alone_and_noted():
    app = app_with(plain)
    app.dependency_overrides[plain] = lambda: "fake"
    with Tap([guard("plain")]) as tap:
        assert ask(app).json() == {"user": "fake"}
    assert tap.replaced == {("GET /api/x", guard("plain").call, 0)}
    assert ask(app).json() == {"user": "fake"}


def test_an_app_inside_another_app_still_works():
    outside = FastAPI()
    outside.mount("/inner", app_with(plain))
    with Tap([guard("plain")]) as tap:
        assert ask(outside, "admin", "/inner/api/x").status_code == 200
        assert ask(outside, "bob", "/inner/api/x").status_code == 403
    assert tap.requests == 2


def test_a_route_added_after_the_first_request_is_seen():
    app = FastAPI()
    app.get("/a")(lambda user=Depends(plain): "a")
    with Tap([guard("plain")]) as tap:
        ask(app, path="/a")
        app.get("/b")(lambda user=Depends(plain): "b")
        ask(app, path="/b")
    assert {key[0] for key in tap.refused} == {"GET /a", "GET /b"}


@pytest.mark.parametrize(
    ("config", "message"),
    [
        (guard("with_yield"), "uses yield"),
        (guard("missing"), "does not exist"),
        (guard("hidden"), "no route uses"),
        (Guard(call="no_such_module_here:x"), "can't import"),
        (Guard(call=f"{HERE}:plain", returns="person"), "no parameter called person"),
    ],
)
def test_a_guard_that_cannot_be_removed_is_an_error(config, message):
    app = app_with(with_yield if "yield" in message else plain)
    with pytest.raises(RouteGuardError, match=message):
        checks_to_remove(discover_routes(app), [config])


def test_an_empty_list_of_guards_is_an_error():
    with pytest.raises(RouteGuardError, match="mutate.guards in the policy is empty"):
        checks_to_remove([], [])


def test_finding_checks_never_imports_the_app():
    assert find_checks([], [Guard(call="this_is_not_loaded.at_all:x")]) == []
    assert "this_is_not_loaded" not in sys.modules


@pytest.mark.parametrize(
    ("command", "arguments"),
    [
        ("pytest tests/", ["tests/"]),
        ("python -m pytest -k 'a b' tests", ["-k", "a b", "tests"]),
        ("pytest", []),
    ],
)
def test_pytest_arguments(command, arguments):
    assert pytest_arguments(command) == arguments


@pytest.mark.parametrize("command", ["", "rm -rf /", "python tests.py", "echo pytest", "pytest 'open"])
def test_nothing_but_pytest_is_ever_started(command):
    with pytest.raises(RouteGuardError, match="must start with pytest"):
        pytest_arguments(command)


# RouteGuard's own cases


def remove_all(site, rules):
    policy = make_policy(rules)
    guards = [guard("site_guard")]
    routes = [route for route in discover_routes(site.app) if route.key in rules]

    async def go():
        async with started(site.app, site.hooks, policy, site.database, 5) as runner:
            with Tap(guards) as watched:
                results = await runner.run(make_plan(routes, policy))
            checks = checks_to_remove(routes, guards)
            return await remove_with_own_cases(runner, checks, guards, results, watched.refused)

    return {check.route.key: removal.verdict for check, removal in asyncio.run(go())}


def site_guard(x_user: str | None = Header(None), user=Depends(who)):
    if user != "clerk":
        raise HTTPException(403)
    return user


def test_only_checks_on_the_same_route_can_mask_a_removal():
    app = FastAPI()
    app.get("/both", dependencies=[Depends(plain), Depends(hidden)])(lambda: "ok")
    app.get("/one", dependencies=[Depends(plain)])(lambda: "ok")
    checks = find_checks(discover_routes(app), [guard("plain"), guard("hidden", deny_status=[404])])
    answers = {(c.route.path, c.guard.call.split(":")[1]): refusals_on_route(c, checks) for c in checks}
    assert answers == {
        ("/both", "plain"): [403, 404],
        ("/both", "hidden"): [403, 404],
        ("/one", "plain"): [403],
    }


def test_own_cases_catch_mask_and_report_errors():
    site = Site()

    def twice(user=Depends(site_guard), x_user: str = Header("")):
        if x_user != "clerk":
            raise HTTPException(403)

    def crashes(user=Depends(site_guard)):
        return {"clerk": 1}[user]

    def broken(user=Depends(site_guard)):
        raise HTTPException(422)

    site.app.get("/once")(lambda user=Depends(site_guard): "ok")
    site.app.get("/twice")(twice)
    site.app.get("/crashes")(crashes)
    site.app.get("/broken")(broken)
    allow = {"allow": {"clerk": "any"}}
    verdicts = remove_all(site, {f"GET /{p}": allow for p in ("once", "twice", "crashes", "broken")})
    assert verdicts == {
        "GET /once": Verdict.CAUGHT,
        "GET /twice": Verdict.MASKED,
        "GET /crashes": Verdict.ERROR,
        "GET /broken": Verdict.ERROR,
    }
    assert site.app.dependency_overrides == {}

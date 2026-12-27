"""Real pytest runs, each in its own process, on small suites written by the tests."""

import textwrap

import pytest

from routeguard.discovery import discover_routes
from routeguard.errors import RouteGuardError
from routeguard.mutate import checks_to_remove, remove_with_suite, run_suite
from routeguard.policy import Guard
from routeguard.safety import import_app

APP = """
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse

class Refused(Exception):
    status_code = 403

def who(x_user: str = Header()):
    return x_user

def need(role):
    def guard(user=Depends(who)):
        if user != role:
            raise Refused
        return user
    return guard

def owner(user=Depends(who)):
    if user != "admin":
        raise HTTPException(404)
    return user

def create_app():
    app = FastAPI()
    app.exception_handler(Refused)(lambda request, exc: JSONResponse({}, 403))

    @app.get("/one")
    def one(user=Depends(need("admin"))):
        return user

    @app.get("/two")
    def two(user=Depends(need("admin"))):
        if user != "admin":
            raise Refused
        return user

    @app.get("/hidden")
    def hidden(user=Depends(owner)):
        return user

    @app.get("/both")
    def both(user=Depends(need("admin")), _=Depends(owner)):
        return user

    @app.get("/crash")
    def crash(user=Depends(need("admin"))):
        return {"admin": 1}[user]

    return app

app = create_app()
"""

HEAD = """
import os, socket, time, unittest
import pytest
from fastapi.testclient import TestClient
from MODULE import create_app, need, owner

def get(path, user, app=None):
    client = TestClient(app or create_app(), raise_server_exceptions=False)
    return client.get(path, headers={"X-User": user}).status_code
"""


@pytest.fixture
def suite(tmp_path, monkeypatch, request):
    """`suite(tests)` writes an app and a test file. Each test gets its own module name."""
    module = "small_shop_" + "".join(c if c.isalnum() else "_" for c in request.node.name)
    monkeypatch.chdir(tmp_path)
    monkeypatch.syspath_prepend(str(tmp_path))
    (tmp_path / f"{module}.py").write_text(APP, encoding="utf-8")
    guards = [
        Guard(call=f"{module}:need", returns="user"),
        Guard(call=f"{module}:owner", returns="user", deny_status=[404]),
    ]

    def write(tests, conftest=""):
        head = HEAD.replace("MODULE", module)
        (tmp_path / "test_it.py").write_text(head + textwrap.dedent(tests), encoding="utf-8")
        (tmp_path / "conftest.py").write_text(textwrap.dedent(conftest), encoding="utf-8")

    def remove(tests, conftest="", arguments=()):
        write(tests, conftest)
        checks = checks_to_remove(discover_routes(import_app(f"{module}:app")), guards)
        steps = []
        watched, removals = remove_with_suite(list(arguments), checks, guards, steps.append)
        remove.watched, remove.steps, remove.removals = watched, steps, removals
        return {check.route.path: (removal.verdict.value, removal.reason) for check, removal in removals}

    remove.write, remove.guards, remove.module = write, guards, module
    return remove


def test_every_verdict_in_an_app_factory(suite):
    results = suite("""
        def test_one(): assert get("/one", "bob") == 403
        def test_two(): assert get("/two", "bob") == 403
        def test_hidden(): assert get("/hidden", "bob") == 404
        def test_crash(): assert get("/crash", "bob") == 403
    """)
    del results["/both"]  # has two checks, see the next test
    assert {path: verdict for path, (verdict, _) in results.items()} == {
        "/one": "caught",
        "/two": "masked",
        "/hidden": "caught",
        "/crash": "error",
    }


def test_a_second_check_that_refuses_with_its_own_status_masks_the_first(suite):
    """Without the role check, the owner check on the same route still answers 404."""
    suite("""
        def test_both(): assert get("/both", "bob") in (403, 404)
        def test_hidden(): get("/hidden", "bob")
    """)
    verdicts = {(c.route.path, c.guard.call.split(":")[1]): r.verdict.value for c, r in suite.removals}
    assert verdicts["/both", "need"] == "masked"
    assert verdicts["/both", "owner"] == "missed"  # never reached: the role check comes first
    assert verdicts["/hidden", "owner"] == "missed"


def test_both_kinds_of_missed_and_no_needless_runs(suite):
    results = suite("""
        def test_one(): get("/one", "bob")
        def test_two(): assert get("/two", "admin") == 200
    """)
    assert results["/one"] == ("missed", "a test sends a forbidden user but doesn't check the result")
    assert results["/two"] == ("missed", "no test sends a forbidden user here")
    assert len(suite.steps) == 2  # once to watch, once without the check on /one


def test_a_unittest_suite_with_one_shared_app(suite):
    results = suite("""
        class Tests(unittest.TestCase):
            @classmethod
            def setUpClass(cls): cls.app = create_app()
            def test_one(self): self.assertEqual(get("/one", "bob", self.app), 403)
            def test_two(self): self.assertEqual(get("/two", "admin", self.app), 200)
    """)
    assert (results["/one"][0], results["/two"][0]) == ("caught", "missed")


def test_a_check_the_suite_replaces_is_an_error(suite):
    results = suite("""
        def test_hidden():
            app = create_app()
            app.dependency_overrides[owner] = lambda: "fake"
            assert get("/hidden", "bob", app) == 200
    """)
    assert results["/hidden"] == ("error", "the test suite replaces this check with its own")


def test_a_random_failure_is_not_counted_as_caught(suite, tmp_path):
    """The second run fails, but the forbidden request is not even sent then."""
    results = suite("""
        def test_one():
            if os.path.exists("ran_before"): assert False
            open("ran_before", "w").close()
            assert get("/one", "bob") == 403
    """)
    assert results["/one"] == ("error", "a test failed, but not because of the missing check")


def test_a_suite_that_already_fails_is_refused(suite):
    with pytest.raises(RouteGuardError, match="(?s)fails before any check is removed.*test_bad"):
        suite("def test_bad(): assert get('/one', 'admin') == 403")


@pytest.mark.parametrize(
    ("tests", "message"),
    [
        ("def test_x(): pass", "never sent a request"),
        ("", "found no tests"),
        ("raise RuntimeError('broken file')", "pytest stopped with exit code 2"),
    ],
)
def test_a_suite_that_can_prove_nothing_is_refused(suite, tests, message):
    with pytest.raises(RouteGuardError, match=message):
        suite(tests)


def test_parallel_runs_are_refused(suite):
    option = "def pytest_addoption(parser): parser.addoption('--numprocesses', type=int)"
    with pytest.raises(RouteGuardError, match="runs in parallel"):
        suite("def test_one(): get('/one', 'bob')", option, ["--numprocesses", "2"])


def test_a_suite_that_hangs_is_stopped(suite):
    suite.write("def test_slow(): time.sleep(60)")
    run = run_suite([], suite.guards, None, seconds=3)
    assert "did not finish within 3 seconds" in run.problem


@pytest.mark.parametrize(
    "url",
    ["mysql+pymysql://me:s3cret@db.example.com/test", "mysql+pymysql://me:s3cret@localhost/shop"],
)
def test_an_unsafe_database_stops_the_suite_before_it_connects(suite, tmp_path, url):
    """A stand-in driver writes a file if anything ever tries to connect."""
    tests = f"""
        import types
        from sqlalchemy import create_engine

        def test_database():
            driver = types.SimpleNamespace(
                paramstyle="pyformat", connect=lambda *a, **k: open("connected", "w").close()
            )
            engine = create_engine({url!r}, module=driver)
            try:
                engine.connect()
            except Exception:
                pass

        def test_later(): open("went_on", "w").close()
    """
    with pytest.raises(RouteGuardError, match="tried to use a database that is not safe") as error:
        suite(tests)
    assert "s3cret" not in str(error.value)
    assert not (tmp_path / "connected").exists()
    assert not (tmp_path / "went_on").exists()


def test_local_databases_are_used_and_named_and_the_network_is_blocked(suite):
    suite("""
        from sqlalchemy import create_engine

        def test_it():
            create_engine("sqlite://").connect().close()
            create_engine("sqlite:///any_name.db").connect().close()
            with pytest.raises(OSError):
                socket.create_connection(("203.0.113.7", 80), timeout=1)
            assert get("/one", "admin") == 200

        @pytest.mark.skip
        def test_skipped(): pass
    """)
    assert suite.watched.databases == ["sqlite in memory", "sqlite any_name.db"]
    assert suite.watched.blocked_hosts == ["203.0.113.7"]
    assert suite.watched.skipped == 1


def test_the_users_pytest_cache_is_not_touched(suite, tmp_path):
    suite("def test_one(): assert get('/one', 'bob') == 403")
    assert not (tmp_path / ".pytest_cache").exists()

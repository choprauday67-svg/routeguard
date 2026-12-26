import asyncio
import socket
import sys

import pytest

from routeguard.errors import RouteGuardError
from routeguard.safety import (
    OutsideConnection,
    check_app_database,
    import_app,
    no_outside_network,
    unsafe_connection_reason,
    unsafe_reason,
    use_test_database,
)


@pytest.mark.parametrize(
    "url",
    [
        "postgresql://user:pw@localhost/shop_test",
        "postgresql+psycopg://user:pw@127.0.0.1:5432/TEST_shop",
        "postgresql://user:pw@[::1]/test",
        "postgresql://user:pw@localhost/test?sslmode=disable",
        "sqlite:///shop_test.db",
        "sqlite:///C:/work/shop_test.db",
        "sqlite:////home/me/shop_test.db",
    ],
)
def test_local_test_databases_are_accepted(url):
    assert unsafe_reason(url) is None


@pytest.mark.parametrize(
    "url",
    [
        "postgresql://user:pw@db.example.com/shop_test",
        "postgresql://user:pw@localhost.example.com/test",
        "postgresql://user:pw@localhost,db.example.com/test",
        "postgresql://user:pw@localhost/shop",
        "postgresql://localhost/test?host=db.example.com",
        "postgresql://localhost/test?hostaddr=203.0.113.5",
        "postgresql://localhost/test?dbname=production",
        "postgresql://localhost/test?service=production",
        "postgresql:///test",
        "sqlite:///shop.db",
        "sqlite:///C:/test/shop.db",
        "sqlite://///server/share/test.db",
        "sqlite:///file:test.db?uri=true",
        "sqlite://",
        "sqlite:///:memory:",
        "not a url",
        "",
    ],
)
def test_everything_else_is_refused(url):
    assert unsafe_reason(url)


def test_an_unsafe_url_is_refused_without_being_shown(monkeypatch):
    monkeypatch.setenv("TEST_URL", "postgresql://admin:s3cret@db.example.com/test")
    monkeypatch.setenv("DATABASE_URL", "unchanged")
    with pytest.raises(RouteGuardError) as error:
        use_test_database("TEST_URL", ["DATABASE_URL"])
    assert "TEST_URL" in str(error.value)
    assert "s3cret" not in str(error.value) and "example.com" not in str(error.value)
    assert sys.modules["os"].environ["DATABASE_URL"] == "unchanged"


def test_a_missing_url_is_refused(monkeypatch):
    monkeypatch.delenv("TEST_URL", raising=False)
    with pytest.raises(RouteGuardError, match="TEST_URL is not set"):
        use_test_database("TEST_URL", ["DATABASE_URL"])


@pytest.fixture
def module(tmp_path, monkeypatch):
    """Write a module that can be imported under a name used only once."""

    def write(name: str, text: str) -> None:
        (tmp_path / f"{name}.py").write_text(text, encoding="utf-8")
        monkeypatch.syspath_prepend(tmp_path)

    return write


def test_the_app_sees_the_test_database_while_it_is_imported(module, monkeypatch):
    # Like a .env file: it only fills in what is not set yet.
    module(
        "app_with_env_file",
        "import os\nfrom fastapi import FastAPI\n"
        "os.environ.setdefault('SHOP_DB', 'postgresql://prod.example.com/shop')\n"
        "app = FastAPI(title=os.environ['SHOP_DB'])\n",
    )
    monkeypatch.setenv("SHOP_DB", "")  # so that monkeypatch restores it afterwards
    monkeypatch.setenv("TEST_URL", "sqlite:///shop_test.db")
    use_test_database("TEST_URL", ["SHOP_DB"])
    assert import_app("app_with_env_file:app").title == "sqlite:///shop_test.db"


def test_an_import_error_does_not_show_the_message(module):
    module("app_that_fails", "raise ValueError('password is s3cret')\n")
    with pytest.raises(RouteGuardError) as error:
        import_app("app_that_fails:app")
    assert "ValueError" in str(error.value) and "app_that_fails.py:1" in str(error.value)
    assert "s3cret" not in str(error.value)


def test_something_that_is_not_an_app_is_refused(module):
    module("app_is_text", "app = 'hello'\n")
    for path in ("app_is_text:app", "app_is_text:missing", "app_is_text"):
        with pytest.raises(RouteGuardError):
            import_app(path)


def test_the_apps_own_database_is_checked_too():
    check_app_database("sqlite:///shop_test.db", "sqlite:///shop_test.db")
    with pytest.raises(RouteGuardError) as error:
        check_app_database("postgresql://user:s3cret@db.example.com/test", "sqlite:///shop_test.db")
    assert "s3cret" not in str(error.value)


OUTSIDE = ("203.0.113.5", 80)  # an address reserved for documentation


def test_normal_connections_to_other_computers_are_blocked():
    with no_outside_network() as blocked:
        with pytest.raises(OutsideConnection):
            socket.create_connection(OUTSIDE, timeout=1)
        with socket.socket() as sock, pytest.raises(OutsideConnection):
            sock.connect_ex(OUTSIDE)
        with socket.socket(type=socket.SOCK_DGRAM) as sock, pytest.raises(OutsideConnection):
            sock.sendto(b"x", OUTSIDE)
    assert blocked == [OUTSIDE[0]] * 3


@pytest.mark.parametrize("loop", [asyncio.new_event_loop, asyncio.SelectorEventLoop])
def test_async_connections_to_other_computers_are_blocked(loop):
    """On Windows the default loop never calls socket.connect, so it needs its own block."""

    async def connect():
        await asyncio.wait_for(asyncio.open_connection(*OUTSIDE), 1)

    with no_outside_network() as blocked, asyncio.Runner(loop_factory=loop) as runner:
        with pytest.raises(OutsideConnection):
            runner.run(connect())
    assert blocked == [OUTSIDE[0]]


def test_this_computer_stays_reachable_and_the_block_is_removed():
    before = (socket.socket.connect, socket.socket.sendto)

    async def talk():
        server = await asyncio.start_server(lambda _, writer: writer.close(), "127.0.0.1", 0)
        async with server:
            _, writer = await asyncio.open_connection(*server.sockets[0].getsockname())
            writer.close()

    with no_outside_network() as blocked:
        assert socket.socket.connect is not before[0]
        asyncio.run(talk())
    assert blocked == []
    assert (socket.socket.connect, socket.socket.sendto) == before


@pytest.mark.parametrize(
    ("app", "test"),
    [
        ("sqlite:///shop_test.db", "sqlite+aiosqlite:///./shop_test.db"),
        ("postgresql+asyncpg://me:***@127.0.0.1:5432/shop_test", "postgresql://me:pw@localhost/shop_test"),
    ],
)
def test_the_same_database_may_be_written_in_different_ways(app, test):
    check_app_database(app, test)


@pytest.mark.parametrize(
    ("app", "test"),
    [
        ("sqlite:///other_test.db", "sqlite:///shop_test.db"),
        ("sqlite:///shop_test.db", "postgresql://me:s3cret@localhost/shop_test"),
        ("postgresql://me:s3cret@localhost/other_test", "postgresql://me:s3cret@localhost/shop_test"),
        ("postgresql://me:s3cret@localhost:5433/shop_test", "postgresql://me:s3cret@localhost/shop_test"),
    ],
)
def test_a_different_database_is_refused(app, test):
    with pytest.raises(RouteGuardError, match="different database") as error:
        check_app_database(app, test)
    assert "s3cret" not in str(error.value)


@pytest.mark.parametrize(
    ("backend", "arguments", "options", "safe"),
    [
        ("sqlite", [":memory:"], {}, True),
        ("sqlite", ["shop.db"], {}, True),
        ("sqlite", ["//server/shop.db"], {}, False),
        ("postgresql", [], {"host": "localhost", "dbname": "shop_test"}, True),
        ("postgresql", [], {"host": "127.0.0.1", "database": "test"}, True),
        ("postgresql", [], {"host": "localhost", "dbname": "shop"}, False),
        ("postgresql", [], {"host": "db.example.com", "dbname": "test"}, False),
        ("postgresql", [], {"host": "localhost,db.example.com", "dbname": "test"}, False),
        ("postgresql", [], {"host": "localhost", "hostaddr": "203.0.113.7", "dbname": "test"}, False),
        ("postgresql", [], {"dbname": "test"}, False),
    ],
)
def test_connections_of_a_test_suite(backend, arguments, options, safe):
    assert (unsafe_connection_reason(backend, arguments, options) is None) == safe

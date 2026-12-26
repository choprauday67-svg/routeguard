"""Make sure only a local test database and no outside service can be reached, then import the app.

The order matters. Many apps load a .env file while being imported, and it may name the production
database. Variables that are already set win over the file, so they are set first.
"""

import asyncio
import importlib
import ipaddress
import os
import socket
import sys
import traceback
from asyncio import proactor_events
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError

from routeguard.errors import RouteGuardError

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
USUAL_PORTS = {"postgresql": 5432, "mysql": 3306, "mariadb": 3306}

# URL options can redirect a connection (`?host=...`), so only known harmless ones are accepted.
HARMLESS_OPTIONS = {
    "application_name", "channel_binding", "charset", "check_same_thread", "connect_timeout",
    "prepared_statement_cache_size", "sslmode", "statement_cache_size", "timeout",
}  # fmt: skip


def unsafe_reason(url: str) -> str | None:
    """Why this database URL must not be used, or None if it is safe. Never repeats any part of the URL."""
    try:
        parsed = make_url(url)
    except (ArgumentError, ValueError):
        return "it is not a valid database URL"
    if set(parsed.query) - HARMLESS_OPTIONS:
        return "it has options that could change which database is used"

    name = parsed.database or ""
    if parsed.get_backend_name() == "sqlite":
        if parsed.host or name.startswith(("//", "\\\\", "file:")):
            return "it is not a plain local file"
        if name in ("", ":memory:"):
            return "an in-memory database can't be checked from outside the app; use a file"
        name = Path(name).name
    elif (parsed.host or "").lower() not in LOCAL_HOSTS:
        return "its host is not this computer"
    if "test" not in name.lower():
        return "its database name does not contain 'test'"
    return None


def use_test_database(url_env: str, app_env: list[str]) -> str:
    """Check the test database URL, put it where the app will look for it, and return it."""
    url = os.environ.get(url_env, "").strip()
    if not url:
        raise RouteGuardError(f"{url_env} is not set. Set it to the URL of a local test database.")
    if reason := unsafe_reason(url):
        raise RouteGuardError(f"Refusing to start: {url_env} is not safe to use, because {reason}.")
    for name in app_env:
        os.environ[name] = url
    return url


def check_app_database(url: object, test_url: str) -> None:
    """Check the database the app says it is really using, which need not be the one it was given."""
    if reason := unsafe_reason(str(url)):
        raise RouteGuardError(
            f"Refusing to start: the app's own database is not safe to use, because {reason}."
        )
    if _place(str(url)) != _place(test_url):
        raise RouteGuardError(
            "Refusing to start: the app uses a different database than the test database it was given, "
            "so changes would go unnoticed. Check app_env and the database_url hook."
        )


def _place(url: str) -> tuple[Any, ...]:
    """What makes two URLs lead to the same database. The driver, user and password don't matter."""
    parsed = make_url(url)
    backend = parsed.get_backend_name()
    if backend == "sqlite":
        return backend, os.path.normcase(Path(parsed.database).resolve())
    return backend, parsed.port or USUAL_PORTS.get(backend), parsed.database  # the host is this computer


def unsafe_connection_reason(backend: str, arguments: Any, options: dict[str, Any]) -> str | None:
    """Like unsafe_reason, but for a connection that SQLAlchemy is about to make.

    A test suite chooses its own database, so any local SQLite file is fine, and so is one in memory.
    """
    if backend == "sqlite":
        name = str(arguments[0]) if arguments else ""
        return "it is a file on another computer" if name.startswith(("//", "\\\\")) else None
    hosts = [options[name] for name in ("host", "hostaddr") if options.get(name)]
    if not hosts or any(str(host).lower() not in LOCAL_HOSTS for host in hosts):
        return "its host is not this computer"
    if "test" not in _database_name(options).lower():
        return "its database name does not contain 'test'"
    return None


def describe_connection(backend: str, arguments: Any, options: dict[str, Any]) -> str:
    """A short name for the report, without user or password."""
    if backend != "sqlite":
        return f"{backend} {_database_name(options)}"
    name = str(arguments[0]) if arguments else ""
    return (
        "sqlite in memory"
        if name in ("", ":memory:") or "mode=memory" in name
        else f"sqlite {Path(name).name}"
    )


def _database_name(options: dict[str, Any]) -> str:
    return str(options.get("dbname") or options.get("database") or options.get("db") or "")


class OutsideConnection(OSError):
    """Raised instead of connecting to another computer."""


@contextmanager
def no_outside_network() -> Iterator[list[str]]:
    """Block connections to other computers. Gives a list that collects the addresses that were blocked.

    Libraries written in C, such as psycopg, are not affected. The database checks cover those.
    """
    blocked: list[str] = []

    def check(sock: socket.socket, address: Any) -> None:
        if sock.family in (socket.AF_INET, socket.AF_INET6) and not _is_this_computer(address[0]):
            blocked.append(str(address[0]))
            raise OutsideConnection("RouteGuard blocked a connection to another computer")

    def guarded(name: str, address_at: int) -> Any:
        original = getattr(socket.socket, name)

        def replacement(self: socket.socket, *args: Any) -> Any:
            check(self, args[address_at])
            return original(self, *args)

        return replacement

    # On Windows, asyncio connects through the operating system directly and never calls socket.connect.
    original_sock_connect = proactor_events.BaseProactorEventLoop.sock_connect

    async def sock_connect(self: asyncio.AbstractEventLoop, sock: socket.socket, address: Any) -> Any:
        check(sock, address)
        return await original_sock_connect(self, sock, address)

    replacements = {"connect": guarded("connect", 0), "connect_ex": guarded("connect_ex", 0)}
    replacements["sendto"] = guarded("sendto", -1)
    before = {name: vars(socket.socket).get(name) for name in replacements}
    for name, replacement in replacements.items():
        setattr(socket.socket, name, replacement)
    proactor_events.BaseProactorEventLoop.sock_connect = sock_connect
    try:
        yield blocked
    finally:
        for name, original in before.items():
            if original is None:
                delattr(socket.socket, name)  # shows the one inherited from the C class again
            else:
                setattr(socket.socket, name, original)
        proactor_events.BaseProactorEventLoop.sock_connect = original_sock_connect


def _is_this_computer(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def import_app(import_path: str) -> FastAPI:
    """Import `package.module:name`. Call use_test_database first."""
    module_name, _, attribute = import_path.partition(":")
    if not module_name or not attribute:
        raise RouteGuardError(f"'{import_path}' should look like myapp.main:app")
    if os.getcwd() not in sys.path:
        sys.path.insert(0, os.getcwd())
    try:
        target = importlib.import_module(module_name)
    except (Exception, SystemExit) as exc:
        raise RouteGuardError(f"Importing {module_name} failed: {describe_error(exc)}") from None
    for part in attribute.split("."):
        target = getattr(target, part, None)
    if not isinstance(target, FastAPI):
        raise RouteGuardError(f"{import_path} is not a FastAPI app")
    return target


def describe_error(exc: BaseException) -> str:
    """The error's type and place. Its message is left out, because it may contain settings or secrets."""
    if isinstance(exc, ImportError):
        return str(exc)
    frames = traceback.extract_tb(exc.__traceback__)
    return f"{type(exc).__name__} at {frames[-1].filename}:{frames[-1].lineno}"

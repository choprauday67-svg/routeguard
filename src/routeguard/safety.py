"""Make sure only a local test database can be reached, then import the app.

The order matters. Many apps load a .env file while being imported, and it may name the production
database. Variables that are already set win over the file, so they are set first.
"""

import importlib
import os
import sys
import traceback
from pathlib import Path

from fastapi import FastAPI
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError

from routeguard.errors import RouteGuardError

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}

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


def use_test_database(url_env: str, app_env: list[str]) -> None:
    """Check the test database URL and put it where the app will look for it."""
    url = os.environ.get(url_env, "").strip()
    if not url:
        raise RouteGuardError(f"{url_env} is not set. Set it to the URL of a local test database.")
    if reason := unsafe_reason(url):
        raise RouteGuardError(f"Refusing to start: {url_env} is not safe to use, because {reason}.")
    for name in app_env:
        os.environ[name] = url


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
        raise RouteGuardError(f"Importing {module_name} failed: {_describe(exc)}") from None
    for part in attribute.split("."):
        target = getattr(target, part, None)
    if not isinstance(target, FastAPI):
        raise RouteGuardError(f"{import_path} is not a FastAPI app")
    return target


def _describe(exc: BaseException) -> str:
    """The error's type and place. Its message is left out, because it may contain settings or secrets."""
    if isinstance(exc, ImportError):
        return str(exc)
    frames = traceback.extract_tb(exc.__traceback__)
    return f"{type(exc).__name__} at {frames[-1].filename}:{frames[-1].lineno}"

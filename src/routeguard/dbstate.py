"""Notice when a request changed the database, whatever the app answered."""

import asyncio
import hashlib
from collections.abc import Callable
from typing import Any

from sqlalchemy import Connection, TableClause, create_engine, inspect, select, table, text
from sqlalchemy.engine import make_url
from sqlalchemy.pool import NullPool

from routeguard.errors import RouteGuardError
from routeguard.safety import describe_error


class DatabaseUnreadable(Exception):
    """The tables could not be read. Never contains the driver's message, which may hold data."""


def fingerprint(connection: Connection, tables: list[TableClause]) -> dict[str, str]:
    """Return one hash per table: read all rows, turn each into stable text, sort, and hash.

    Sorted, because a database may return the same rows in a different order each time. A list and not
    a set, because two identical rows are not the same as one.
    """
    hashes = {}
    for each in tables:
        rows = connection.execute(select(text("*")).select_from(each))
        lines = sorted(repr([_stable(value) for value in row]) for row in rows)
        hashes[each.fullname] = hashlib.sha256(
            "\n".join(lines).encode("utf-8", "backslashreplace")
        ).hexdigest()
    return hashes


def _stable(value: Any) -> Any:
    """Some drivers return binary data as a memoryview, whose text is a memory address that keeps changing."""
    return bytes(value) if isinstance(value, memoryview) else value


def changed_tables(before: dict[str, str], after: dict[str, str]) -> list[str]:
    return sorted(name for name in before.keys() | after.keys() if before.get(name) != after.get(name))


def list_tables(connection: Connection) -> list[TableClause]:
    """The app's tables. PostgreSQL apps may use several schemas; elsewhere those are other databases."""
    inspector = inspect(connection)
    usual = inspector.default_schema_name
    schemas = [usual]
    if connection.dialect.name == "postgresql":
        schemas = [name for name in inspector.get_schema_names() if name != "information_schema"]
    return [
        table(name, schema=None if schema == usual else schema)
        for schema in schemas
        for name in inspector.get_table_names(schema=schema)
    ]


class Database:
    """The test database, seen from outside the app.

    The address and password come from the test URL, because an app's own URL often has its password
    hidden. The driver comes from the app, because that one is sure to be installed.
    """

    def __init__(self, test_url: str, app_url: str, ignored: list[str]):
        app = make_url(app_url)
        self.url = make_url(test_url).set(drivername=app.drivername, query=app.query)
        self.ignored = ignored
        self.tables: list[TableClause] = []

    async def find_tables(self) -> None:
        """Decide what to watch. Call it after the reset hook, which may be what creates the tables."""
        try:
            found = await self._read(list_tables)
        except DatabaseUnreadable as exc:
            raise RouteGuardError(f"Can't check the database: {exc}") from None
        names = {each.fullname for each in found}
        if unknown := sorted(set(self.ignored) - names):
            raise RouteGuardError(
                f"ignore_tables: no table is called {', '.join(unknown)}. Found: {', '.join(sorted(names))}"
            )
        self.tables = [each for each in found if each.fullname not in self.ignored]
        if not self.tables:
            raise RouteGuardError("The test database has no tables to check, so no change would be noticed")

    async def fingerprint(self) -> dict[str, str]:
        return await self._read(lambda connection: fingerprint(connection, self.tables))

    async def _read(self, work: Callable[[Connection], Any]) -> Any:
        """Use a new connection each time, so that nothing is remembered and no lock is kept."""
        try:
            if self.url.get_dialect().is_async:
                return await self._read_async(work)
            return await asyncio.to_thread(self._read_sync, work)
        except Exception as exc:
            raise DatabaseUnreadable(f"reading it failed: {describe_error(exc)}") from None

    def _read_sync(self, work: Callable[[Connection], Any]) -> Any:
        with create_engine(self.url, poolclass=NullPool).connect() as connection:
            return work(connection)

    async def _read_async(self, work: Callable[[Connection], Any]) -> Any:
        from sqlalchemy.ext.asyncio import create_async_engine

        async with create_async_engine(self.url, poolclass=NullPool).connect() as connection:
            return await connection.run_sync(work)

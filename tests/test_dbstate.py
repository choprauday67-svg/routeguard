import asyncio

import pytest
from sqlalchemy import column, create_engine, table, text

from routeguard.dbstate import (
    Database,
    DatabaseUnreadable,
    _stable,
    changed_tables,
    fingerprint,
    list_tables,
)
from routeguard.errors import RouteGuardError


@pytest.fixture
def url(tmp_path):
    return f"sqlite:///{(tmp_path / 'shop_test.db').as_posix()}"


@pytest.fixture
def run(url):
    """Run statements the way an app would, in their own connection."""
    engine = create_engine(url)

    def execute(*statements):
        with engine.begin() as connection:
            for statement in statements:
                connection.execute(text(statement))

    execute("CREATE TABLE pens (id, colour)", "CREATE TABLE cups (id, size)")
    yield execute
    engine.dispose()


def take(url, *names):
    engine = create_engine(url)
    with engine.connect() as connection:
        result = fingerprint(connection, [table(name) for name in names])
    engine.dispose()
    return result


def test_nothing_changed(url, run):
    run("INSERT INTO pens VALUES (1, 'red')")
    assert take(url, "pens", "cups") == take(url, "pens", "cups")


@pytest.mark.parametrize(
    "change",
    [
        "INSERT INTO pens VALUES (3, 'blue')",
        "INSERT INTO pens VALUES (1, 'red')",  # the same as a row that is already there
        "UPDATE pens SET colour = 'green' WHERE id = 1",
        "UPDATE pens SET colour = NULL WHERE id = 1",
        "UPDATE pens SET id = '1' WHERE id = 1",  # text instead of a number
        "DELETE FROM pens WHERE id = 1",
        "DELETE FROM pens",
    ],
)
def test_every_kind_of_change_is_seen_and_only_in_its_own_table(url, run, change):
    run("INSERT INTO pens VALUES (1, 'red'), (2, 'red')")
    before = take(url, "pens", "cups")
    run(change)
    assert changed_tables(before, take(url, "pens", "cups")) == ["pens"]


def test_the_order_of_the_rows_does_not_matter(url, run):
    run("INSERT INTO pens VALUES (1, 'red'), (2, 'blue')")
    before = take(url, "pens")
    run("DELETE FROM pens", "INSERT INTO pens VALUES (2, 'blue'), (1, 'red')")
    assert take(url, "pens") == before


def test_values_cannot_run_into_each_other(url, run):
    run("INSERT INTO pens VALUES ('a', 'b, c')")
    before = take(url, "pens")
    run("DELETE FROM pens", "INSERT INTO pens VALUES ('a, b', 'c')")
    assert take(url, "pens") != before


def test_binary_data_is_compared_by_content():
    """The text of a memoryview is its address, so two equal ones would look different."""
    first, second = memoryview(b"ab"), memoryview(b"ab")
    assert repr(first) != repr(second)
    assert repr(_stable(first)) == repr(_stable(second)) == repr(b"ab")


def test_changed_tables_names_all_of_them_in_order():
    assert changed_tables({"b": "1", "a": "1", "c": "1"}, {"b": "2", "a": "2", "c": "1"}) == ["a", "b"]


def test_tables_are_listed_by_name(url, run):
    engine = create_engine(url)
    with engine.connect() as connection:
        assert sorted(each.fullname for each in list_tables(connection)) == ["cups", "pens"]
    engine.dispose()
    assert table("t", column("id"), schema="other").fullname == "other.t"


def opened(url, ignored=()):
    database = Database(url, url, list(ignored))
    asyncio.run(database.find_tables())
    return database


def test_a_database_sees_what_someone_else_committed(url, run):
    database = opened(url)
    before = asyncio.run(database.fingerprint())
    run("INSERT INTO pens VALUES (1, 'red')")
    assert changed_tables(before, asyncio.run(database.fingerprint())) == ["pens"]


def test_ignored_tables_are_left_out(url, run):
    assert set(asyncio.run(opened(url, ["cups"]).fingerprint())) == {"pens"}


def test_a_misspelled_ignored_table_is_an_error(url, run):
    with pytest.raises(RouteGuardError, match="no table is called cup. Found: cups, pens"):
        opened(url, ["cup"])


def test_having_nothing_to_check_is_an_error(url, run):
    with pytest.raises(RouteGuardError, match="no tables to check"):
        opened(url, ["cups", "pens"])


def test_an_empty_database_is_an_error(url):
    with pytest.raises(RouteGuardError, match="no tables to check"):
        opened(url)


def test_a_table_that_disappears_is_an_error_and_not_a_clean_result(url, run):
    database = opened(url)
    run("DROP TABLE pens")
    with pytest.raises(DatabaseUnreadable):
        asyncio.run(database.fingerprint())


def test_the_password_comes_from_the_test_url_and_the_driver_from_the_app():
    app = "postgresql+asyncpg://me:***@127.0.0.1/shop_test"
    url = Database("postgresql://me:made-up@localhost:5432/shop_test", app, []).url
    assert (url.drivername, url.password, url.host) == ("postgresql+asyncpg", "made-up", "localhost")


def test_a_driver_that_is_not_installed_is_an_error():
    url = "mysql+pymysql://me@localhost/shop_test"
    with pytest.raises(RouteGuardError, match="Can't check the database: .*pymysql"):
        opened(url)

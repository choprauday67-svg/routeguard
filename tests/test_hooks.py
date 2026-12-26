import asyncio

import pytest
from helpers import make_policy

from routeguard.errors import RouteGuardError
from routeguard.hooks import HookFailed, call, load_hooks

GOOD = """
from routeguard import hooks

@hooks.login
def login(user): return {}

@hooks.reset
def reset(): pass

@hooks.database_url
def url(): return "sqlite:///shop_test.db"

@hooks.resource("order")
def order(owner, marker): return {"order_id": 1}

@hooks.body("new_order")
async def new_order(user): return {"product": 1}
"""
POLICY = make_policy(
    {
        "POST /orders": {"body": "new_order", "allow": {"buyer": "any"}},
        "GET /orders/{order_id}": {"resource": "order", "allow": {"buyer": "own"}},
    }
)


@pytest.fixture
def load(tmp_path):
    def run(text: str):
        file = tmp_path / "hooks.py"
        file.write_text(text, encoding="utf-8")
        return load_hooks(file, POLICY)

    return run


def test_a_complete_hook_file_loads(load):
    hooks = load(GOOD)
    assert hooks.database_url() == "sqlite:///shop_test.db"
    assert set(hooks.resources) == {"order"} and set(hooks.bodies) == {"new_order"}


def test_loading_twice_starts_clean(load):
    load(GOOD)
    assert load(GOOD).login is not None


@pytest.mark.parametrize(
    "line",
    [
        "@hooks.login",
        "@hooks.reset",
        "@hooks.database_url",
        '@hooks.resource("order")',
        '@hooks.body("new_order")',
    ],
)
def test_a_missing_hook_is_named(load, line):
    with pytest.raises(RouteGuardError) as error:
        load(GOOD.replace(line, ""))
    assert line in str(error.value)


def test_a_list_with_owners_needs_a_resource_hook(tmp_path):
    file = tmp_path / "hooks.py"
    file.write_text(GOOD, encoding="utf-8")
    owned = {"GET /bills": {"list_of": "bill", "allow": {"buyer": "own"}}}
    with pytest.raises(RouteGuardError, match='@hooks.resource\\("bill"\\)'):
        load_hooks(file, make_policy(owned))
    load_hooks(file, make_policy({"GET /bills": {"list_of": "bill", "allow": {"admin": "any"}}}))


def test_two_hooks_for_the_same_thing_are_refused(load):
    with pytest.raises(RouteGuardError, match="two @hooks.login"):
        load(GOOD + "\n@hooks.login\ndef again(user): return {}\n")
    with pytest.raises(RouteGuardError, match='two @hooks.resource\\("order"\\)'):
        load(GOOD + '\n@hooks.resource("order")\ndef again(owner, marker): return {}\n')


def test_a_named_hook_without_a_name_is_explained(load):
    with pytest.raises(RouteGuardError, match="Give @hooks.resource a name"):
        load(GOOD.replace('@hooks.resource("order")', "@hooks.resource"))


def test_a_broken_or_missing_file_is_an_error(load, tmp_path):
    with pytest.raises(RouteGuardError) as error:
        load("raise ValueError('s3cret')")
    assert "ValueError" in str(error.value) and "s3cret" not in str(error.value)
    with pytest.raises(RouteGuardError, match="does not exist"):
        load_hooks(tmp_path / "nothing.py", POLICY)


def test_normal_and_async_hooks_can_be_called(load):
    hooks = load(GOOD)
    assert asyncio.run(call("login", hooks.login, None)) == {}
    assert asyncio.run(call("body", hooks.bodies["new_order"], None)) == {"product": 1}


def test_a_failing_hook_does_not_show_its_message():
    def fail():
        raise RuntimeError("s3cret")

    with pytest.raises(HookFailed) as error:
        asyncio.run(call("reset", fail))
    assert "RuntimeError" in str(error.value) and "s3cret" not in str(error.value)

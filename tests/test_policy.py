from pathlib import Path

import pytest
import yaml

from routeguard.discovery import Route
from routeguard.errors import RouteGuardError
from routeguard.policy import draft_policy, find_policy_problems, load_policy

ORDER = Route("GET", "/orders/{order_id}")
ME = Route("GET", "/me")
SOCKET = Route("WEBSOCKET", "/live", testable=False)


def valid() -> dict:
    return {
        "app": "shop.main:app",
        "hooks": "hooks.py",
        "auth_probe": "GET /me",
        "users": {"admin": {"role": "admin"}, "buyer_a": {"role": "buyer"}, "buyer_b": {"role": "buyer"}},
        "rules": {
            "GET /me": {"allow": {"admin": "any", "buyer": "any"}},
            "GET /orders/{order_id}": {"resource": "order", "allow": {"admin": "any", "buyer": "own"}},
        },
        "database": {"url_env": "ROUTEGUARD_DB_URL", "app_env": ["DATABASE_URL"]},
    }


def load(tmp_path: Path, content: dict | str):
    file = tmp_path / "routeguard.yaml"
    file.write_text(content if isinstance(content, str) else yaml.safe_dump(content), encoding="utf-8")
    return load_policy(file)


def test_a_valid_policy_loads(tmp_path):
    policy = load(tmp_path, valid())
    assert policy.rules[ORDER.key].allow == {"admin": "any", "buyer": "own"}
    assert find_policy_problems([ME, ORDER], policy) == []


@pytest.mark.parametrize(
    ("rule", "message"),
    [
        ({}, "exactly one of"),
        ({"public": False}, "exactly one of"),
        ({"public": True, "allow": {"admin": "any"}}, "exactly one of"),
        ({"skip": "webhook", "allow": {"admin": "any"}}, "exactly one of"),
        ({"skip": ""}, "skip"),
        ({"skip": "   "}, "skip"),
        ({"skip": "todo"}, "real reason"),
        ({"allow": {}}, "allow is empty"),
        ({"allow": {"buyer": "own"}}, "needs resource or list_of"),
        ({"allow": {"admin": "all"}}, "'any' or 'own'"),
        ({"allow": {"admn": "any"}}, "admn"),
        ({"alow": {"admin": "any"}}, "alow"),
        ({"public": "yes"}, "public"),
    ],
)
def test_a_wrong_rule_is_refused_and_named(tmp_path, rule, message):
    data = valid()
    data["rules"]["GET /me"] = rule
    with pytest.raises(RouteGuardError) as error:
        load(tmp_path, data)
    assert "GET /me" in str(error.value)
    assert message in str(error.value)


@pytest.mark.parametrize("key", ["/orders", "get /orders", "GET orders", "GET  /orders"])
def test_a_badly_written_route_name_is_refused(tmp_path, key):
    data = valid()
    data["rules"][key] = {"public": True}
    with pytest.raises(RouteGuardError, match="orders"):
        load(tmp_path, data)


def test_own_needs_two_users_with_the_role(tmp_path):
    data = valid()
    del data["users"]["buyer_b"]
    with pytest.raises(RouteGuardError, match="'own' needs two test users with the role buyer"):
        load(tmp_path, data)


def test_who_sees_everything(tmp_path):
    rules = load(tmp_path, valid() | {"auth_probe": "GET /me"}).rules
    order = rules[ORDER.key]
    assert order.own_roles == ["buyer"]
    assert [order.sees_everything(role) for role in ("admin", "buyer", "other", None)] == [
        True,
        False,
        False,
        False,
    ]


def test_an_unknown_top_level_field_is_refused(tmp_path):
    with pytest.raises(RouteGuardError, match="ruels"):
        load(tmp_path, valid() | {"ruels": {}})


def test_app_env_is_required(tmp_path):
    data = valid()
    data["database"]["app_env"] = []
    with pytest.raises(RouteGuardError, match="app_env"):
        load(tmp_path, data)


def test_the_same_rule_twice_is_refused(tmp_path):
    text = yaml.safe_dump(valid()).replace("rules:\n", "rules:\n  GET /me: {public: true}\n")
    with pytest.raises(RouteGuardError, match="'GET /me' appears twice"):
        load(tmp_path, text)


@pytest.mark.parametrize("text", ["", "just text", "a: [unclosed"])
def test_a_file_that_is_not_a_policy_is_refused(tmp_path, text):
    with pytest.raises(RouteGuardError):
        load(tmp_path, text)


def test_a_missing_file_suggests_init(tmp_path):
    with pytest.raises(RouteGuardError, match="routeguard init"):
        load_policy(tmp_path / "nothing.yaml")


def test_a_rule_for_a_missing_route_is_a_problem(tmp_path):
    assert find_policy_problems([ME], load(tmp_path, valid())) == [f"{ORDER.key}: the app has no such route"]


def test_an_untestable_route_needs_a_skip_reason(tmp_path):
    data = valid()
    data["rules"][SOCKET.key] = {"public": True}
    [problem] = find_policy_problems([ME, ORDER, SOCKET], load(tmp_path, data))
    assert "skip reason" in problem
    data["rules"][SOCKET.key] = {"skip": "Not supported yet"}
    assert find_policy_problems([ME, ORDER, SOCKET], load(tmp_path, data)) == []


def test_a_route_with_parameters_needs_a_resource(tmp_path):
    data = valid()
    data["rules"][ORDER.key] = {"allow": {"admin": "any"}}
    [problem] = find_policy_problems([ME, ORDER], load(tmp_path, data))
    assert ORDER.key in problem and "resource" in problem


def test_auth_probe_must_be_a_plain_route(tmp_path):
    [problem] = find_policy_problems([ME, ORDER], load(tmp_path, valid() | {"auth_probe": ORDER.key}))
    assert "without parameters" in problem


def test_an_unknown_auth_probe_is_a_problem(tmp_path):
    policy = load(tmp_path, valid() | {"auth_probe": "GET /nope"})
    assert find_policy_problems([ME, ORDER], policy) == ["auth_probe: the app has no route GET /nope"]


def test_the_draft_loads_and_every_rule_is_todo(tmp_path):
    routes = [ME, ORDER, SOCKET, Route("GET", '/odd"path\\{x}')]
    policy = load(tmp_path, draft_policy("shop.main:app", "TEST_URL", ["DATABASE_URL"], routes, tmp_path))
    assert list(policy.rules) == [route.key for route in routes]
    assert all(rule.is_todo for rule in policy.rules.values())
    assert policy.database.app_env == ["DATABASE_URL"]

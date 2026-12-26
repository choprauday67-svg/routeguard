"""Tests for find_unruled_routes, the function Uday writes."""

from routeguard.discovery import Route
from routeguard.policy import Policy, find_unruled_routes

HEALTH = Route("GET", "/health")
LIST_ORDERS = Route("GET", "/orders")
CREATE_ORDER = Route("POST", "/orders")
WEBHOOK = Route("POST", "/webhooks/payment")


def policy_with(rules: dict) -> Policy:
    return Policy.model_validate(
        {
            "app": "shop.main:app",
            "hooks": "hooks.py",
            "auth_probe": "GET /me",
            "users": {"admin": {"role": "admin"}},
            "rules": rules,
            "database": {"url_env": "ROUTEGUARD_DB_URL", "app_env": ["DATABASE_URL"]},
        }
    )


def test_a_route_without_a_rule_is_returned():
    policy = policy_with({"GET /health": {"public": True}})
    assert find_unruled_routes([HEALTH, LIST_ORDERS], policy) == [LIST_ORDERS]


def test_allow_public_and_skip_all_count_as_rules():
    policy = policy_with(
        {
            "GET /health": {"public": True},
            "GET /orders": {"allow": {"admin": "any"}},
            "POST /webhooks/payment": {"skip": "Signed webhook"},
        }
    )
    assert find_unruled_routes([HEALTH, LIST_ORDERS, WEBHOOK], policy) == []


def test_todo_does_not_count_as_a_rule():
    policy = policy_with({"GET /health": {"public": True}, "GET /orders": {"allow": "TODO"}})
    assert find_unruled_routes([HEALTH, LIST_ORDERS], policy) == [LIST_ORDERS]


def test_a_rule_for_one_method_does_not_cover_another():
    policy = policy_with({"GET /orders": {"allow": {"admin": "any"}}})
    assert find_unruled_routes([LIST_ORDERS, CREATE_ORDER], policy) == [CREATE_ORDER]


def test_the_order_of_the_routes_is_kept():
    routes = [WEBHOOK, HEALTH, CREATE_ORDER, LIST_ORDERS]
    assert find_unruled_routes(routes, policy_with({})) == routes


def test_no_routes_gives_an_empty_list():
    assert find_unruled_routes([], policy_with({"GET /health": {"public": True}})) == []

from helpers import make_policy

from routeguard.discovery import Route
from routeguard.planner import make_plan

ORDER = Route("GET", "/orders/{order_id}")
ORDERS = Route("GET", "/orders")


def summary(plan):
    return [(case.user and case.user.name, case.expected.value, case.owner.name) for case in plan.cases]


def test_every_role_is_tried_once_and_allowed_cases_come_first():
    plan = make_plan([ORDERS], make_policy({ORDERS.key: {"allow": {"clerk": "any"}}}))
    assert summary(plan) == [
        ("clerk", "allow", "clerk"),
        ("admin", "deny", "clerk"),
        ("buyer_a", "deny", "clerk"),
        (None, "deny", "clerk"),
    ]
    assert plan.not_tested == []


def test_objects_belong_to_the_role_that_can_own_them():
    rule = {"resource": "order", "allow": {"admin": "any", "buyer": "own"}}
    plan = make_plan([ORDER], make_policy({ORDER.key: rule}))
    assert summary(plan) == [
        ("admin", "allow", "buyer_a"),
        ("buyer_a", "allow", "buyer_a"),
        ("clerk", "deny", "buyer_a"),
        (None, "deny", "buyer_a"),
    ]
    assert plan.not_tested == [(ORDER.key, "buyer using someone else's order")]


def test_two_owning_roles_each_get_their_own_object():
    rule = {"resource": "order", "allow": {"clerk": "own", "buyer": "own"}}
    plan = make_plan([ORDER], make_policy({ORDER.key: rule}))
    assert summary(plan)[:2] == [("clerk", "allow", "clerk"), ("buyer_a", "allow", "buyer_a")]


def test_list_contents_are_reported_as_not_tested():
    rule = {"list_of": "order", "allow": {"admin": "any", "buyer": "own"}}
    plan = make_plan([ORDERS], make_policy({ORDERS.key: rule}))
    assert plan.not_tested == [(ORDERS.key, "whose order records the list contains")]


def test_a_public_route_is_tried_logged_out_and_a_skipped_one_is_not_tried():
    routes = [Route("GET", "/health"), Route("POST", "/hook")]
    policy = make_policy({"GET /health": {"public": True}, "POST /hook": {"skip": "Signed"}})
    assert summary(make_plan(routes, policy)) == [(None, "allow", "admin")]

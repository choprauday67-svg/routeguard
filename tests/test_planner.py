from helpers import make_policy

from routeguard.discovery import Route
from routeguard.planner import make_plan

ORDER = Route("GET", "/orders/{order_id}")
ORDERS = Route("GET", "/orders")
NOTE = Route("GET", "/orders/{order_id}/items/{item_id}/notes/{note_id}")


def summary(plan):
    return [(case.user and case.user.name, case.expected.value, case.owner.name) for case in plan]


def test_every_role_is_tried_once_and_allowed_cases_come_first():
    plan = make_plan([ORDERS], make_policy({ORDERS.key: {"allow": {"clerk": "any"}}}))
    assert summary(plan) == [
        ("clerk", "allow", "clerk"),
        ("admin", "deny", "clerk"),
        ("buyer_a", "deny", "clerk"),
        (None, "deny", "clerk"),
    ]


def test_an_owner_is_tried_on_their_own_and_on_someone_elses_object():
    rule = {"resource": "order", "allow": {"admin": "any", "buyer": "own"}}
    plan = make_plan([ORDER], make_policy({ORDER.key: rule}))
    assert summary(plan) == [
        ("admin", "allow", "buyer_a"),
        ("buyer_a", "allow", "buyer_a"),
        ("buyer_a", "deny", "buyer_b"),
        ("clerk", "deny", "buyer_a"),
        (None, "deny", "buyer_a"),
    ]
    assert plan[2].who == "buyer, someone else's order"


def test_each_later_part_of_a_path_is_swapped_but_never_the_first():
    rule = {"resource": "note", "allow": {"buyer": "own"}}
    plan = make_plan([NOTE], make_policy({NOTE.key: rule}))
    mixed = [case for case in plan if case.swap]
    assert [(c.swap, c.owner.name, c.swap_owner.name, c.expected.value) for c in mixed] == [
        ("item_id", "buyer_a", "buyer_b", "deny"),
        ("note_id", "buyer_a", "buyer_b", "deny"),
    ]
    assert mixed[0].who == "buyer, own path but someone else's item_id"


def test_two_owning_roles_each_get_their_own_cases():
    users = {f"{role}_{n}": {"role": role} for role in ("clerk", "buyer") for n in "ab"}
    rule = {"resource": "order", "allow": {"clerk": "own", "buyer": "own"}}
    plan = make_plan([ORDER], make_policy({ORDER.key: rule}, users=users))
    assert summary(plan)[:4] == [
        ("clerk_a", "allow", "clerk_a"),
        ("buyer_a", "allow", "buyer_a"),
        ("clerk_a", "deny", "clerk_b"),
        ("buyer_a", "deny", "buyer_b"),
    ]


def test_a_list_is_asked_for_by_both_owners():
    rule = {"list_of": "order", "allow": {"admin": "any", "buyer": "own"}}
    plan = make_plan([ORDERS], make_policy({ORDERS.key: rule}))
    allowed = [case.user.name for case in plan if case.expected == "allow"]
    assert allowed == ["admin", "buyer_a", "buyer_b"]


def test_a_public_route_is_tried_logged_out_and_a_skipped_one_is_not_tried():
    routes = [Route("GET", "/health"), Route("POST", "/hook")]
    policy = make_policy({"GET /health": {"public": True}, "POST /hook": {"skip": "Signed"}})
    plan = make_plan(routes, policy)
    assert summary(plan) == [(None, "allow", "admin")]


def test_only_someone_elses_object_has_a_rightful_owner():
    rule = {"resource": "note", "allow": {"admin": "any", "buyer": "own"}}
    plan = make_plan([NOTE], make_policy({NOTE.key: rule}))
    assert [case.rightful_owner and case.rightful_owner.name for case in plan] == [
        None,  # admin
        None,  # buyer, own note
        "buyer_b",
        "buyer_b",  # one mixed path for each later parameter
        "buyer_b",
        None,  # clerk
        None,  # logged out
    ]

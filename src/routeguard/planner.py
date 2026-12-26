"""Turn the policy into a list of requests to try."""

from dataclasses import dataclass, field

from routeguard.discovery import Route
from routeguard.oracle import Expected
from routeguard.policy import Policy, Rule


@dataclass(frozen=True)
class TestUser:
    __test__ = False  # the name starts with "Test", but pytest should not collect it

    name: str
    role: str


@dataclass(frozen=True)
class Case:
    """One kind of user trying one route. `user` is None for a logged-out visitor."""

    route: Route
    rule: Rule
    user: TestUser | None
    expected: Expected
    owner: TestUser  # who the test object belongs to

    @property
    def who(self) -> str:
        return self.user.role if self.user else "logged out"


@dataclass
class Plan:
    cases: list[Case] = field(default_factory=list)
    not_tested: list[tuple[str, str]] = field(default_factory=list)  # route key, what is missing


def make_plan(routes: list[Route], policy: Policy) -> Plan:
    """Every role once per route, plus a logged-out visitor. Allowed cases come first in each route."""
    users = [TestUser(name, user.role) for name, user in policy.users.items()]
    one_per_role: dict[str, TestUser] = {}
    for user in users:
        one_per_role.setdefault(user.role, user)

    plan = Plan()
    for route in routes:
        rule = policy.rules[route.key]
        if rule.skip:
            continue
        if rule.public:
            plan.cases.append(Case(route, rule, None, Expected.ALLOW, users[0]))
            continue

        # A test object belongs to someone who may own one, if the rule mentions owners at all.
        owners = [u for role, u in one_per_role.items() if rule.allow.get(role) == "own"]
        allowed = [u for role, u in one_per_role.items() if role in rule.allow]
        owner = (owners or allowed)[0]
        for user in allowed:
            own_object = user if user in owners else owner
            plan.cases.append(Case(route, rule, user, Expected.ALLOW, own_object))
        for user in [*(u for u in one_per_role.values() if u not in allowed), None]:
            plan.cases.append(Case(route, rule, user, Expected.DENY, owner))

        for user in owners:
            if rule.resource:
                plan.not_tested.append((route.key, f"{user.role} using someone else's {rule.resource}"))
        if rule.list_of:
            plan.not_tested.append((route.key, f"whose {rule.list_of} records the list contains"))
    return plan

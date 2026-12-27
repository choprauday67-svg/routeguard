"""Turn the policy into a list of requests to try."""

from dataclasses import dataclass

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
    """One user trying one route. `user` is None for a logged-out visitor."""

    route: Route
    rule: Rule
    user: TestUser | None
    expected: Expected
    owner: TestUser  # who the test object belongs to
    swap: str | None = None  # a path parameter to take from an object of `swap_owner` instead
    swap_owner: TestUser | None = None

    @property
    def who(self) -> str:
        if self.user is None:
            return "logged out"
        if self.swap:
            return f"{self.user.role}, own path but someone else's {self.swap}"
        if self.rightful_owner:
            return f"{self.user.role}, someone else's {self.rule.resource}"
        if self.rule.own_roles and self.user == self.owner and self.user.role not in self.rule.allow:
            return f"{self.user.role}, their own {self.rule.resource}"
        return self.user.role

    @property
    def is_own_list(self) -> bool:
        """Whether this case asks for a list that must hold only the user's own objects."""
        return bool(
            self.rule.list_of
            and self.expected is Expected.ALLOW
            and self.user is not None
            and self.user.role in self.rule.own_roles
        )

    @property
    def rightful_owner(self) -> TestUser | None:
        """For someone trying to use another user's object: that other user."""
        if self.expected is Expected.ALLOW or self.user is None or self.user.role not in self.rule.own_roles:
            return None
        return self.swap_owner or self.owner


def make_plan(routes: list[Route], policy: Policy) -> list[Case]:
    """What to try, with the allowed cases first in each route.

    Users with the same role are interchangeable, so one of them stands for the role. A second one is
    used only as the "someone else" of an `own` rule.
    """
    by_role: dict[str, list[TestUser]] = {}
    for name, user in policy.users.items():
        by_role.setdefault(user.role, []).append(TestUser(name, user.role))
    anyone = next(iter(by_role.values()))[0]

    cases: list[Case] = []
    for route in routes:
        rule = policy.rules[route.key]
        if rule.skip:
            continue
        if rule.public:
            cases.append(Case(route, rule, None, Expected.ALLOW, anyone))
        else:
            cases += _allowed(route, rule, by_role)
            cases += _denied(route, rule, by_role)

    return cases


def _usual_owner(rule: Rule, by_role: dict[str, list[TestUser]]) -> TestUser:
    """An object belongs to someone who may own one, if the rule mentions owners at all."""
    roles = rule.own_roles or [role for role in by_role if role in rule.allow]
    return by_role[roles[0]][0]


def _allowed(route: Route, rule: Rule, by_role: dict[str, list[TestUser]]) -> list[Case]:
    cases = []
    for role, users in by_role.items():
        if role in rule.own_roles:
            # For a list, the second user proves that their object exists and could have been leaked.
            for user in users[: 2 if rule.list_of else 1]:
                cases.append(Case(route, rule, user, Expected.ALLOW, user))
        elif role in rule.allow:
            cases.append(Case(route, rule, users[0], Expected.ALLOW, _usual_owner(rule, by_role)))
    return cases


def _denied(route: Route, rule: Rule, by_role: dict[str, list[TestUser]]) -> list[Case]:
    cases = []
    if rule.resource:
        for role in rule.own_roles:
            user, other = by_role[role][:2]
            cases.append(Case(route, rule, user, Expected.DENY, other))
            for name in route.parameters[1:]:
                cases.append(Case(route, rule, user, Expected.DENY, user, swap=name, swap_owner=other))
    owner = _usual_owner(rule, by_role)
    for user in (users[0] for role, users in by_role.items() if role not in rule.allow):
        cases.append(Case(route, rule, user, Expected.DENY, owner))
        if rule.resource and rule.own_roles:
            # An ownership check may refuse first and hide that nothing checks the role.
            cases.append(Case(route, rule, user, Expected.DENY, user))
    return [*cases, Case(route, rule, None, Expected.DENY, owner)]

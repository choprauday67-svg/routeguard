"""Read routeguard.yaml and check it against the app's routes."""

from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StringConstraints,
    ValidationError,
    model_validator,
)

from routeguard.discovery import Route
from routeguard.errors import RouteGuardError

TODO = "TODO"

Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
RouteKey = Annotated[str, StringConstraints(pattern=r"^[A-Z]+ /\S*$")]
ImportPath = Annotated[str, StringConstraints(pattern=r"^[A-Za-z_][\w.]*:[A-Za-z_][\w.]*$")]


class _Strict(BaseModel):
    """Unknown fields are errors: a misspelled field must not be ignored."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class User(_Strict):
    role: Text


class Rule(_Strict):
    """What the policy says about one route. Exactly one of `allow`, `public` and `skip` is set."""

    allow: Literal["TODO"] | dict[str, Literal["any", "own"]] | None = None
    public: StrictBool = False
    skip: Text | None = None
    resource: Text | None = None
    list_of: Text | None = None
    body: Text | None = None

    @property
    def is_todo(self) -> bool:
        """True while the rule is still the placeholder written by `routeguard init`."""
        return self.allow == TODO

    @property
    def own_roles(self) -> list[str]:
        """Roles that may only use their own objects."""
        return (
            [role for role, access in self.allow.items() if access == "own"]
            if isinstance(self.allow, dict)
            else []
        )

    def sees_everything(self, role: str | None) -> bool:
        """Whether this role may see anyone's data here. The role is None for a logged-out visitor."""
        return self.public or (isinstance(self.allow, dict) and self.allow.get(role) == "any")

    @model_validator(mode="after")
    def _check(self) -> "Rule":
        if [self.allow is not None, self.public, self.skip is not None].count(True) != 1:
            raise ValueError("use exactly one of: allow, public: true, skip")
        if self.skip is not None and self.skip.upper() == TODO:
            raise ValueError("skip needs a real reason")
        if self.allow == {}:
            raise ValueError("allow is empty; list at least one role")
        if (
            isinstance(self.allow, dict)
            and "own" in self.allow.values()
            and not (self.resource or self.list_of)
        ):
            raise ValueError("'own' needs resource or list_of, to know which object is meant")
        return self


class Database(_Strict):
    url_env: Text
    app_env: list[Text] = Field(min_length=1)
    ignore_tables: list[Text] = []


class Guard(_Strict):
    call: ImportPath
    returns: Text | None = None
    deny_status: list[Annotated[int, Field(ge=400, le=499)]] = Field(default=[403], min_length=1)


class Mutate(_Strict):
    guards: list[Guard] = []


class Policy(_Strict):
    app: ImportPath
    hooks: Text
    auth_probe: Literal["TODO"] | RouteKey
    login_page: Annotated[str, StringConstraints(pattern=r"^/\S*$")] | None = None
    users: dict[str, User]
    rules: dict[RouteKey, Rule]
    database: Database
    mutate: Mutate = Mutate()

    @model_validator(mode="after")
    def _roles_exist(self) -> "Policy":
        known = {user.role for user in self.users.values()}
        for key, rule in self.rules.items():
            if isinstance(rule.allow, dict) and (unknown := sorted(set(rule.allow) - known)):
                raise ValueError(f"{key}: no test user has the role {', '.join(unknown)}")
            for role in rule.own_roles:
                if sum(user.role == role for user in self.users.values()) < 2:
                    raise ValueError(f"{key}: 'own' needs two test users with the role {role}")
        return self


def find_unruled_routes(routes: list[Route], policy: Policy) -> list[Route]:
    """Return the routes that have no rule, or whose rule is still TODO, in the order given."""
    unruled = []
    for route in routes:
        rule = policy.rules.get(route.key)
        if rule is None or rule.is_todo:
            unruled.append(route)
    return unruled


def find_policy_problems(routes: list[Route], policy: Policy) -> list[str]:
    """Mistakes that only show when the policy is compared with the app, apart from missing rules."""
    by_key = {route.key: route for route in routes}
    problems = [f"{key}: the app has no such route" for key in policy.rules if key not in by_key]
    for key, rule in policy.rules.items():
        if key in by_key and not by_key[key].testable and not rule.is_todo and rule.skip is None:
            problems.append(f"{key}: this kind of route can't be tested yet, so it needs a skip reason")
        elif key in by_key and "{" in key and not (rule.is_todo or rule.skip or rule.resource):
            problems.append(f"{key}: needs a resource, to fill in the values in its path")
    if policy.auth_probe == TODO:
        problems.append("auth_probe is still TODO")
    elif policy.auth_probe not in by_key:
        problems.append(f"auth_probe: the app has no route {policy.auth_probe}")
    elif "{" in policy.auth_probe or not by_key[policy.auth_probe].testable:
        problems.append(
            f"auth_probe: {policy.auth_probe} can't be used; choose a plain route without parameters"
        )
    if not policy.users:
        problems.append("users is empty; add at least one test user for each role")
    return problems


class _Loader(yaml.SafeLoader):
    """Plain YAML keeps the last of two equal keys without a word. Here that is an error."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        seen = set()
        for key_node, _ in node.value:
            if isinstance(key_node, yaml.ScalarNode):
                if key_node.value in seen:
                    line = key_node.start_mark.line + 1
                    raise RouteGuardError(f"line {line}: '{key_node.value}' appears twice")
                seen.add(key_node.value)
        return super().construct_mapping(node, deep)


def load_policy(path: Path) -> Policy:
    try:
        data = yaml.load(path.read_text(encoding="utf-8"), Loader=_Loader)  # a SafeLoader subclass
    except FileNotFoundError:
        raise RouteGuardError(f"{path} does not exist. Create it with: routeguard init") from None
    except (OSError, UnicodeDecodeError) as exc:
        raise RouteGuardError(f"{path} can't be read: {exc}") from None
    except yaml.YAMLError as exc:
        raise RouteGuardError(f"{path} is not valid YAML: {exc}") from None
    except RouteGuardError as exc:
        raise RouteGuardError(f"{path}, {exc}") from None
    try:
        return Policy.model_validate(data)
    except ValidationError as exc:
        lines = [f"  {' > '.join(map(str, e['loc'])) or 'file'}: {e['msg']}" for e in exc.errors()]
        raise RouteGuardError("\n".join([f"{path} has mistakes:", *lines])) from None


def draft_policy(app: str, url_env: str, app_env: list[str], routes: list[Route], root: Path) -> str:
    """The text `routeguard init` writes. It says where each route is, and nothing about who may use it."""
    lines = [
        "# Draft written by `routeguard init`. Replace every TODO with how the app SHOULD work.",
        "# Don't copy the answers from the code: if the code is wrong, the policy would be wrong too.",
        "",
        f"app: {_quote(app)}",
        'hooks: "routeguard_hooks.py"',
        "auth_probe: TODO    # a route that works for every logged-in user",
        "",
        "users: {}",
        "#  admin: { role: admin }",
        "#  buyer_a: { role: buyer }",
        "#  buyer_b: { role: buyer }",
        "",
        "rules:",
    ]
    for route in routes:
        lines.append(f"  {_quote(route.key)}:{_comment(route, root)}")
        lines.append("    allow: TODO")
    lines += [
        "",
        "database:",
        f"  url_env: {_quote(url_env)}",
        f"  app_env: [{', '.join(map(_quote, app_env))}]",
        "  ignore_tables: []",
        "",
    ]
    return "\n".join(lines)


def _quote(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _comment(route: Route, root: Path) -> str:
    notes = []
    if route.file:
        file = Path(route.file)
        notes.append(
            f"{file.relative_to(root).as_posix() if file.is_relative_to(root) else file.name}:{route.line}"
        )
    if not route.testable:
        notes.append("can't be tested yet: use skip with a reason")
    return f"    # {'; '.join(notes)}" if notes else ""

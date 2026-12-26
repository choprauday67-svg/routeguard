"""The functions a user writes in routeguard_hooks.py: log in, create test data, reset.

from routeguard import hooks

@hooks.login
def login_as(user): ...
"""

import importlib.util
import inspect
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from routeguard.errors import RouteGuardError
from routeguard.policy import Policy
from routeguard.safety import describe_error

Hook = Callable[..., Any]


@dataclass
class Hooks:
    login: Hook | None = None
    reset: Hook | None = None
    database_url: Hook | None = None
    resources: dict[str, Hook] = field(default_factory=dict)
    bodies: dict[str, Hook] = field(default_factory=dict)


class HookFailed(Exception):
    """A hook raised an error or returned something unusable. The case is then inconclusive."""


_registered = Hooks()


def login(function: Hook) -> Hook:
    return _register_one("login", function)


def reset(function: Hook) -> Hook:
    return _register_one("reset", function)


def database_url(function: Hook) -> Hook:
    return _register_one("database_url", function)


def resource(name: str) -> Callable[[Hook], Hook]:
    return _register_named(_registered.resources, "resource", name)


def body(name: str) -> Callable[[Hook], Hook]:
    return _register_named(_registered.bodies, "body", name)


def _register_one(kind: str, function: Hook) -> Hook:
    if getattr(_registered, kind) is not None:
        raise RouteGuardError(f"The hook file has two @hooks.{kind} functions")
    setattr(_registered, kind, function)
    return function


def _register_named(place: dict[str, Hook], kind: str, name: str) -> Callable[[Hook], Hook]:
    if not isinstance(name, str):
        raise RouteGuardError(f'Give @hooks.{kind} a name, as in @hooks.{kind}("order")')

    def register(function: Hook) -> Hook:
        if name in place:
            raise RouteGuardError(f'The hook file has two @hooks.{kind}("{name}") functions')
        place[name] = function
        return function

    return register


def load_hooks(path: Path, policy: Policy) -> Hooks:
    """Run the hook file and check that it has everything the policy needs. Import the app first."""
    global _registered
    if not path.is_file():
        raise RouteGuardError(f"The hook file {path} does not exist")
    _registered = Hooks()
    spec = importlib.util.spec_from_file_location("routeguard_user_hooks", path)
    try:
        spec.loader.exec_module(importlib.util.module_from_spec(spec))
    except RouteGuardError:
        raise
    except (Exception, SystemExit) as exc:
        raise RouteGuardError(f"Running {path} failed: {describe_error(exc)}") from None

    missing = [
        f"@hooks.{kind}" for kind in ("login", "reset", "database_url") if not getattr(_registered, kind)
    ]
    for rule in policy.rules.values():
        for name in (rule.resource, rule.list_of if rule.own_roles else None):
            if name and name not in _registered.resources:
                missing.append(f'@hooks.resource("{name}")')
        if rule.body and rule.body not in _registered.bodies:
            missing.append(f'@hooks.body("{rule.body}")')
    if missing:
        raise RouteGuardError(f"{path} is missing: {', '.join(dict.fromkeys(missing))}")
    return _registered


async def call(what: str, hook: Hook, *args: Any) -> Any:
    """Call a normal or async hook. Its error message is left out, because it may contain secrets."""
    try:
        result = hook(*args)
        return await result if inspect.isawaitable(result) else result
    except Exception as exc:
        raise HookFailed(f"the {what} hook failed: {describe_error(exc)}") from None

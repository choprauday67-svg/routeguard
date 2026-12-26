"""Decide what a response proves. This is the heart of RouteGuard, so it knows nothing about HTTP clients."""

from enum import StrEnum


class Expected(StrEnum):
    """What the policy says should happen."""

    ALLOW = "allow"
    DENY = "deny"


class ResponseClass(StrEnum):
    """What one response shows, looked at on its own."""

    EXECUTED = "executed"
    BLOCKED = "blocked"
    NOT_FOUND = "not_found"
    UNCLEAR = "unclear"


class Outcome(StrEnum):
    PASS = "pass"
    OVER_RESTRICTED = "over_restricted"
    ACCESS_ALLOWED = "access_allowed"
    DATA_CHANGED = "data_changed"
    INCONCLUSIVE = "inconclusive"

    @property
    def is_finding(self) -> bool:
        return self in (Outcome.OVER_RESTRICTED, Outcome.ACCESS_ALLOWED, Outcome.DATA_CHANGED)


def classify(status: int, redirects_to_login: bool) -> ResponseClass:
    """Sort a status code by what it shows about permissions."""
    if 200 <= status < 300:
        return ResponseClass.EXECUTED
    if status in (401, 403):
        return ResponseClass.BLOCKED
    if 300 <= status < 400 and redirects_to_login:
        return ResponseClass.BLOCKED
    if status == 404:
        return ResponseClass.NOT_FOUND
    return ResponseClass.UNCLEAR


def decide(expected: Expected, response: ResponseClass, db_changed: bool, control_ok: bool) -> Outcome:
    """Compare a response with the policy.

    `control_ok` means another user who is allowed to use this route succeeded, so the route works
    and its object exists.
    """
    blocked = response is ResponseClass.BLOCKED or (response is ResponseClass.NOT_FOUND and control_ok)

    if expected is Expected.ALLOW:
        if response is ResponseClass.EXECUTED:
            return Outcome.PASS
        return Outcome.OVER_RESTRICTED if blocked else Outcome.INCONCLUSIVE

    if response is ResponseClass.EXECUTED:
        return Outcome.ACCESS_ALLOWED
    if db_changed:
        return Outcome.DATA_CHANGED
    if blocked and control_ok:
        return Outcome.PASS
    return Outcome.INCONCLUSIVE

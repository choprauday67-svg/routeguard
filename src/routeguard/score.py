"""The Access Score: how many forbidden actions are proven blocked, and would the tests notice a hole?"""

from dataclasses import dataclass
from enum import StrEnum

from routeguard.oracle import FINDINGS, Expected, Outcome
from routeguard.runner import Result


class State(StrEnum):
    SCORED = "scored"
    NOT_SAFE = "not_safe"
    INCOMPLETE = "incomplete"
    PARTIAL = "partial"
    NO_SCORE = "no_score"


@dataclass(frozen=True)
class Score:
    state: State
    value: int | None = None
    limited_by: str | None = None


def access_score(open_holes: int, unruled: int, passed: int, total: int, caught: int, missed: int) -> Score:
    """The lower of the two percentages, or the reason there is no score.

    Verified is passed / total. Test strength is caught / (caught + missed).
    """
    if open_holes:
        return Score(State.NOT_SAFE)
    if unruled:
        return Score(State.INCOMPLETE)
    if not total:
        return Score(State.NO_SCORE)
    if not caught + missed:
        return Score(State.PARTIAL)
    verified = percent(passed, total)
    strength = percent(caught, caught + missed)
    if verified == strength:
        return Score(State.SCORED, verified)
    return Score(
        State.SCORED, min(verified, strength), "test_strength" if strength < verified else "verified"
    )


def percent(part: int, whole: int) -> int:
    """Rounded down with whole numbers only, so 99.9% is 99. Rounding a float could turn it into 100."""
    return 100 * part // whole


@dataclass(frozen=True)
class Boundaries:
    """A boundary is one thing that one kind of user must not do."""

    passed: int
    total: int
    open_holes: int


def count_boundaries(results: list[Result]) -> Boundaries:
    """Cases with the same route and the same kind of user count once, and only if all of them pass."""
    groups: dict[tuple[str, str], list[Result]] = {}
    for result in results:
        groups.setdefault((result.case.route.key, result.case.who), []).append(result)
    # An own list is allowed, but seeing other people's objects in it is not.
    boundaries = [
        group
        for group in groups.values()
        if any(r.case.expected is Expected.DENY or r.case.is_own_list for r in group)
    ]
    return Boundaries(
        passed=sum(all(r.outcome is Outcome.PASS for r in group) for group in boundaries),
        total=len(boundaries),
        open_holes=sum(any(is_hole(r) for r in group) for group in groups.values()),
    )


def is_hole(result: Result) -> bool:
    return result.outcome.is_finding and FINDINGS[result.outcome][0] == "HIGH"

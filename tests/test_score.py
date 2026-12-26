import itertools

import pytest

from routeguard.discovery import Route
from routeguard.oracle import Expected, Outcome
from routeguard.planner import Case, TestUser
from routeguard.policy import Rule
from routeguard.runner import Result
from routeguard.score import Score, State, access_score, count_boundaries

ANNA, BEN = TestUser("anna", "buyer"), TestUser("ben", "buyer")
CLEAN = {"open_holes": 0, "unruled": 0, "passed": 10, "total": 10, "caught": 10, "missed": 0}


def score(**changes) -> Score:
    return access_score(**(CLEAN | changes))


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({}, Score(State.SCORED, 100)),
        ({"caught": 6, "missed": 4}, Score(State.SCORED, 60, "test_strength")),
        ({"passed": 5, "caught": 6, "missed": 4}, Score(State.SCORED, 50, "verified")),
        ({"passed": 6, "caught": 6, "missed": 4}, Score(State.SCORED, 60)),
        ({"passed": 0}, Score(State.SCORED, 0, "verified")),
        ({"caught": 0, "missed": 3}, Score(State.SCORED, 0, "test_strength")),
        ({"caught": 0}, Score(State.PARTIAL)),
        ({"passed": 0, "total": 0}, Score(State.NO_SCORE)),
        ({"passed": 0, "total": 0, "caught": 0}, Score(State.NO_SCORE)),
        ({"unruled": 3}, Score(State.INCOMPLETE)),
        ({"unruled": 3, "open_holes": 1}, Score(State.NOT_SAFE)),
    ],
)
def test_access_score(changes, expected):
    assert score(**changes) == expected


def test_a_hole_removes_the_score_whatever_else_is_true():
    for unruled, passed, caught, missed in itertools.product((0, 1), (0, 10), (0, 10), (0, 10)):
        result = score(open_holes=1, unruled=unruled, passed=passed, caught=caught, missed=missed)
        assert result == Score(State.NOT_SAFE)


def test_almost_perfect_is_never_shown_as_100():
    assert score(passed=999, total=1000).value == 99
    assert score(caught=999, missed=1).value == 99
    huge = 10**18  # a float would round this up to 100
    assert score(passed=huge - 1, total=huge).value == 99


def test_losing_a_useful_test_never_raises_the_score():
    """Without its test, a CAUGHT or MASKED removal turns into a MISSED one."""
    for caught, missed in itertools.product(range(1, 15), range(15)):
        before = score(caught=caught, missed=missed).value
        assert score(caught=caught - 1, missed=missed + 1).value <= before
        assert score(caught=caught, missed=missed + 1).value <= before


def result(user, outcome, expected=Expected.DENY, rule=None, path="/x"):
    rule = rule or Rule(allow={"admin": "any"})
    return Result(Case(Route("GET", path), rule, user, expected, BEN), outcome, "")


def test_an_inconclusive_boundary_counts_as_not_verified():
    results = [result(ANNA, Outcome.PASS), result(None, Outcome.INCONCLUSIVE)]
    counted = count_boundaries(results)
    assert (counted.passed, counted.total, counted.open_holes) == (1, 2, 0)


def test_allowed_users_are_not_boundaries():
    counted = count_boundaries([result(ANNA, Outcome.PASS, Expected.ALLOW)])
    assert (counted.passed, counted.total) == (0, 0)


@pytest.mark.parametrize(
    ("second", "expected"),
    [(Outcome.PASS, (1, 1, 0)), (Outcome.INCONCLUSIVE, (0, 1, 0)), (Outcome.DATA_LEAKED, (0, 1, 1))],
)
def test_an_own_list_is_one_boundary_for_both_owners(second, expected):
    rule = Rule(list_of="order", allow={"buyer": "own"})
    results = [
        result(ANNA, Outcome.PASS, Expected.ALLOW, rule),
        result(BEN, second, Expected.ALLOW, rule),
    ]
    counted = count_boundaries(results)
    assert (counted.passed, counted.total, counted.open_holes) == expected


def test_a_leak_to_an_allowed_user_is_a_hole_although_it_is_no_boundary():
    counted = count_boundaries([result(ANNA, Outcome.DATA_LEAKED, Expected.ALLOW)])
    assert (counted.total, counted.open_holes) == (0, 1)


def test_over_restriction_is_not_a_hole():
    counted = count_boundaries([result(ANNA, Outcome.OVER_RESTRICTED, Expected.ALLOW)])
    assert counted.open_holes == 0

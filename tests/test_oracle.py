"""Every row of the two tables in section 5 of the spec."""

from itertools import product

import pytest

from routeguard.oracle import Expected, Outcome, ResponseClass, classify, decide, with_leak

ALLOW, DENY = Expected.ALLOW, Expected.DENY
EXECUTED, BLOCKED = ResponseClass.EXECUTED, ResponseClass.BLOCKED
NOT_FOUND, UNCLEAR = ResponseClass.NOT_FOUND, ResponseClass.UNCLEAR
YES_NO = (True, False)


@pytest.mark.parametrize(
    ("status", "to_login", "expected"),
    [
        (200, False, EXECUTED),
        (201, False, EXECUTED),
        (204, False, EXECUTED),
        (299, False, EXECUTED),
        (401, False, BLOCKED),
        (403, False, BLOCKED),
        (302, True, BLOCKED),
        (302, False, UNCLEAR),
        (304, False, UNCLEAR),
        (404, False, NOT_FOUND),
        (199, False, UNCLEAR),
        *((status, False, UNCLEAR) for status in (400, 402, 405, 409, 410, 422, 429, 500, 502, 503)),
        # The flag only means something on a redirect.
        (500, True, UNCLEAR),
        (200, True, EXECUTED),
    ],
)
def test_classify(status, to_login, expected):
    assert classify(status, to_login) is expected


# expected, response, database changed, control succeeded -> outcome. "Any" is written as both values.
TABLE = [
    (ALLOW, EXECUTED, YES_NO, YES_NO, Outcome.PASS),
    (ALLOW, BLOCKED, YES_NO, YES_NO, Outcome.OVER_RESTRICTED),
    (ALLOW, NOT_FOUND, YES_NO, (True,), Outcome.OVER_RESTRICTED),
    (ALLOW, NOT_FOUND, YES_NO, (False,), Outcome.INCONCLUSIVE),
    (ALLOW, UNCLEAR, YES_NO, YES_NO, Outcome.INCONCLUSIVE),
    (DENY, EXECUTED, YES_NO, YES_NO, Outcome.ACCESS_ALLOWED),
    (DENY, BLOCKED, (True,), YES_NO, Outcome.DATA_CHANGED),
    (DENY, NOT_FOUND, (True,), YES_NO, Outcome.DATA_CHANGED),
    (DENY, UNCLEAR, (True,), YES_NO, Outcome.DATA_CHANGED),
    (DENY, BLOCKED, (False,), (True,), Outcome.PASS),
    (DENY, NOT_FOUND, (False,), (True,), Outcome.PASS),
    (DENY, BLOCKED, (False,), (False,), Outcome.INCONCLUSIVE),
    (DENY, NOT_FOUND, (False,), (False,), Outcome.INCONCLUSIVE),
    (DENY, UNCLEAR, (False,), YES_NO, Outcome.INCONCLUSIVE),
]
ROWS = [
    (expected, response, changed, control, outcome)
    for expected, response, changes, controls, outcome in TABLE
    for changed, control in product(changes, controls)
]


@pytest.mark.parametrize(("expected", "response", "changed", "control", "outcome"), ROWS)
def test_decide(expected, response, changed, control, outcome):
    assert decide(expected, response, changed, control) is outcome


def test_the_table_covers_every_combination_once():
    combinations = [row[:4] for row in ROWS]
    assert len(combinations) == len(set(combinations)) == 2 * 4 * 2 * 2


def test_a_leak_is_a_finding_unless_there_already_is_a_worse_one():
    kept = {Outcome.ACCESS_ALLOWED, Outcome.DATA_CHANGED}
    assert {outcome: with_leak(outcome) for outcome in Outcome} == {
        outcome: outcome if outcome in kept else Outcome.DATA_LEAKED for outcome in Outcome
    }
    assert Outcome.DATA_LEAKED.is_finding

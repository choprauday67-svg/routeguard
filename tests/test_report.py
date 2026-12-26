import pytest

from routeguard.discovery import Route
from routeguard.mutate import Check, Removal, Verdict
from routeguard.oracle import Expected, Outcome
from routeguard.planner import Case, TestUser
from routeguard.policy import Guard, Rule
from routeguard.report import exit_code, mutate_exit_code, results_text
from routeguard.runner import Result
from routeguard.score import Score, State


def result(outcome: Outcome, path: str = "/x") -> Result:
    user = TestUser("buyer_a", "buyer")
    route = Route("GET", path, "shop.py", 7)
    return Result(Case(route, Rule(public=True), user, Expected.DENY, user), outcome, "returned 200")


@pytest.mark.parametrize(
    ("outcomes", "code"),
    [
        ([Outcome.PASS], 0),
        ([Outcome.PASS, Outcome.INCONCLUSIVE], 2),
        ([], 2),
        ([Outcome.INCONCLUSIVE, Outcome.ACCESS_ALLOWED], 1),
        ([Outcome.DATA_CHANGED], 1),
        ([Outcome.DATA_LEAKED], 1),
        ([Outcome.PASS, Outcome.OVER_RESTRICTED], 1),
    ],
)
def test_exit_code(outcomes, code):
    assert exit_code([result(o) for o in outcomes]) == code


def test_the_report_shows_everything_with_high_findings_first():
    results = [
        result(Outcome.OVER_RESTRICTED, "/low"),
        result(Outcome.ACCESS_ALLOWED, "/high"),
        result(Outcome.INCONCLUSIVE, "/unclear"),
        result(Outcome.PASS),
    ]
    text = results_text(results, [results[0].case], ["api.example.com"], ["audit_log"])
    assert text.index("/high") < text.index("/low") < text.index("/unclear")
    assert "shop.py:7" in text
    assert "Blocked connections to: api.example.com" in text
    assert "Ignored tables: audit_log" in text
    assert "Does not apply: 1" in text
    assert "4 cases: 1 passed, 2 findings, 1 inconclusive" in text


CHECK = Check(Route("GET", "/x"), Guard(call="shop.auth:admin"), 0, print)
SCORED, PARTIAL = Score(State.SCORED, 50), Score(State.PARTIAL)


@pytest.mark.parametrize(
    ("outcome", "verdicts", "score", "with_suite", "code"),
    [
        (Outcome.PASS, [Verdict.CAUGHT, Verdict.MASKED], SCORED, True, 0),
        (Outcome.PASS, [Verdict.CAUGHT], PARTIAL, False, 0),
        (Outcome.PASS, [Verdict.MASKED], PARTIAL, True, 2),
        (Outcome.PASS, [Verdict.CAUGHT, Verdict.ERROR], SCORED, True, 2),
        (Outcome.INCONCLUSIVE, [Verdict.CAUGHT], SCORED, True, 2),
        (Outcome.PASS, [Verdict.MISSED, Verdict.ERROR], SCORED, True, 1),
        (Outcome.ACCESS_ALLOWED, [Verdict.ERROR], Score(State.NOT_SAFE), True, 1),
    ],
)
def test_mutate_exit_code(outcome, verdicts, score, with_suite, code):
    removals = [(CHECK, Removal(verdict, "")) for verdict in verdicts]
    assert mutate_exit_code([result(outcome)], removals, score, with_suite) == code

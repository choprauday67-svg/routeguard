import pytest

from routeguard.discovery import Route
from routeguard.oracle import Expected, Outcome
from routeguard.planner import Case, TestUser
from routeguard.policy import Rule
from routeguard.report import exit_code, results_text
from routeguard.runner import Result

LEFT_OUT = [("GET /orders", "list contents")]


def result(outcome: Outcome, path: str = "/x") -> Result:
    user = TestUser("buyer_a", "buyer")
    route = Route("GET", path, "shop.py", 7)
    return Result(Case(route, Rule(public=True), user, Expected.DENY, user), outcome, "returned 200")


@pytest.mark.parametrize(
    ("outcomes", "not_tested", "code"),
    [
        ([Outcome.PASS], [], 0),
        ([Outcome.PASS], LEFT_OUT, 2),
        ([Outcome.PASS, Outcome.INCONCLUSIVE], [], 2),
        ([], [], 2),
        ([Outcome.INCONCLUSIVE, Outcome.ACCESS_ALLOWED], LEFT_OUT, 1),
        ([Outcome.DATA_CHANGED], [], 1),
        ([Outcome.DATA_LEAKED], [], 1),
        ([Outcome.PASS, Outcome.OVER_RESTRICTED], [], 1),
    ],
)
def test_exit_code(outcomes, not_tested, code):
    assert exit_code([result(o) for o in outcomes], not_tested) == code


def test_the_report_shows_everything_with_high_findings_first():
    results = [
        result(Outcome.OVER_RESTRICTED, "/low"),
        result(Outcome.ACCESS_ALLOWED, "/high"),
        result(Outcome.INCONCLUSIVE, "/unclear"),
        result(Outcome.PASS),
    ]
    text = results_text(results, [results[0].case], LEFT_OUT, ["api.example.com"], ["audit_log"])
    assert text.index("/high") < text.index("/low") < text.index("/unclear") < text.index("list contents")
    assert "shop.py:7" in text
    assert "Blocked connections to: api.example.com" in text
    assert "Ignored tables: audit_log" in text
    assert "Does not apply: 1" in text
    assert "4 cases: 1 passed, 2 findings, 1 inconclusive" in text

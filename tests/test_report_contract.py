"""What the VS Code extension relies on: the shape of report.json and `python -m routeguard`."""

import json
import subprocess
import sys

import pytest

from routeguard.discovery import Route
from routeguard.oracle import Expected, Outcome
from routeguard.planner import Case, TestUser
from routeguard.policy import Rule
from routeguard.report import report_data
from routeguard.runner import Result
from routeguard.score import Score, State, access_score, count_boundaries

ROUTE = Route("GET", "/orders", "shop.py", 7)


def result(name: str, outcome: Outcome) -> Result:
    user = TestUser(name, "buyer")
    return Result(
        Case(ROUTE, Rule(allow={"admin": "any"}), user, Expected.DENY, user), outcome, "returned 200"
    )


def report_of(results: list[Result]) -> dict:
    boundaries = count_boundaries(results)
    score = access_score(boundaries.open_holes, 0, boundaries.passed, boundaries.total, 0, 0)
    return report_data(score, boundaries, results, [], False, [], [])


def test_open_holes_counts_holes_and_not_findings():
    """Two buyers get through the same hole: two items, one hole. The extension can't work that out."""
    data = report_of([result("buyer_a", Outcome.ACCESS_ALLOWED), result("buyer_b", Outcome.ACCESS_ALLOWED)])
    assert (data["state"], data["open_holes"], len(data["items"])) == ("not_safe", 1, 2)


def test_open_holes_is_zero_after_a_clean_scan():
    data = report_of([result("buyer_a", Outcome.PASS)])
    assert (data["state"], data["open_holes"]) == ("partial", 0)


def test_open_holes_is_unknown_when_nothing_was_tested():
    """Zero would look like a result."""
    data = report_data(Score(State.INCOMPLETE), None, [], [], False, [], [ROUTE])
    assert (data["state"], data["open_holes"], data["verified"]) == ("incomplete", None, None)


def test_the_new_field_only_adds_to_the_format():
    data = report_of([result("buyer_a", Outcome.PASS)])
    assert data["schema_version"] == 1
    assert set(data) == {
        "schema_version", "generated_at", "state", "score", "limited_by", "open_holes", "verified",
        "test_strength", "skipped", "items",
    }  # fmt: skip
    json.dumps(data)


@pytest.mark.parametrize(("arguments", "code"), [(["--help"], 0), (["scan", "--config=missing.yaml"], 2)])
def test_routeguard_runs_as_a_module(tmp_path, arguments, code):
    command = [sys.executable, "-m", "routeguard", *arguments]
    done = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True, encoding="utf-8")
    assert done.returncode == code, done.stderr
    assert "Usage: routeguard" in done.stdout or "missing.yaml" in done.stderr

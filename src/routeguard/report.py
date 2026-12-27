"""Turn results into text, an exit code and report.json."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from routeguard.discovery import Route
from routeguard.mutate import Check, Removal, Verdict
from routeguard.oracle import FINDINGS, Outcome
from routeguard.planner import Case
from routeguard.runner import Result
from routeguard.score import Boundaries, Score, State, percent

REPORT = Path(".routeguard", "report.json")

Removals = list[tuple[Check, Removal]]


def exit_code(results: list[Result]) -> int:
    """0 only if something was tested, everything passed and nothing was left out."""
    if any(result.outcome.is_finding for result in results):
        return 1
    if not results or any(result.outcome is not Outcome.PASS for result in results):
        return 2
    return 0


def results_text(
    results: list[Result],
    not_applicable: list[Case],
    blocked_hosts: list[str],
    ignored_tables: list[str],
) -> str:
    findings = [r for r in results if r.outcome.is_finding]
    findings.sort(key=lambda r: FINDINGS[r.outcome][0])  # HIGH before LOW, otherwise in route order
    unclear = [r for r in results if r.outcome is Outcome.INCONCLUSIVE]
    passed = len(results) - len(findings) - len(unclear)

    lines = []
    if findings:
        lines.append(f"FINDINGS: {len(findings)}")
        for result in findings:
            severity, meaning = FINDINGS[result.outcome]
            route = result.case.route
            lines.append(f"  {severity:<4}  {route.key}    {result.case.who}: {meaning} ({result.detail})")
            if route.file:
                lines.append(f"        {route.file}:{route.line}")
    if unclear:
        lines.append(f"INCONCLUSIVE: {len(unclear)}")
        lines += [f"  {r.case.route.key}    {r.case.who}: {r.detail}" for r in unclear]
    if not_applicable:
        lines.append(f"Does not apply: {len(not_applicable)}")
        lines += [
            f"  {case.route.key}    {case.who}: both users have the same value" for case in not_applicable
        ]
    if blocked_hosts:
        lines.append(f"Blocked connections to: {', '.join(sorted(set(blocked_hosts)))}")
    if ignored_tables:
        lines.append(f"Ignored tables: {', '.join(ignored_tables)}")
    lines.append(
        f"{len(results)} cases: {passed} passed, {len(findings)} findings, {len(unclear)} inconclusive"
    )
    return "\n".join(lines)


def routes_text(title: str, routes: list[tuple[Route, str]]) -> str:
    """A titled list of routes with a note for each."""
    return "\n".join([title, *(f"  {route.key}    {note}".rstrip() for route, note in routes)])


def mutate_exit_code(results: list[Result], removals: Removals, score: Score, with_suite: bool) -> int:
    """Like exit_code, but a MISSED removal counts as a finding. An ERROR or a missing score is not a pass."""
    code = exit_code(results)
    verdicts = {removal.verdict for _, removal in removals}
    if code == 1 or Verdict.MISSED in verdicts:
        return 1
    if code == 2 or Verdict.ERROR in verdicts or (with_suite and score.state is not State.SCORED):
        return 2
    return 0


def count_verdicts(removals: Removals) -> dict[Verdict, int]:
    return {verdict: sum(removal.verdict is verdict for _, removal in removals) for verdict in Verdict}


def removals_text(removals: Removals, unremovable: list[Route]) -> str:
    counts = count_verdicts(removals)
    title = ", ".join(f"{count} {verdict}" for verdict, count in counts.items())
    lines = [f"REMOVED CHECKS: {len(removals)} ({title})"]
    for verdict in (Verdict.MISSED, Verdict.ERROR, Verdict.MASKED, Verdict.CAUGHT):
        lines += [
            f"  {verdict.upper():<6}  {check.route.key}    {check.name}: {removal.reason}"
            for check, removal in removals
            if removal.verdict is verdict
        ]
    if unremovable:
        lines.append(f"Protected, but without a check that can be removed: {len(unremovable)}")
        lines += [f"  {route.key}" for route in unremovable]
    return "\n".join(lines)


def score_text(score: Score, boundaries: Boundaries, removals: Removals | None, unruled: int = 0) -> str:
    """The score and both of its parts, or why there is none. `removals` is None if no suite was used."""
    if score.state is State.NOT_SAFE:
        return f"NOT SAFE: {_count(boundaries.open_holes, 'open hole')}"
    if score.state is State.INCOMPLETE:
        return f"INCOMPLETE: {_count(unruled, 'route')} without a rule"
    if score.state is State.NO_SCORE:
        return "NO SCORE: nothing to check"
    verified = percent(boundaries.passed, boundaries.total)
    if score.state is State.PARTIAL:
        return f"PARTIAL: {verified}% verified, test strength unknown"
    counts = count_verdicts(removals or [])
    caught, countable = counts[Verdict.CAUGHT], counts[Verdict.CAUGHT] + counts[Verdict.MISSED]
    limit = f"     limited by: {score.limited_by.replace('_', ' ')}" if score.limited_by else ""
    return "\n".join(
        [
            f"ACCESS SCORE   {score.value} / 100{limit}",
            f"  Verified        {boundaries.passed} of {boundaries.total} boundaries   {verified}%",
            f"  Test strength   {caught} of {countable} removals   {percent(caught, countable)}%",
        ]
    )


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}" + ("" if number == 1 else "s")


def report_data(
    score: Score,
    boundaries: Boundaries | None,
    results: list[Result],
    removals: Removals,
    with_suite: bool,
    skipped: list[tuple[Route, str]],
    unruled: list[Route],
) -> dict[str, Any]:
    """What report.json holds. Never a token, a request body or anything from the database."""
    items = [_item("unruled", "high", route, "This route has no rule") for route in unruled]
    for result in results:
        who, route = result.case.who, result.case.route
        if result.outcome.is_finding:
            severity, meaning = FINDINGS[result.outcome]
            items.append(_item("finding", severity.lower(), route, f"{who}: {meaning} ({result.detail})"))
        elif result.outcome is Outcome.INCONCLUSIVE:
            items.append(_item("inconclusive", "medium", route, f"{who}: {result.detail}"))
    severities = {Verdict.MISSED: "medium", Verdict.ERROR: "medium", Verdict.MASKED: "low"}
    for check, removal in removals:
        if severity := severities.get(removal.verdict):
            message = f"{check.name}: {removal.reason}"
            items.append(_item(f"{removal.verdict}_removal", severity, check.route, message))

    counts = count_verdicts(removals)
    return {
        "schema_version": 1,
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "state": score.state,
        "score": score.value,
        "limited_by": score.limited_by,
        "open_holes": boundaries.open_holes if boundaries else None,
        "verified": {"passed": boundaries.passed, "total": boundaries.total} if boundaries else None,
        "test_strength": {
            "caught": counts[Verdict.CAUGHT],
            "missed": counts[Verdict.MISSED],
            "masked": counts[Verdict.MASKED],
            "errors": counts[Verdict.ERROR],
        }
        if with_suite
        else None,
        "skipped": [{"route": route.key, "reason": reason} for route, reason in skipped],
        "items": items,
    }


def _item(kind: str, severity: str, route: Route, message: str) -> dict[str, Any]:
    file = route.file
    if file and Path(file).is_relative_to(Path.cwd()):
        file = Path(file).relative_to(Path.cwd()).as_posix()
    return {
        "kind": kind,
        "severity": severity,
        "route": route.key,
        "file": file,
        "line": route.line,
        "message": message,
    }


def write_report(data: dict[str, Any]) -> None:
    REPORT.parent.mkdir(exist_ok=True)
    REPORT.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

"""Turn results into text and an exit code."""

from routeguard.discovery import Route
from routeguard.oracle import Outcome
from routeguard.planner import Case
from routeguard.runner import Result

FINDINGS = {
    Outcome.ACCESS_ALLOWED: ("HIGH", "access allowed"),
    Outcome.DATA_CHANGED: ("HIGH", "refused, but data changed"),
    Outcome.DATA_LEAKED: ("HIGH", "someone else's data shown"),
    Outcome.OVER_RESTRICTED: ("LOW", "an allowed user is blocked"),
}


def exit_code(results: list[Result], not_tested: list[tuple[str, str]]) -> int:
    """0 only if something was tested, everything passed and nothing was left out."""
    if any(result.outcome.is_finding for result in results):
        return 1
    if not results or not_tested or any(result.outcome is not Outcome.PASS for result in results):
        return 2
    return 0


def results_text(
    results: list[Result],
    not_applicable: list[Case],
    not_tested: list[tuple[str, str]],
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
    if not_tested:
        lines.append(f"NOT TESTED YET: {len(not_tested)}")
        lines += [f"  {key}    {what}" for key, what in not_tested]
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

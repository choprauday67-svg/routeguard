"""The `routeguard` command.

Exit codes: 0 all passed, 1 at least one finding, 2 configuration error, missing rule or inconclusive.
"""

import asyncio
import functools
import logging
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any

import typer
from fastapi import FastAPI

from routeguard.dbstate import Database
from routeguard.discovery import Route, discover_routes
from routeguard.errors import RouteGuardError
from routeguard.hooks import Hooks, load_hooks
from routeguard.mutate import (
    Check,
    Removal,
    Tap,
    Verdict,
    checks_to_remove,
    pytest_arguments,
    remove_with_own_cases,
    remove_with_suite,
)
from routeguard.planner import make_plan
from routeguard.policy import Policy, draft_policy, find_policy_problems, find_unruled_routes, load_policy
from routeguard.report import (
    REPORT,
    count_verdicts,
    exit_code,
    mutate_exit_code,
    removals_text,
    report_data,
    results_text,
    routes_text,
    score_text,
    write_report,
)
from routeguard.runner import Result, started
from routeguard.safety import check_app_database, import_app, no_outside_network, use_test_database
from routeguard.score import Boundaries, Score, access_score, count_boundaries

app = typer.Typer(no_args_is_help=True, add_completion=False, help="Access-control testing for FastAPI apps.")

ConfigOption = Annotated[Path, typer.Option("--config", help="The policy file.")]


def _errors_exit_2(command: Callable[..., None]) -> Callable[..., None]:
    """Python exits with 1 on a crash, but 1 means "found a hole". Every error must exit with 2."""

    @functools.wraps(command)
    def wrapper(*args: Any, **kwargs: Any) -> None:
        try:
            command(*args, **kwargs)
        except typer.Exit:
            raise
        except (RouteGuardError, NotImplementedError) as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(2) from None
        except Exception as exc:
            typer.echo(
                f"Error: RouteGuard itself failed ({type(exc).__name__}). Nothing was checked.", err=True
            )
            raise typer.Exit(2) from exc

    return wrapper


@app.command()
@_errors_exit_2
def init(
    target: Annotated[str, typer.Argument(metavar="APP", help="Where the app is, such as myapp.main:app.")],
    app_env: Annotated[
        list[str], typer.Option("--app-env", help="Variable the app reads its database URL from. Repeatable.")
    ],
    url_env: Annotated[
        str, typer.Option("--url-env", help="Variable holding the test database URL.")
    ] = "ROUTEGUARD_DB_URL",
    config: ConfigOption = Path("routeguard.yaml"),
) -> None:
    """Write a draft policy that lists every route."""
    if config.exists():
        raise RouteGuardError(f"{config} already exists. Delete or rename it first.")
    use_test_database(url_env, app_env)
    with no_outside_network():
        routes = discover_routes(import_app(target))
    if not routes:
        raise RouteGuardError(f"{target} has no routes")
    text = draft_policy(target, url_env, app_env, routes, Path.cwd())
    with config.open("x", encoding="utf-8", newline="\n") as file:
        file.write(text)
    typer.echo(f"Wrote {config} with {len(routes)} routes. Replace every TODO, then run: routeguard scan")


@app.command()
@_errors_exit_2
def scan(config: ConfigOption = Path("routeguard.yaml")) -> None:
    """Try every route as every kind of user and compare the results with the policy."""
    with _ready(config) as ready:
        results, _ = asyncio.run(_scan(ready, []))
    score, boundaries = _score(results, None)
    typer.echo(score_text(score, boundaries, None))
    write_report(report_data(score, boundaries, results, [], False, ready.skipped, []))
    raise typer.Exit(exit_code(results))


@app.command()
@_errors_exit_2
def mutate(
    config: ConfigOption = Path("routeguard.yaml"),
    tests: Annotated[
        str | None, typer.Option("--tests", help='Use the app\'s own tests, such as "pytest tests/".')
    ] = None,
) -> None:
    """Remove one permission check at a time and see whether a test notices. Scans first."""
    arguments = None if tests is None else pytest_arguments(tests)
    with _ready(config) as ready:
        guards = ready.policy.mutate.guards
        covered = [route for route in ready.routes if not ready.policy.rules[route.key].skip]
        checks = checks_to_remove(covered, guards)
        results, removals = asyncio.run(_scan(ready, [] if tests else checks))
    if arguments is not None:
        watched, removals = remove_with_suite(arguments, checks, guards, _show_step)
        typer.echo(f"Databases used by the tests: {', '.join(watched.databases) or 'none seen'}")
        if watched.skipped:
            typer.echo(f"Tests that were skipped: {watched.skipped}. A check only they cover looks MISSED.")
        if watched.blocked_hosts:
            typer.echo(f"The tests tried to reach: {', '.join(sorted(set(watched.blocked_hosts)))}")

    with_check = {check.route.key for check in checks}
    unremovable = [r for r in covered if r.key not in with_check and not ready.policy.rules[r.key].public]
    typer.echo(removals_text(removals, unremovable))
    with_suite = arguments is not None
    score, boundaries = _score(results, removals if with_suite else None)
    typer.echo(score_text(score, boundaries, removals))
    write_report(report_data(score, boundaries, results, removals, with_suite, ready.skipped, []))
    raise typer.Exit(mutate_exit_code(results, removals, score, with_suite))


def _show_step(step: str) -> None:
    typer.echo(step, err=True)


@dataclass(frozen=True)
class _Ready:
    """Everything that has been checked and loaded before the first request."""

    policy: Policy
    target: FastAPI
    routes: list[Route]
    hooks: Hooks
    database: Database
    blocked_hosts: list[str]

    @property
    def skipped(self) -> list[tuple[Route, str]]:
        rules = self.policy.rules
        return [(route, rules[route.key].skip) for route in self.routes if rules[route.key].skip]


@contextmanager
def _ready(config: Path) -> Iterator[_Ready]:
    REPORT.unlink(missing_ok=True)  # if anything goes wrong now, no outdated report must be left
    policy = load_policy(config)
    test_url = use_test_database(policy.database.url_env, policy.database.app_env)
    with no_outside_network() as blocked_hosts:
        target = import_app(policy.app)
        # An app that logs everything would otherwise log each of our requests and bury the report.
        logging.getLogger("httpx").setLevel(logging.WARNING)
        routes = discover_routes(target)
        _stop_if_incomplete(routes, policy)
        hooks = load_hooks(Path(policy.hooks), policy)
        app_url = str(hooks.database_url())
        check_app_database(app_url, test_url)
        database = Database(test_url, app_url, policy.database.ignore_tables)
        yield _Ready(policy, target, routes, hooks, database, blocked_hosts)


def _stop_if_incomplete(routes: list[Route], policy: Policy) -> None:
    unruled = find_unruled_routes(routes, policy)
    problems = find_policy_problems(routes, policy)
    if unruled:
        score = access_score(0, len(unruled), 0, 0, 0, 0)
        places = [(r, f"{r.file}:{r.line}" if r.file else "") for r in unruled]
        typer.echo(routes_text(score_text(score, None, None, len(unruled)), places))
        write_report(report_data(score, None, [], [], False, [], unruled))
    if problems:
        typer.echo("\n  ".join(["Policy problems:", *problems]))
    if unruled or problems:
        typer.echo("Nothing was tested.")
        raise typer.Exit(2)


async def _scan(ready: _Ready, checks: list[Check]) -> tuple[list[Result], list[tuple[Check, Removal]]]:
    """Try every case and print the results. Then remove these checks, one at a time, and try again."""
    guards = ready.policy.mutate.guards if checks else []
    async with started(ready.target, ready.hooks, ready.policy, ready.database) as runner:
        with Tap(guards) as watched:
            results = await runner.run(make_plan(ready.routes, ready.policy))
        if ready.skipped:
            typer.echo(routes_text(f"Skipped: {len(ready.skipped)}", ready.skipped))
        ignored = ready.policy.database.ignore_tables
        typer.echo(results_text(results, runner.not_applicable, ready.blocked_hosts, ignored))
        return results, await remove_with_own_cases(runner, checks, guards, results, watched.refused)


def _score(results: list[Result], removals: list[tuple[Check, Removal]] | None) -> tuple[Score, Boundaries]:
    """Only removals that the app's own tests had to notice count. RouteGuard's own cases say little."""
    boundaries, counts = count_boundaries(results), count_verdicts(removals or [])
    score = access_score(
        open_holes=boundaries.open_holes,
        unruled=0,
        passed=boundaries.passed,
        total=boundaries.total,
        caught=counts[Verdict.CAUGHT],
        missed=counts[Verdict.MISSED],
    )
    return score, boundaries


if __name__ == "__main__":
    app()

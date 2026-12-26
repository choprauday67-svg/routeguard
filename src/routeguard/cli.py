"""The `routeguard` command.

Exit codes: 0 all passed, 1 at least one finding, 2 configuration error, missing rule or inconclusive.
"""

import asyncio
import functools
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Any

import typer

from routeguard.dbstate import Database
from routeguard.discovery import discover_routes
from routeguard.errors import RouteGuardError
from routeguard.hooks import load_hooks
from routeguard.planner import make_plan
from routeguard.policy import draft_policy, find_policy_problems, find_unruled_routes, load_policy
from routeguard.report import exit_code, results_text, routes_text
from routeguard.runner import run_cases
from routeguard.safety import check_app_database, import_app, no_outside_network, use_test_database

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
    policy = load_policy(config)
    test_url = use_test_database(policy.database.url_env, policy.database.app_env)
    with no_outside_network() as blocked_hosts:
        target = import_app(policy.app)
        routes = discover_routes(target)

        unruled = find_unruled_routes(routes, policy)
        problems = find_policy_problems(routes, policy)
        if unruled:
            noun = "route" if len(unruled) == 1 else "routes"
            places = [(r, f"{r.file}:{r.line}" if r.file else "") for r in unruled]
            typer.echo(routes_text(f"INCOMPLETE: {len(unruled)} {noun} without a rule", places))
        if problems:
            typer.echo("\n  ".join(["Policy problems:", *problems]))
        if unruled or problems:
            typer.echo("Nothing was tested.")
            raise typer.Exit(2)

        hooks = load_hooks(Path(policy.hooks), policy)
        app_url = str(hooks.database_url())
        check_app_database(app_url, test_url)
        ignored = policy.database.ignore_tables
        database = Database(test_url, app_url, ignored)
        cases = make_plan(routes, policy)
        results, not_applicable = asyncio.run(run_cases(target, hooks, policy, database, cases))

    skipped = [(route, policy.rules[route.key].skip) for route in routes if policy.rules[route.key].skip]
    if skipped:
        typer.echo(routes_text(f"Skipped: {len(skipped)}", skipped))
    typer.echo(results_text(results, not_applicable, blocked_hosts, ignored))
    raise typer.Exit(exit_code(results))


if __name__ == "__main__":
    app()

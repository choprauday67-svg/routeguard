"""The `routeguard` command.

Exit codes: 0 all passed, 1 at least one finding, 2 configuration error, missing rule or inconclusive.
"""

import functools
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Any

import typer

from routeguard.discovery import Route, discover_routes
from routeguard.errors import RouteGuardError
from routeguard.policy import Policy, draft_policy, find_policy_problems, find_unruled_routes, load_policy
from routeguard.safety import import_app, use_test_database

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
    """Check the policy against the app. Access tests are not built yet."""
    policy = load_policy(config)
    use_test_database(policy.database.url_env, policy.database.app_env)
    routes = discover_routes(import_app(policy.app))
    unruled = find_unruled_routes(routes, policy)
    problems = find_policy_problems(routes, policy)

    _show_skipped(routes, policy)
    if unruled:
        typer.echo(f"INCOMPLETE: {_count(unruled, 'route')} without a rule")
        for route in unruled:
            typer.echo(f"  {route.key}" + (f"    {route.file}:{route.line}" if route.file else ""))
    if problems:
        typer.echo("Policy problems:")
        for problem in problems:
            typer.echo(f"  {problem}")
    if not unruled and not problems:
        typer.echo(f"The policy covers all {_count(routes, 'route')}.")
        typer.echo("NOT TESTED: access tests are not built yet, so nothing was verified.")
    raise typer.Exit(2)


def _show_skipped(routes: list[Route], policy: Policy) -> None:
    skipped = [
        (r.key, policy.rules[r.key].skip)
        for r in routes
        if r.key in policy.rules and policy.rules[r.key].skip
    ]
    if skipped:
        typer.echo(f"Skipped: {_count(skipped, 'route')}")
        for key, reason in skipped:
            typer.echo(f"  {key}    {reason}")


def _count(items: list[Any], noun: str) -> str:
    return f"{len(items)} {noun}{'' if len(items) == 1 else 's'}"


if __name__ == "__main__":
    app()

"""Remove one permission check at a time and see whether any test notices.

Nothing in the app's code is edited. FastAPI can swap a dependency for another function, so a check is
swapped for a wrapper that calls it and lets the request through anyway if it refuses.
"""

import importlib
import inspect
import json
import os
import shlex
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any
from weakref import WeakKeyDictionary

from fastapi import FastAPI, Request
from starlette.routing import compile_path

from routeguard.discovery import Route, discover_routes
from routeguard.errors import RouteGuardError
from routeguard.oracle import Outcome
from routeguard.planner import Case
from routeguard.policy import Guard
from routeguard.runner import Result, Runner

PLAN_ENV = "ROUTEGUARD_PLAN"  # tells the pytest plugin what to do
CURRENT = "routeguard.request"  # where a request's notes are kept while the app handles it

# Names one check on one route in every process: the route, the guard's name in the policy, and a number
# in case the route uses that guard more than once. The function itself differs in each app that is built.
Key = tuple[str, str, int]


class Verdict(StrEnum):
    CAUGHT = "caught"
    MISSED = "missed"
    MASKED = "masked"
    ERROR = "error"


@dataclass(frozen=True)
class Removal:
    verdict: Verdict
    reason: str


def judge_removal(
    problem: str | None, test_failed: bool, final_statuses: list[int], deny_status: list[int]
) -> Removal:
    """What removing one check showed.

    There is one final status for each request that only got through because the check was gone.
    `deny_status` holds the statuses with which any check on this route refuses.
    """
    if problem:
        return Removal(Verdict.ERROR, problem)
    if any(status >= 500 for status in final_statuses):
        return Removal(Verdict.ERROR, "the app crashed without this check, so nothing is proven")
    if test_failed and not final_statuses:
        return Removal(Verdict.ERROR, "a test failed, but not because of the missing check")
    if test_failed:
        return Removal(Verdict.CAUGHT, "a test failed")
    if not final_statuses:
        return Removal(Verdict.MISSED, "no test sends a forbidden user here")

    refusals = {401, 403, *deny_status}
    if all(status in refusals for status in final_statuses):
        reason = "a second check still refused"
        if 404 in final_statuses:
            reason += ", or the object did not exist"
        return Removal(Verdict.MASKED, reason)
    return Removal(Verdict.MISSED, "a test sends a forbidden user but doesn't check the result")


@dataclass(frozen=True)
class Check:
    """One permission check on one route."""

    route: Route
    guard: Guard
    nth: int
    dependency: Callable[..., Any]

    @property
    def key(self) -> Key:
        return self.route.key, self.guard.call, self.nth

    @property
    def name(self) -> str:
        return self.guard.call + (f" (number {self.nth + 1})" if self.nth else "")


def find_checks(routes: list[Route], guards: list[Guard]) -> list[Check]:
    """Every use of a guard on a route. A dependency that fits two guards belongs to the first one."""
    objects = [(guard, _loaded(guard.call)) for guard in guards]
    checks = []
    for route in routes:
        if not route.testable:
            continue
        counts: dict[str, int] = {}
        for dependency in route.dependencies:
            guard = next(
                (g for g, thing in objects if thing is not None and _is_use_of(dependency, thing)), None
            )
            if guard:
                nth = counts[guard.call] = counts.get(guard.call, -1) + 1
                checks.append(Check(route, guard, nth, dependency))
    return checks


def refusals_on_route(check: Check, checks: list[Check]) -> list[int]:
    """How the checks on this route refuse: when one is gone, another may answer with a status of its own."""
    return sorted(
        {s for other in checks if other.route.key == check.route.key for s in other.guard.deny_status}
    )


def _loaded(import_path: str) -> Any:
    """What the import path names, or None if its module is not loaded.

    Never imports: inside a test suite that could start the app before the suite has set it up. A guard
    whose module isn't loaded can't be on any route.
    """
    module, _, name = import_path.partition(":")
    thing: Any = sys.modules.get(module)
    for part in name.split("."):
        thing = getattr(thing, part, None)
    return thing


def _is_use_of(dependency: Any, thing: Any) -> bool:
    """Whether the dependency is this thing, was made by calling it, or is an object of this class."""
    if dependency == thing:
        return True
    if isinstance(thing, type):
        return isinstance(dependency, thing)
    return (
        inspect.isfunction(thing)
        and getattr(dependency, "__module__", None) == thing.__module__
        and getattr(dependency, "__qualname__", "").startswith(f"{thing.__qualname__}.<locals>.")
    )


def checks_to_remove(routes: list[Route], guards: list[Guard]) -> list[Check]:
    """The checks of an app that is loaded, after making sure that every one can really be removed."""
    if not guards:
        raise RouteGuardError("Nothing to remove: mutate.guards in the policy is empty")
    for guard in guards:
        try:
            importlib.import_module(guard.call.partition(":")[0])
        except Exception:
            raise RouteGuardError(f"mutate.guards: can't import {guard.call}") from None
        if _loaded(guard.call) is None:
            raise RouteGuardError(f"mutate.guards: {guard.call} does not exist")
    checks = find_checks(routes, guards)
    used = {check.guard.call for check in checks}
    if unused := [guard.call for guard in guards if guard.call not in used]:
        raise RouteGuardError(f"mutate.guards: no route uses {', '.join(unused)}")
    for check in checks:
        _make_sure_it_fits(check)
    return checks


def _make_sure_it_fits(check: Check) -> None:
    call, dependency = check.guard.call, check.dependency
    kinds = (dependency, type(dependency).__call__)  # an object is called through its class
    if any(inspect.isgeneratorfunction(kind) or inspect.isasyncgenfunction(kind) for kind in kinds):
        raise RouteGuardError(f"mutate.guards: {call} uses yield, which is not supported")
    try:
        parameters = inspect.signature(dependency, eval_str=True).parameters
    except (NameError, TypeError, ValueError):
        raise RouteGuardError(f"mutate.guards: can't read the parameters of {call}") from None
    if check.guard.returns and check.guard.returns not in parameters:
        raise RouteGuardError(f"mutate.guards: {call} has no parameter called {check.guard.returns}")


def make_wrapper(
    dependency: Callable[..., Any], guard: Guard, let_through: Callable[[Request], bool]
) -> Callable[..., Any]:
    """The check itself, except that `let_through` may overrule a refusal."""
    # FastAPI reads the signature to find out what to pass, so the wrapper needs the original one.
    keyword = inspect.Parameter.KEYWORD_ONLY
    original = inspect.signature(dependency, eval_str=True)
    parameters = [p.replace(kind=keyword) for p in original.parameters.values()]
    # FastAPI fills only one Request parameter, so reuse the check's own if it has one.
    own = next((p.name for p in parameters if _is_request(p.annotation)), None)
    request_name = own or "routeguard_request"
    if own is None:
        parameters.insert(0, inspect.Parameter(request_name, keyword, annotation=Request))

    def split(values: dict[str, Any]) -> tuple[Request, dict[str, Any]]:
        request = values[request_name]
        return request, values if own else {k: v for k, v in values.items() if k != request_name}

    def handle(exc: Exception, request: Request, values: dict[str, Any]) -> Any:
        # Apps often raise an exception of their own instead of HTTPException, so only the status counts.
        if getattr(exc, "status_code", None) in guard.deny_status and let_through(request):
            return values[guard.returns] if guard.returns else None
        raise exc

    if any(inspect.iscoroutinefunction(kind) for kind in (dependency, type(dependency).__call__)):

        async def wrapper(**values: Any) -> Any:
            request, values = split(values)
            try:
                return await dependency(**values)
            except Exception as exc:
                return handle(exc, request, values)

    else:

        def wrapper(**values: Any) -> Any:
            request, values = split(values)
            try:
                return dependency(**values)
            except Exception as exc:
                return handle(exc, request, values)

    wrapper.__signature__ = original.replace(parameters=parameters)
    return wrapper


def _is_request(annotation: Any) -> bool:
    return isinstance(annotation, type) and issubclass(annotation, Request)


@dataclass
class _Current:
    """Notes about the request being handled."""

    route_key: str | None
    let_through: bool = False
    status: int | None = None


@dataclass
class _KnownApp:
    size: int
    routes: list[tuple[Route, Any]]  # with the pattern of its path
    checks: list[Check]
    wrappers: dict[Callable[..., Any], Callable[..., Any]]


class Tap:
    """Sees every request to every FastAPI app in this process, however the app was made.

    With nothing to remove, it only notes which checks refuse someone. Leaving the `with` block puts
    everything back, also after a crash.
    """

    def __init__(self, guards: list[Guard], remove: Key | None = None):
        self.guards, self.remove = guards, remove
        self.requests = 0
        self.refused: set[Key] = set()
        self.replaced: set[Key] = set()  # checks that the test suite swapped for something of its own
        self.final_statuses: list[int] = []  # of the requests that were let through
        self._apps: WeakKeyDictionary[FastAPI, _KnownApp] = WeakKeyDictionary()

    def __enter__(self) -> "Tap":
        self._original = original = FastAPI.__call__
        tap = self

        async def tapped(app: FastAPI, scope: Any, receive: Any, send: Any) -> None:
            if scope["type"] != "http" or CURRENT in scope:  # it is there if this app is inside another
                return await original(app, scope, receive, send)
            await tap._handle(app, scope, receive, send)

        FastAPI.__call__ = tapped
        return self

    def __exit__(self, *_: Any) -> None:
        FastAPI.__call__ = self._original
        for app, known in self._apps.items():
            for dependency, wrapper in known.wrappers.items():
                if app.dependency_overrides.get(dependency) is wrapper:
                    del app.dependency_overrides[dependency]

    async def _handle(self, app: FastAPI, scope: Any, receive: Any, send: Any) -> None:
        self.requests += 1
        known = self._know(app)
        current = scope[CURRENT] = _Current(_route_key(known, scope))
        self._install(app, known, current.route_key)

        async def noting_send(message: Any) -> None:
            if message["type"] == "http.response.start":
                current.status = message["status"]
            await send(message)

        try:
            await self._original(app, scope, receive, noting_send)
        except Exception:
            current.status = 500
            raise
        finally:
            if current.let_through:
                self.final_statuses.append(current.status or 500)  # no answer at all is no proof either

    def _know(self, app: FastAPI) -> _KnownApp:
        known = self._apps.get(app)
        if known is None or known.size != len(app.routes):
            routes = [route for route in discover_routes(app) if route.testable]
            checks = find_checks(routes, self.guards)
            wrappers = {
                check.dependency: make_wrapper(check.dependency, check.guard, self._decider(check.dependency))
                for check in checks
                if self.remove in (None, check.key)
            }
            patterns = [(route, compile_path(route.path)[0]) for route in routes]
            known = self._apps[app] = _KnownApp(len(app.routes), patterns, checks, wrappers)
        return known

    def _install(self, app: FastAPI, known: _KnownApp, route_key: str | None) -> None:
        """On every request, because a test suite may clear the overrides at any time."""
        for dependency, wrapper in known.wrappers.items():
            present = app.dependency_overrides.get(dependency)
            if present is None:
                app.dependency_overrides[dependency] = wrapper
            elif present is not wrapper:
                self.replaced.update(
                    c.key for c in known.checks if c.route.key == route_key and c.dependency == dependency
                )

    def _decider(self, dependency: Callable[..., Any]) -> Callable[[Request], bool]:
        """The same check may guard many routes, so look at which route this request is for."""

        def let_through(request: Request) -> bool:
            current, known = request.scope.get(CURRENT), self._apps.get(request.app)
            if current is None or known is None:
                return False
            keys = {
                c.key for c in known.checks if c.route.key == current.route_key and c.dependency == dependency
            }
            self.refused |= keys
            if self.remove not in keys:
                return False
            current.let_through = True
            return True

        return let_through


def _route_key(known: _KnownApp, scope: Any) -> str | None:
    """The route FastAPI will choose: the first one that fits.

    `scope["route"]` can't be used. On newer versions its path lacks the prefix of an included router.
    """
    path, root = scope["path"], scope.get("root_path", "")
    if root and path.startswith(root + "/"):
        path = path[len(root) :]
    for route, pattern in known.routes:
        if route.method == scope["method"] and pattern.match(path):
            return route.key
    return None


# RouteGuard's own cases


async def remove_with_own_cases(
    runner: Runner, checks: list[Check], guards: list[Guard], results: list[Result], refused: set[Key]
) -> list[tuple[Check, Removal]]:
    """Run the cases of a route again for each of its checks. `results` and `refused` come from the scan."""
    removals = []
    for check in checks:
        before = [result for result in results if result.case.route.key == check.route.key]
        problem, failed, statuses = None, False, []
        if any(result.outcome is not Outcome.PASS for result in before):
            problem = "this route's cases don't all pass even with the check in place"
        elif check.key in refused:
            cases: list[Case] = [result.case for result in before]
            with Tap(guards, check.key) as tap:
                after = await runner.run(cases)
            failed = len(after) != len(before) or any(r.outcome is not Outcome.PASS for r in after)
            statuses = tap.final_statuses
        removals.append((check, judge_removal(problem, failed, statuses, refusals_on_route(check, checks))))
    return removals


# The app's own test suite


@dataclass
class SuiteRun:
    """What the pytest plugin saw during one run of the suite."""

    requests: int = 0
    refused: list[Key] = field(default_factory=list)
    replaced: list[Key] = field(default_factory=list)
    final_statuses: list[int] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    skipped: int = 0
    databases: list[str] = field(default_factory=list)
    blocked_hosts: list[str] = field(default_factory=list)
    problem: str | None = None


def pytest_arguments(command: str) -> list[str]:
    """The arguments in `pytest tests/`. Only pytest is ever started, never a command as it was typed."""
    try:
        words = shlex.split(command, posix=os.name != "nt")
    except ValueError:
        words = []
    words = [word.strip("\"'") for word in words]
    if words[:1] == ["pytest"]:
        return words[1:]
    if words[1:3] == ["-m", "pytest"]:
        return words[3:]
    raise RouteGuardError('--tests must start with pytest, for example --tests "pytest tests/"')


def run_suite(
    arguments: list[str], guards: list[Guard], remove: Key | None, seconds: float | None
) -> SuiteRun:
    """Run the suite once, in a new process, so that nothing is left over from the run before."""
    with tempfile.TemporaryDirectory() as folder:
        plan, answer = Path(folder, "plan.json"), Path(folder, "answer.json")
        plan.write_text(
            json.dumps(
                {"guards": [guard.model_dump() for guard in guards], "remove": remove, "answer": str(answer)}
            ),
            encoding="utf-8",
        )
        # A cache of our own, so that the user's `pytest --last-failed` is not disturbed.
        cache = ["-o", f"cache_dir={Path(folder, 'cache')}"]
        command = [sys.executable, "-m", "pytest", "-p", "routeguard.pytest_plugin", *cache, *arguments]
        try:
            done = subprocess.run(
                command, env=os.environ | {PLAN_ENV: str(plan)}, capture_output=True, timeout=seconds
            )
        except subprocess.TimeoutExpired:
            return SuiteRun(problem=f"the tests did not finish within {seconds:.0f} seconds")
        if not answer.exists():
            return SuiteRun(problem=f"pytest stopped early with exit code {done.returncode}")
        saw = json.loads(answer.read_text(encoding="utf-8"))
    run = SuiteRun(**saw)
    run.refused, run.replaced = [tuple(k) for k in run.refused], [tuple(k) for k in run.replaced]
    if not run.problem and done.returncode not in (0, 1):
        reason = "found no tests" if done.returncode == 5 else f"stopped with exit code {done.returncode}"
        run.problem = f"pytest {reason}"
    if not run.problem and done.returncode == 1 and not run.failed:
        run.problem = "pytest reported a failure without naming a test"
    return run


def remove_with_suite(
    arguments: list[str], checks: list[Check], guards: list[Guard], progress: Callable[[str], None]
) -> tuple[SuiteRun, list[tuple[Check, Removal]]]:
    """Watch the suite once, then run it again without each check that refused someone."""
    progress("Watching the test suite with every check in place")
    started = time.monotonic()
    watched = run_suite(arguments, guards, None, None)
    limit = max(60.0, 10 * (time.monotonic() - started))
    if watched.problem:
        raise RouteGuardError(f"Can't use the test suite: {watched.problem}")
    if watched.failed:
        names = "\n  ".join(watched.failed[:5])
        raise RouteGuardError(f"The test suite fails before any check is removed:\n  {names}")
    if not watched.requests:
        raise RouteGuardError("The test suite never sent a request to a FastAPI app in its own process")

    tried = [check for check in checks if check.key in watched.refused]
    removals = []
    for check in checks:
        problem, failed, statuses = None, False, []
        if check in tried:
            progress(f"Removing {tried.index(check) + 1} of {len(tried)}: {check.route.key}")
            run = run_suite(arguments, guards, check.key, limit)
            problem, failed, statuses = run.problem, bool(run.failed), run.final_statuses
            if not (problem or failed or statuses):
                problem = "a forbidden user was sent here in the first run, but not in this one"
        elif check.key in watched.replaced:
            problem = "the test suite replaces this check with its own"
        removals.append((check, judge_removal(problem, failed, statuses, refusals_on_route(check, checks))))
    return watched, removals


def save_run(run: SuiteRun, path: Path) -> None:
    path.write_text(json.dumps(asdict(run)), encoding="utf-8")

"""Send the planned requests to the app, inside this process."""

import asyncio
import re
import secrets
from collections import defaultdict
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlsplit

import httpx
from asgi_lifespan import LifespanManager
from fastapi import FastAPI

from routeguard.errors import RouteGuardError
from routeguard.hooks import HookFailed, Hooks, call
from routeguard.oracle import Expected, Outcome, ResponseClass, classify, decide
from routeguard.planner import Case, TestUser
from routeguard.policy import Policy
from routeguard.safety import describe_error

REQUEST_SECONDS = 10
PARAMETER = re.compile(r"{(\w+)(?::(\w+))?}")


@dataclass(frozen=True)
class Reply:
    """What came back. `problem` is set instead when there is no response to judge."""

    status: int | None = None
    redirects_to_login: bool = False
    problem: str | None = None

    @property
    def response_class(self) -> ResponseClass:
        return ResponseClass.UNCLEAR if self.problem else classify(self.status, self.redirects_to_login)

    @property
    def refuses_login(self) -> bool:
        return self.status == 401 or self.redirects_to_login


@dataclass(frozen=True)
class Result:
    case: Case
    outcome: Outcome
    detail: str


async def run_cases(
    app: FastAPI, hooks: Hooks, policy: Policy, cases: list[Case], seconds: float = REQUEST_SECONDS
) -> list[Result]:
    """Start the app, reset its database, try every case, and shut the app down."""
    manager = LifespanManager(app, startup_timeout=60, shutdown_timeout=60)
    try:
        await manager.__aenter__()
    except Exception as exc:
        raise RouteGuardError(f"The app failed to start: {describe_error(exc)}") from None
    try:
        return await _Runner(manager.app, hooks, policy, seconds).run(cases)
    finally:
        await manager.__aexit__(None, None, None)


class _Runner:
    def __init__(self, app: Any, hooks: Hooks, policy: Policy, seconds: float):
        self.app, self.hooks, self.policy, self.seconds = app, hooks, policy, seconds
        self.logins: dict[str, dict[str, str]] = {}

    async def run(self, cases: list[Case]) -> list[Result]:
        await self._reset()
        by_route: dict[str, list[Case]] = defaultdict(list)
        for case in cases:
            by_route[case.route.key].append(case)
        return [result for group in by_route.values() for result in await self._run_route(group)]

    async def _run_route(self, cases: list[Case]) -> list[Result]:
        replies = []
        for case in cases:
            reply = await self._try(case)
            replies.append(reply)
            if case.expected is Expected.DENY and reply.response_class is ResponseClass.EXECUTED:
                await self._reset()  # something happened that should not have

        # A case that failed is not in here, so an allowed case can never vouch for itself.
        control_ok = any(
            case.expected is Expected.ALLOW and reply.response_class is ResponseClass.EXECUTED
            for case, reply in zip(cases, replies, strict=True)
        )
        results = []
        for case, reply in zip(cases, replies, strict=True):
            # Whether the database changed is not looked at until Phase 4. The report says so.
            outcome = (
                Outcome.INCONCLUSIVE
                if reply.problem
                else decide(case.expected, reply.response_class, db_changed=False, control_ok=control_ok)
            )
            results.append(Result(case, outcome, _detail(reply, outcome)))
        return results

    async def _reset(self) -> None:
        try:
            await call("reset", self.hooks.reset)
        except HookFailed as exc:
            raise RouteGuardError(f"Can't continue: {exc}") from None
        self.logins.clear()  # users may have been created again with other ids

    async def _try(self, case: Case) -> Reply:
        """Send one case, with a fresh test object. After a 401, make sure the login is not simply dead."""
        try:
            path = await self._path(case)
            body = None
            if case.rule.body:
                # A visitor sends the body an allowed user would, so that only the login is different.
                hook = self.hooks.bodies[case.rule.body]
                body = await call(f'body "{case.rule.body}"', hook, case.user or case.owner)

            headers = await self._login(case.user) if case.user else {}
            reply = await self._send(case.route.method, path, headers, body)
            if case.user and reply.refuses_login and not await self._works(headers):
                del self.logins[case.user.name]
                headers = await self._login(case.user)
                reply = await self._send(case.route.method, path, headers, body)
                if reply.refuses_login and not await self._works(headers):
                    return Reply(problem=f"the login for {case.user.name} keeps expiring")
            return reply
        except HookFailed as exc:
            return Reply(problem=str(exc))

    async def _login(self, user: TestUser) -> dict[str, str]:
        """Headers for this user, tried on auth_probe first: a dead login makes every denial look right."""
        if user.name not in self.logins:
            headers = await call("login", self.hooks.login, user)
            if not isinstance(headers, dict):
                raise HookFailed("the login hook must return a dictionary of headers")
            if not await self._works(headers):
                raise HookFailed(f"the login for {user.name} does not work on {self.policy.auth_probe}")
            self.logins[user.name] = headers
        return self.logins[user.name]

    async def _works(self, headers: dict[str, str]) -> bool:
        method, _, path = self.policy.auth_probe.partition(" ")
        return (await self._send(method, path, headers)).response_class is ResponseClass.EXECUTED

    async def _path(self, case: Case) -> str:
        """The route's path with real ids in it."""
        name = case.rule.resource
        if not name:
            return case.route.path
        marker = f"rg_{secrets.token_hex(4)}_{case.owner.name}"
        values = await call(f'resource "{name}"', self.hooks.resources[name], case.owner, marker)
        wanted = {match[1] for match in PARAMETER.finditer(case.route.path)}
        if not isinstance(values, dict) or not wanted <= set(values):
            raise HookFailed(
                f'the resource "{name}" hook must return a dictionary with: {", ".join(sorted(wanted))}'
            )

        def fill(match: re.Match[str]) -> str:
            return quote(str(values[match[1]]), safe="/" if match[2] == "path" else "")

        return PARAMETER.sub(fill, case.route.path)

    async def _send(self, method: str, path: str, headers: dict[str, str], body: Any = None) -> Reply:
        # A new client each time, so that a cookie set for one user is never sent for another.
        transport = httpx.ASGITransport(self.app, raise_app_exceptions=False)
        try:
            async with httpx.AsyncClient(transport=transport, base_url="http://localhost") as client:
                request = client.request(method, path, headers=headers, json=body)
                response = await asyncio.wait_for(request, self.seconds)
        except TimeoutError:
            return Reply(problem=f"no complete answer within {self.seconds:g} seconds")
        except Exception as exc:
            return Reply(problem=f"the request failed: {describe_error(exc)}")
        to_login = (
            response.is_redirect
            and self.policy.login_page is not None
            and urlsplit(response.headers.get("location", "")).path == self.policy.login_page
        )
        return Reply(response.status_code, to_login)


def _detail(reply: Reply, outcome: Outcome) -> str:
    if reply.problem:
        return reply.problem
    if outcome is not Outcome.INCONCLUSIVE:
        return f"returned {reply.status}"
    if reply.response_class is ResponseClass.UNCLEAR:
        return f"returned {reply.status}, which proves nothing about permissions"
    return f"returned {reply.status}, but no other allowed user succeeded here, so it proves nothing"

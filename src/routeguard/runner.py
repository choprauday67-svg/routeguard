"""Send the planned requests to the app, inside this process."""

import asyncio
import json
import re
from collections import defaultdict
from dataclasses import dataclass, replace
from typing import Any
from urllib.parse import quote, unquote, urlsplit

import httpx
from asgi_lifespan import LifespanManager
from fastapi import FastAPI

from routeguard.discovery import PARAMETER
from routeguard.errors import RouteGuardError
from routeguard.hooks import HookFailed, Hooks, call
from routeguard.leaks import TestObject, find_foreign_markers, new_marker
from routeguard.oracle import Expected, Outcome, ResponseClass, classify, decide, with_leak
from routeguard.planner import Case, TestUser
from routeguard.policy import Policy
from routeguard.safety import describe_error

REQUEST_SECONDS = 10


@dataclass(frozen=True)
class Reply:
    """What came back. `problem` is set instead when there is no response to judge."""

    status: int | None = None
    redirects_to_login: bool = False
    body: str = ""
    leaked: tuple[TestObject, ...] = ()
    problem: str | None = None

    @property
    def response_class(self) -> ResponseClass:
        return ResponseClass.UNCLEAR if self.problem else classify(self.status, self.redirects_to_login)

    @property
    def refuses_login(self) -> bool:
        return self.status == 401 or self.redirects_to_login


class DoesNotApply(Exception):
    """The case would only repeat another one."""


@dataclass(frozen=True)
class Result:
    case: Case
    outcome: Outcome
    detail: str


async def run_cases(
    app: FastAPI, hooks: Hooks, policy: Policy, cases: list[Case], seconds: float = REQUEST_SECONDS
) -> tuple[list[Result], list[Case]]:
    """Start the app, try every case, and shut the app down. Also returns the cases that did not apply."""
    manager = LifespanManager(app, startup_timeout=60, shutdown_timeout=60)
    try:
        await manager.__aenter__()
    except Exception as exc:
        raise RouteGuardError(f"The app failed to start: {describe_error(exc)}") from None
    try:
        runner = _Runner(manager.app, hooks, policy, seconds)
        return await runner.run(cases), runner.not_applicable
    finally:
        await manager.__aexit__(None, None, None)


class _Runner:
    def __init__(self, app: Any, hooks: Hooks, policy: Policy, seconds: float):
        self.app, self.hooks, self.policy, self.seconds = app, hooks, policy, seconds
        self.logins: dict[str, dict[str, str]] = {}
        self.objects: list[TestObject] = []  # everything created since the last reset
        self.not_applicable: list[Case] = []

    async def run(self, cases: list[Case]) -> list[Result]:
        await self._reset()
        by_route: dict[str, list[Case]] = defaultdict(list)
        for case in cases:
            by_route[case.route.key].append(case)
        return [result for group in by_route.values() for result in await self._run_route(group)]

    async def _run_route(self, cases: list[Case]) -> list[Result]:
        listed, list_problem = await self._fill_list(cases)
        replies: list[tuple[Case, Reply]] = []
        for case in cases:
            try:
                reply = await self._try(case)
            except DoesNotApply:
                self.not_applicable.append(case)
                continue
            replies.append((case, reply))
            if case.expected is Expected.DENY and reply.response_class is ResponseClass.EXECUTED:
                await self._reset()  # something happened that should not have

        # A case that failed is not in here, so an allowed case can never vouch for itself.
        control_ok = any(
            case.expected is Expected.ALLOW and reply.response_class is ResponseClass.EXECUTED
            for case, reply in replies
        )
        list_problem = list_problem or _unseen(listed, replies)
        return [self._judge(case, reply, control_ok, list_problem) for case, reply in replies]

    def _judge(self, case: Case, reply: Reply, control_ok: bool, list_problem: str | None) -> Result:
        if reply.problem:
            return Result(case, Outcome.INCONCLUSIVE, reply.problem)
        # Whether the database changed is not looked at until Phase 4. The report says so.
        outcome = decide(case.expected, reply.response_class, db_changed=False, control_ok=control_ok)
        if reply.leaked:
            names = ", ".join(sorted({thing.owner.name for thing in reply.leaked}))
            return Result(case, with_leak(outcome), f"returned {reply.status} with data of {names}")
        if outcome is Outcome.PASS and list_problem and _is_own_list(case):
            return Result(case, Outcome.INCONCLUSIVE, list_problem)
        return Result(case, outcome, _detail(reply, outcome))

    async def _fill_list(self, cases: list[Case]) -> tuple[list[TestObject], str | None]:
        """Before a list route, give each of its owners something to see. A reset keeps lists short."""
        owners = [case.user for case in cases if _is_own_list(case)]
        if not owners:
            return [], None
        await self._reset()
        try:
            for owner in owners:
                await self._make(cases[0].rule.list_of, owner)
        except HookFailed as exc:
            return [], str(exc)
        return list(self.objects), None

    async def _reset(self) -> None:
        try:
            await call("reset", self.hooks.reset)
        except HookFailed as exc:
            raise RouteGuardError(f"Can't continue: {exc}") from None
        self.logins.clear()  # users may have been created again with other ids
        self.objects.clear()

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
            return self._search(case, reply, path, body)
        except HookFailed as exc:
            return Reply(problem=str(exc))

    def _search(self, case: Case, reply: Reply, path: str, sent_body: Any) -> Reply:
        """Look for other people's data in the response, unless this user may see everything here."""
        if case.rule.sees_everything(case.user and case.user.role):
            return reply
        sent = unquote(path) + json.dumps(sent_body, default=str)  # repeating our own words is not a leak
        candidates = [thing for thing in self.objects if thing.marker not in sent]
        return replace(reply, leaked=tuple(find_foreign_markers(reply.body, case.user, candidates)))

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
        wanted = case.route.parameters
        if not wanted:
            return case.route.path
        values = await self._make(case.rule.resource, case.owner, wanted)
        if case.swap:
            others = await self._make(case.rule.resource, case.swap_owner, wanted)
            if str(others[case.swap]) == str(values[case.swap]):
                raise DoesNotApply
            values = values | {case.swap: others[case.swap]}

        def fill(match: re.Match[str]) -> str:
            return quote(str(values[match[1]]), safe="/" if match[2] == "path" else "")

        return PARAMETER.sub(fill, case.route.path)

    async def _make(self, name: str, owner: TestUser, wanted: list[str] | None = None) -> dict[str, Any]:
        """Create a test object and remember its marker."""
        marker = new_marker()
        values = await call(f'resource "{name}"', self.hooks.resources[name], owner, marker)
        self.objects.append(TestObject(owner, marker))
        if wanted and (not isinstance(values, dict) or not set(wanted) <= set(values)):
            raise HookFailed(f'the resource "{name}" hook must return a dictionary with: {", ".join(wanted)}')
        return values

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
        return Reply(response.status_code, to_login, response.text)


def _is_own_list(case: Case) -> bool:
    """Whether this case asks for a list that must hold only the user's own objects."""
    return bool(
        case.rule.list_of
        and case.expected is Expected.ALLOW
        and case.user is not None
        and case.user.role in case.rule.own_roles
    )


def _unseen(listed: list[TestObject], replies: list[tuple[Case, Reply]]) -> str | None:
    """Every owner must see their own object. If one can't, not seeing other people's proves nothing."""
    bodies = {case.user: reply.body for case, reply in replies if _is_own_list(case)}
    for thing in listed:
        if thing.marker not in bodies[thing.owner]:
            return f"{thing.owner.name} can't see their own object in the list, so it proves nothing"
    return None


def _detail(reply: Reply, outcome: Outcome) -> str:
    if outcome is not Outcome.INCONCLUSIVE:
        return f"returned {reply.status}"
    if reply.response_class is ResponseClass.UNCLEAR:
        return f"returned {reply.status}, which proves nothing about permissions"
    return f"returned {reply.status}, but no other allowed user succeeded here, so it proves nothing"

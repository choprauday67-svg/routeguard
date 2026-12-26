"""List every route in a FastAPI app."""

import inspect
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any

from fastapi import FastAPI, routing
from starlette.routing import Mount, WebSocketRoute
from starlette.routing import Route as StarletteRoute

# Matches {order_id} and {file:path}
PARAMETER = re.compile(r"{(\w+)(?::(\w+))?}")


@dataclass(frozen=True)
class Route:
    """One method on one path. `key` is how the policy file names it."""

    method: str
    path: str
    file: str | None = None
    line: int | None = None
    dependencies: tuple[Callable[..., Any], ...] = ()
    testable: bool = True

    @property
    def key(self) -> str:
        return f"{self.method} {self.path}"

    @property
    def parameters(self) -> list[str]:
        """The names in the path, from left to right."""
        return [match[1] for match in PARAMETER.finditer(self.path)]


def discover_routes(app: FastAPI) -> list[Route]:
    """Every route, in the order FastAPI matches them.

    If the same method and path is registered twice, only the first can ever run, so only it is listed.
    """
    found: dict[str, Route] = {}
    for entry in _entries(app):
        for route in _describe(entry):
            found.setdefault(route.key, route)
    return list(found.values())


def _entries(app: FastAPI) -> Iterator[Any]:
    # Newer FastAPI versions no longer list included routers' routes in app.routes.
    iterate = getattr(routing, "iter_route_contexts", None)
    yield from iterate(app.routes) if iterate else app.routes


def _describe(entry: Any) -> Iterator[Route]:
    original = getattr(entry, "original_route", None) or entry
    path = getattr(entry, "path", None) or "/"
    endpoint = getattr(entry, "endpoint", None)
    file, line = _location(endpoint)
    dependencies = _dependencies(getattr(entry, "dependant", None))

    def route(method: str, testable: bool) -> Route:
        return Route(method, path, file, line, dependencies, testable)

    if isinstance(original, StarletteRoute) and entry.methods:
        methods = set(entry.methods)
        if "GET" in methods:
            methods.discard("HEAD")
        for method in sorted(methods):
            yield route(method, testable=True)
    elif isinstance(original, StarletteRoute):
        yield route("ANY", testable=False)
    elif isinstance(original, WebSocketRoute):
        yield route("WEBSOCKET", testable=False)
    elif isinstance(original, Mount):
        yield route("MOUNT", testable=False)
    else:  # an unfamiliar kind of route must still be listed, never dropped
        yield route(type(original).__name__.upper(), testable=False)


def _dependencies(dependant: Any) -> tuple[Callable[..., Any], ...]:
    """Every dependency of a route, including dependencies of dependencies, without repeats."""
    if dependant is None:
        return ()
    found: list[Callable[..., Any]] = []
    for child in dependant.dependencies:
        for call in (child.call, *_dependencies(child)):
            if call not in found:
                found.append(call)
    return tuple(found)


def _location(endpoint: Any) -> tuple[str | None, int | None]:
    if endpoint is None:
        return None, None
    try:
        function = inspect.unwrap(endpoint)
        return inspect.getsourcefile(function), inspect.getsourcelines(function)[1]
    except (OSError, TypeError, ValueError):
        return None, None

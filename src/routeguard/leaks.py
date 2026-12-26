"""Notice when a response shows one user something that belongs to another."""

import secrets
from dataclasses import dataclass

from routeguard.planner import TestUser


@dataclass(frozen=True)
class TestObject:
    """Something a resource hook created. The marker is stored in one of its text fields."""

    __test__ = False  # the name starts with "Test", but pytest should not collect it

    owner: TestUser
    marker: str


def new_marker() -> str:
    """Random letters and digits only, so that JSON or HTML escaping can't change it."""
    return f"rg_{secrets.token_hex(8)}"


def find_foreign_markers(body: str, user: TestUser | None, objects: list[TestObject]) -> list[TestObject]:
    """Return the objects whose marker appears in the body and that belong to someone else.

    A logged-out visitor (`None`) owns nothing, so every marker they see belongs to someone else.
    """
    return [thing for thing in objects if thing.owner != user and thing.marker in body]

"""Bugs that can be switched on, to prove that RouteGuard finds them."""

from enum import StrEnum


class Bug(StrEnum):
    MISSING_ADMIN_CHECK = "missing_admin_check"  # anyone logged in can delete an expense
    ANY_ORDER_READABLE = "any_order_readable"  # a buyer can open another buyer's order
    UNFILTERED_ORDER_LIST = "unfiltered_order_list"  # a buyer's list shows everyone's orders
    ITEM_PARENT_ONLY = "item_parent_only"  # /orders/<mine>/items/<yours> works
    SAVE_BEFORE_403 = "save_before_403"  # the change is saved, then refused


def parse_bugs(text: str) -> frozenset[Bug]:
    """Read a comma-separated list, as in DEMO_BUGS. An unknown name is an error, not a bug-free shop."""
    return frozenset(Bug(name.strip()) for name in text.split(",") if name.strip())

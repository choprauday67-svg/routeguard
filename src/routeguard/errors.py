"""The one error type RouteGuard shows to the user as a plain message."""


class RouteGuardError(Exception):
    """Something the user has to fix. The command line prints it and exits with code 2."""

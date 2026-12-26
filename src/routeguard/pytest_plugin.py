"""Runs inside the app's own test suite, started by `routeguard mutate --tests`. Otherwise it does nothing."""

import json
import os
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import event
from sqlalchemy.engine import Engine

from routeguard.mutate import PLAN_ENV, SuiteRun, Tap, save_run
from routeguard.policy import Guard
from routeguard.safety import describe_connection, no_outside_network, unsafe_connection_reason


class UnsafeConnection(RuntimeError):
    """Raised instead of connecting to a database that is not a local test database."""


class Plugin:
    def __init__(self, plan: dict[str, Any]):
        remove = tuple(plan["remove"]) if plan["remove"] else None
        self.answer = Path(plan["answer"])
        self.tap = Tap([Guard(**guard) for guard in plan["guards"]], remove)
        self.network = no_outside_network()
        self.run = SuiteRun()

    def start(self) -> None:
        self.run.blocked_hosts = self.network.__enter__()
        event.listen(Engine, "do_connect", self.check_connection)
        self.tap.__enter__()

    def check_connection(self, dialect: Any, _: Any, arguments: Any, options: Any) -> None:
        """Called by SQLAlchemy just before each new connection."""
        if reason := unsafe_connection_reason(dialect.name, arguments, options):
            self.run.problem = f"it tried to use a database that is not safe, because {reason}"
            raise UnsafeConnection(self.run.problem)
        name = describe_connection(dialect.name, arguments, options)
        if name not in self.run.databases:
            self.run.databases.append(name)

    def finish(self) -> None:
        self.tap.__exit__()
        event.remove(Engine, "do_connect", self.check_connection)
        self.network.__exit__(None, None, None)
        self.run.requests = self.tap.requests
        self.run.refused, self.run.replaced = sorted(self.tap.refused), sorted(self.tap.replaced)
        self.run.final_statuses = self.tap.final_statuses
        save_run(self.run, self.answer)

    def pytest_configure(self, config: pytest.Config) -> None:
        if getattr(config.option, "numprocesses", None) or hasattr(config, "workerinput"):
            self.run.problem = (
                "it runs in parallel (pytest-xdist), and then RouteGuard can't see the requests"
            )
            save_run(self.run, self.answer)
            raise pytest.UsageError(self.run.problem)

    def pytest_runtest_setup(self) -> None:
        if self.run.problem:
            pytest.exit(self.run.problem, returncode=3)

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        if report.failed and report.nodeid not in self.run.failed:
            self.run.failed.append(report.nodeid)
        self.run.skipped += report.skipped

    def pytest_collectreport(self, report: pytest.CollectReport) -> None:
        if report.failed:
            self.run.failed.append(report.nodeid)
        self.run.skipped += report.skipped

    def pytest_unconfigure(self) -> None:
        self.finish()


@pytest.hookimpl(tryfirst=True)
def pytest_load_initial_conftests(early_config: pytest.Config) -> None:
    """The earliest moment there is: before any conftest.py, which may already import the app."""
    if path := os.environ.get(PLAN_ENV):
        plugin = Plugin(json.loads(Path(path).read_text(encoding="utf-8")))
        plugin.start()
        early_config.pluginmanager.register(plugin, "routeguard-run")

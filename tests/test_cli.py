"""Run the real command in its own process, so that imports and variables can't leak between tests."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DEMO_POLICY = (
    (ROOT / "demo" / "routeguard.yaml")
    .read_text(encoding="utf-8")
    .replace("demo/routeguard_hooks.py", (ROOT / "demo" / "routeguard_hooks.py").as_posix())
)


@pytest.fixture
def routeguard(tmp_path):
    def run(*args: str, **env: str) -> subprocess.CompletedProcess:
        clean = {k: v for k, v in os.environ.items() if not k.startswith(("DEMO_", "ROUTEGUARD_"))}
        settings = {
            "PYTHONPATH": str(ROOT),
            "PYTHONIOENCODING": "utf-8",
            "ROUTEGUARD_DB_URL": "sqlite:///demo_test.db",
        }
        command = [sys.executable, "-m", "routeguard.cli", *args]
        return subprocess.run(
            command,
            cwd=tmp_path,
            env=clean | settings | env,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )

    return run


def test_scan_names_a_new_route_that_has_no_rule(routeguard, tmp_path):
    """The Phase 1 goal: a new route can't be forgotten."""
    (tmp_path / "bigger_shop.py").write_text(
        "from demo.main import app\n\n\n@app.get('/admin/export')\ndef export():\n    return []\n",
        encoding="utf-8",
    )
    policy = DEMO_POLICY.replace("demo.main:app", "bigger_shop:app")
    (tmp_path / "routeguard.yaml").write_text(policy, encoding="utf-8")

    result = routeguard("scan")

    assert result.returncode == 2
    assert "INCOMPLETE: 1 route without a rule" in result.stdout
    assert "GET /admin/export" in result.stdout and "bigger_shop.py:4" in result.stdout


def test_the_fixed_demo_passes_and_exits_with_0(routeguard, tmp_path):
    (tmp_path / "routeguard.yaml").write_text(DEMO_POLICY, encoding="utf-8")
    result = routeguard("scan")
    assert "43 cases: 43 passed, 0 findings, 0 inconclusive" in result.stdout, result.stderr
    assert "Signed webhook" in result.stdout
    assert result.returncode == 0


def test_the_missing_admin_check_is_found(routeguard, tmp_path):
    (tmp_path / "routeguard.yaml").write_text(DEMO_POLICY, encoding="utf-8")
    result = routeguard("scan", DEMO_BUGS="missing_admin_check")
    assert result.returncode == 1
    assert "FINDINGS: 2" in result.stdout
    for role in ("accountant", "buyer"):
        assert f"HIGH  DELETE /expenses/{{expense_id}}    {role}: access allowed" in result.stdout


@pytest.mark.parametrize(
    ("bug", "count", "finding"),
    [
        ("any_order_readable", 1, "GET /orders/{order_id}    buyer, someone else's order: access allowed"),
        ("unfiltered_order_list", 2, "GET /orders    buyer: someone else's data shown"),
        (
            "item_parent_only",
            1,
            "GET /orders/{order_id}/items/{item_id}    buyer, own path but someone else's item_id",
        ),
        (
            "save_before_403",
            1,
            "PATCH /orders/{order_id}    buyer, someone else's order: refused, but data changed",
        ),
    ],
)
def test_each_bug_is_found_and_nothing_else(routeguard, tmp_path, bug, count, finding):
    (tmp_path / "routeguard.yaml").write_text(DEMO_POLICY, encoding="utf-8")
    result = routeguard("scan", DEMO_BUGS=bug)
    assert result.returncode == 1
    assert f"FINDINGS: {count}\n" in result.stdout
    assert f"HIGH  {finding}" in result.stdout


def test_an_ignored_table_is_not_checked_and_the_report_says_so(routeguard, tmp_path):
    policy = DEMO_POLICY.replace("ignore_tables: []", "ignore_tables: [orders]")
    (tmp_path / "routeguard.yaml").write_text(policy, encoding="utf-8")
    result = routeguard("scan", DEMO_BUGS="save_before_403")
    assert result.returncode == 0
    assert "Ignored tables: orders" in result.stdout


def test_expired_logins_are_inconclusive_and_never_pass(routeguard, tmp_path):
    hooks = (ROOT / "demo" / "routeguard_hooks.py").read_text(encoding="utf-8")
    expired = hooks.replace(
        "create_access_token(IDS[user.name])", "create_access_token(IDS[user.name], lifetime=-1)"
    )
    assert expired != hooks
    (tmp_path / "expired_hooks.py").write_text(expired, encoding="utf-8")
    policy = DEMO_POLICY.replace((ROOT / "demo" / "routeguard_hooks.py").as_posix(), "expired_hooks.py")
    (tmp_path / "routeguard.yaml").write_text(policy, encoding="utf-8")
    result = routeguard("scan")
    assert result.returncode == 2
    # Only the two public routes work without a login.
    assert "43 cases: 2 passed, 0 findings, 41 inconclusive" in result.stdout
    assert "the login for admin does not work on GET /auth/me" in result.stdout


def test_scan_refuses_when_the_app_uses_another_database(routeguard, tmp_path):
    hooks = (ROOT / "demo" / "routeguard_hooks.py").read_text(encoding="utf-8")
    other = hooks.replace("return str(engine.url)", 'return "postgresql://user:s3cret@db.example.com/shop"')
    reset = other.replace("def reset():", "def reset():\n    open('was_reset', 'w').close()")
    (tmp_path / "other_hooks.py").write_text(reset, encoding="utf-8")
    policy = DEMO_POLICY.replace((ROOT / "demo" / "routeguard_hooks.py").as_posix(), "other_hooks.py")
    (tmp_path / "routeguard.yaml").write_text(policy, encoding="utf-8")
    result = routeguard("scan")
    assert result.returncode == 2
    assert "Refusing to start: the app's own database" in result.stderr
    assert "s3cret" not in result.stdout + result.stderr
    assert not (tmp_path / "was_reset").exists()


def test_a_fresh_draft_is_incomplete(routeguard):
    assert routeguard("init", "demo.main:app", "--app-env", "DEMO_DB_URL").returncode == 0
    result = routeguard("scan")
    assert result.returncode == 2
    assert "INCOMPLETE: 12 routes without a rule" in result.stdout


def test_init_writes_a_draft_without_guessing(routeguard, tmp_path):
    result = routeguard("init", "demo.main:app", "--app-env", "DEMO_DB_URL")
    assert result.returncode == 0, result.stderr
    draft = (tmp_path / "routeguard.yaml").read_text(encoding="utf-8")
    assert draft.count("allow: TODO") == 12
    assert "require_admin" not in draft


def test_init_never_overwrites(routeguard, tmp_path):
    (tmp_path / "routeguard.yaml").write_text("mine", encoding="utf-8")
    assert routeguard("init", "demo.main:app", "--app-env", "DEMO_DB_URL").returncode == 2
    assert (tmp_path / "routeguard.yaml").read_text(encoding="utf-8") == "mine"


def test_init_needs_app_env(routeguard, tmp_path):
    result = routeguard("init", "demo.main:app")
    assert result.returncode == 2
    assert not (tmp_path / "routeguard.yaml").exists()


def test_an_unsafe_database_stops_both_commands_before_the_import(routeguard, tmp_path):
    (tmp_path / "spy.py").write_text("open('imported', 'w').close()\n", encoding="utf-8")
    (tmp_path / "routeguard.yaml").write_text(
        DEMO_POLICY.replace("demo.main:app", "spy:app"), encoding="utf-8"
    )
    url = "postgresql://user:s3cret@db.example.com/test"
    for args in (("scan",), ("init", "spy:app", "--app-env", "DEMO_DB_URL", "--config", "new.yaml")):
        result = routeguard(*args, ROUTEGUARD_DB_URL=url)
        assert result.returncode == 2
        assert "Refusing to start" in result.stderr
        assert "s3cret" not in result.stdout + result.stderr
    assert not (tmp_path / "imported").exists()
    # The same module does leave its mark when the database is safe, so the check above means something.
    routeguard("init", "spy:app", "--app-env", "DEMO_DB_URL", "--config", "new.yaml")
    assert (tmp_path / "imported").exists()


def test_a_crash_exits_with_2_not_1(routeguard, tmp_path):
    (tmp_path / "broken.py").write_text("1 / 0\n", encoding="utf-8")
    result = routeguard("init", "broken:app", "--app-env", "DEMO_DB_URL")
    assert result.returncode == 2
    assert "ZeroDivisionError" in result.stderr

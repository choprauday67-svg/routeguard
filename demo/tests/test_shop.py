"""The shop's own tests. They leave gaps on purpose, for `routeguard mutate --tests` to find."""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from demo.auth import create_access_token
from demo.db import Expense, User
from demo.main import create_app


@pytest.fixture
def shop(tmp_path):
    """`shop(role, method, path)` sends a request as a user with that role."""
    app = create_app(f"sqlite:///{(tmp_path / 'shop_test.db').as_posix()}")
    with TestClient(app) as client:
        with Session(app.state.engine) as session:
            users = {role: User(name=role, role=role, password_hash="-") for role in ("admin", "buyer")}
            session.add_all([*users.values(), Expense(description="Rent", amount=10)])
            session.commit()
            tokens = {role: create_access_token(user.id) for role, user in users.items()}

        def send(role, method, path, **body):
            headers = {"Authorization": f"Bearer {tokens[role]}"}
            return client.request(method, path, headers=headers, json=body or None)

        yield send
    app.state.engine.dispose()


def test_a_buyer_cannot_delete_an_expense(shop):
    """A good test: it notices when the check is gone."""
    assert shop("buyer", "DELETE", "/expenses/1").status_code == 403


def test_an_admin_can_add_an_expense(shop):
    """A gap: nobody tries this as a buyer."""
    assert shop("admin", "POST", "/expenses", description="Ink", amount=5).status_code == 201


def test_the_expense_list_answers_everyone(shop):
    """A gap: a buyer tries it, but the answer is not compared with 403."""
    for role in ("admin", "buyer"):
        assert shop(role, "GET", "/expenses").status_code < 500


def test_a_buyer_cannot_open_an_expense(shop):
    """This route checks twice, so removing one check changes nothing."""
    assert shop("buyer", "GET", "/expenses/1").status_code == 403

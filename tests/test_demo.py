"""The shop itself must be right: no bug when all switches are off, exactly one when one is on."""

import hashlib
import hmac

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from demo.auth import create_access_token, hash_password
from demo.bugs import Bug, parse_bugs
from demo.db import Expense, Order, OrderItem, User
from demo.main import WEBHOOK_KEY, create_app

USERS = {"admin": "admin", "accountant": "accountant", "buyer_a": "buyer", "buyer_b": "buyer"}


class Shop:
    def __init__(self, client: TestClient, engine):
        self.client, self.engine = client, engine
        with Session(engine) as session:
            password = hash_password("only for tests")
            people = {n: User(name=n, role=r, password_hash=password) for n, r in USERS.items()}
            session.add_all(people.values())
            session.flush()
            orders = [Order(owner_id=people[n].id, notes=f"for {n}") for n in ("buyer_a", "buyer_b")]
            expense = Expense(description="Rent", amount=10)
            session.add_all([*orders, expense])
            session.flush()
            items = [OrderItem(order_id=order.id, product="Pen", quantity=1) for order in orders]
            session.add_all(items)
            session.commit()
            self.ids = {n: person.id for n, person in people.items()}
            self.order_a, self.order_b = (order.id for order in orders)
            self.item_a, self.item_b = (item.id for item in items)
            self.expense = expense.id

    def call(self, user: str | None, method: str, path: str, **kwargs):
        headers = {"Authorization": f"Bearer {create_access_token(self.ids[user])}"} if user else {}
        return self.client.request(method, path, headers=headers, **kwargs)

    def notes(self, order_id: int) -> str:
        with Session(self.engine) as session:
            return session.scalar(select(Order.notes).where(Order.id == order_id))


@pytest.fixture
def open_shop(tmp_path):
    clients = []

    def start(*bugs: Bug) -> Shop:
        app = create_app(f"sqlite:///{(tmp_path / 'shop_test.db').as_posix()}", bugs)
        client = TestClient(app)
        client.__enter__()
        clients.append(client)
        return Shop(client, app.state.engine)

    yield start
    for client in clients:
        client.__exit__(None, None, None)


def test_the_fixed_shop_enforces_every_rule(open_shop):
    shop = open_shop()
    order_a, order_b = f"/orders/{shop.order_a}", f"/orders/{shop.order_b}"
    new_order = {"items": [{"product": "Pen", "quantity": 1}]}
    new_expense = {"description": "Ink", "amount": 5}
    expense = f"/expenses/{shop.expense}"
    # method, path, body, then the status for: admin, accountant, buyer_a, logged out
    table = [
        ("GET", "/health", None, 200, 200, 200, 200),
        ("GET", "/auth/me", None, 200, 200, 200, 401),
        ("GET", "/orders", None, 200, 200, 200, 401),
        ("POST", "/orders", new_order, 403, 403, 201, 401),
        ("GET", order_a, None, 200, 200, 200, 401),
        ("GET", order_b, None, 200, 200, 403, 401),
        ("PATCH", order_a, {"notes": "x"}, 200, 403, 200, 401),
        ("PATCH", order_b, {"notes": "x"}, 200, 403, 403, 401),
        ("GET", f"{order_a}/items/{shop.item_a}", None, 200, 200, 200, 401),
        ("GET", f"{order_b}/items/{shop.item_b}", None, 200, 200, 403, 401),
        ("GET", f"{order_a}/items/{shop.item_b}", None, 404, 404, 404, 401),
        ("GET", "/expenses", None, 200, 200, 403, 401),
        ("POST", "/expenses", new_expense, 201, 201, 403, 401),
    ]
    for method, path, body, *expected in table:
        for user, status in zip(("admin", "accountant", "buyer_a", None), expected, strict=True):
            assert shop.call(user, method, path, json=body).status_code == status, (user, method, path)
    for user, status in ((None, 401), ("buyer_a", 403), ("accountant", 403), ("admin", 204)):
        assert shop.call(user, "DELETE", expense).status_code == status, user


def test_the_fixed_shop_lists_only_your_own_orders(open_shop):
    shop = open_shop()
    assert [o["id"] for o in shop.call("buyer_a", "GET", "/orders").json()] == [shop.order_a]
    assert [o["id"] for o in shop.call("admin", "GET", "/orders").json()] == [shop.order_a, shop.order_b]


def test_a_refused_change_is_not_saved(open_shop):
    shop = open_shop()
    assert shop.call("buyer_a", "PATCH", f"/orders/{shop.order_b}", json={"notes": "x"}).status_code == 403
    assert shop.notes(shop.order_b) == "for buyer_b"


def test_bug_missing_admin_check(open_shop):
    shop = open_shop(Bug.MISSING_ADMIN_CHECK)
    assert shop.call(None, "DELETE", f"/expenses/{shop.expense}").status_code == 401
    assert shop.call("buyer_a", "DELETE", f"/expenses/{shop.expense}").status_code == 204


def test_bug_any_order_readable(open_shop):
    shop = open_shop(Bug.ANY_ORDER_READABLE)
    assert shop.call("buyer_a", "GET", f"/orders/{shop.order_b}").json()["notes"] == "for buyer_b"


def test_bug_unfiltered_order_list(open_shop):
    shop = open_shop(Bug.UNFILTERED_ORDER_LIST)
    assert len(shop.call("buyer_a", "GET", "/orders").json()) == 2


def test_bug_item_parent_only(open_shop):
    shop = open_shop(Bug.ITEM_PARENT_ONLY)
    response = shop.call("buyer_a", "GET", f"/orders/{shop.order_a}/items/{shop.item_b}")
    assert response.json()["order_id"] == shop.order_b
    assert shop.call("buyer_a", "GET", f"/orders/{shop.order_b}/items/{shop.item_b}").status_code == 403


def test_bug_save_before_403(open_shop):
    shop = open_shop(Bug.SAVE_BEFORE_403)
    assert shop.call("buyer_a", "PATCH", f"/orders/{shop.order_b}", json={"notes": "x"}).status_code == 403
    assert shop.notes(shop.order_b) == "x"


def test_login(open_shop):
    shop = open_shop()
    good = shop.client.post("/auth/login", json={"name": "buyer_a", "password": "only for tests"})
    token = good.json()["access_token"]
    me = shop.client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.json()["name"] == "buyer_a"
    for name, password in (("buyer_a", "wrong"), ("nobody", "only for tests")):
        assert shop.client.post("/auth/login", json={"name": name, "password": password}).status_code == 401


def test_expired_and_broken_tokens_are_refused(open_shop):
    shop = open_shop()
    for token in (create_access_token(shop.ids["admin"], lifetime=-1), "nonsense", create_access_token(999)):
        assert shop.client.get("/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_webhook_needs_a_valid_signature(open_shop):
    client = open_shop().client
    signature = hmac.new(WEBHOOK_KEY.encode(), b"paid", hashlib.sha256).hexdigest()
    for value, status in ((signature, 200), ("0" * 64, 401)):
        response = client.post("/webhooks/payment", content=b"paid", headers={"X-Signature": value})
        assert response.status_code == status


def test_bug_names_are_checked():
    assert parse_bugs("") == frozenset()
    assert parse_bugs("save_before_403, any_order_readable") == {Bug.SAVE_BEFORE_403, Bug.ANY_ORDER_READABLE}
    with pytest.raises(ValueError):
        parse_bugs("save_befor_403")

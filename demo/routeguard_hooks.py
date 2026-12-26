"""How RouteGuard logs in to the shop and creates test data."""

import secrets

from sqlalchemy.orm import Session

from demo.auth import create_access_token, hash_password
from demo.db import Base, Expense, Order, OrderItem, User
from demo.main import app
from routeguard import hooks

ROLES = {"admin": "admin", "accountant": "accountant", "buyer_a": "buyer", "buyer_b": "buyer"}
PASSWORD = secrets.token_urlsafe()
IDS: dict[str, int] = {}

engine = app.state.engine


def save(row: Base) -> int:
    with Session(engine) as session:
        session.add(row)
        session.commit()
        return row.id


@hooks.database_url
def database_url():
    return str(engine.url)


@hooks.reset
def reset():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    password_hash = hash_password(PASSWORD)
    for name, role in ROLES.items():
        IDS[name] = save(User(name=name, role=role, password_hash=password_hash))


@hooks.login
def login_as(user):
    return {"Authorization": f"Bearer {create_access_token(IDS[user.name])}"}


@hooks.resource("order")
def make_order(owner, marker):
    return {"order_id": save(Order(owner_id=IDS[owner.name], notes=marker))}


@hooks.resource("order_item")
def make_order_item(owner, marker):
    order_id = make_order(owner, marker)["order_id"]
    return {"order_id": order_id, "item_id": save(OrderItem(order_id=order_id, product=marker, quantity=1))}


@hooks.resource("expense")
def make_expense(owner, marker):
    return {"expense_id": save(Expense(description=marker, amount=10))}


@hooks.body("login")
def login_body(user):
    return {"name": user.name, "password": PASSWORD}


@hooks.body("new_order")
def new_order(user):
    return {"notes": "test", "items": [{"product": "Pen", "quantity": 2}]}


@hooks.body("order_change")
def order_change(user):
    return {"notes": "changed"}


@hooks.body("new_expense")
def new_expense(user):
    return {"description": "Ink", "amount": 5}

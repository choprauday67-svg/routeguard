"""The shop's routes.

DEMO_DB_URL   where the data is (required)
DEMO_BUGS     bugs to switch on, separated by commas (see demo/bugs.py)
"""

import hashlib
import hmac
import os
import secrets
from collections.abc import AsyncIterator, Collection
from contextlib import asynccontextmanager
from typing import Annotated, Any

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from demo.auth import (
    create_access_token,
    current_user,
    hash_password,
    require_admin,
    require_role,
    require_staff,
    verify_password,
)
from demo.bugs import Bug, parse_bugs
from demo.db import Base, Expense, Order, OrderItem, User, get_session

WEBHOOK_KEY = os.environ.get("DEMO_WEBHOOK_SECRET") or secrets.token_urlsafe(32)
UNKNOWN_USER_HASH = hash_password(
    secrets.token_urlsafe()
)  # so a wrong name takes as long as a wrong password

DB = Annotated[Session, Depends(get_session)]
LoggedIn = Annotated[User, Depends(current_user)]


class Login(BaseModel):
    name: str
    password: str


class NewItem(BaseModel):
    product: str
    quantity: int = Field(gt=0)


class NewOrder(BaseModel):
    notes: str = ""
    items: list[NewItem] = Field(min_length=1)


class OrderChange(BaseModel):
    notes: str


class NewExpense(BaseModel):
    description: str
    amount: int = Field(gt=0)


def order_json(order: Order) -> dict[str, Any]:
    return {"id": order.id, "owner_id": order.owner_id, "notes": order.notes}


def expense_json(expense: Expense) -> dict[str, Any]:
    return {"id": expense.id, "description": expense.description, "amount": expense.amount}


def find_order(session: Session, order_id: int) -> Order:
    order = session.get(Order, order_id)
    if order is None:
        raise HTTPException(404, "No such order")
    return order


def find_expense(session: Session, expense_id: int) -> Expense:
    expense = session.get(Expense, expense_id)
    if expense is None:
        raise HTTPException(404, "No such expense")
    return expense


def check_owner(order: Order, user: User) -> None:
    """Buyers may only touch their own orders. Other roles were already checked by the route."""
    if user.role == "buyer" and order.owner_id != user.id:
        raise HTTPException(403, "This is not your order")


def general_routes() -> APIRouter:
    router = APIRouter()

    @router.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @router.post("/auth/login")
    def login(body: Login, session: DB) -> dict[str, str]:
        user = session.scalar(select(User).where(User.name == body.name))
        if (
            not verify_password(body.password, user.password_hash if user else UNKNOWN_USER_HASH)
            or user is None
        ):
            raise HTTPException(401, "Wrong name or password")
        return {"access_token": create_access_token(user.id)}

    @router.get("/auth/me")
    def me(user: LoggedIn) -> dict[str, Any]:
        return {"id": user.id, "name": user.name, "role": user.role}

    @router.post("/webhooks/payment")
    async def payment_webhook(request: Request, x_signature: Annotated[str, Header()]) -> dict[str, bool]:
        expected = hmac.new(WEBHOOK_KEY.encode(), await request.body(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected.encode(), x_signature.encode()):
            raise HTTPException(401, "Bad signature")
        return {"received": True}

    return router


def order_routes(bugs: Collection[Bug]) -> APIRouter:
    router = APIRouter(prefix="/orders")
    items = APIRouter(prefix="/{order_id}/items")

    @router.get("")
    def list_orders(session: DB, user: LoggedIn) -> list[dict[str, Any]]:
        query = select(Order).order_by(Order.id)
        if user.role == "buyer" and Bug.UNFILTERED_ORDER_LIST not in bugs:
            query = query.where(Order.owner_id == user.id)
        return [order_json(order) for order in session.scalars(query)]

    @router.post("", status_code=201)
    def create_order(
        body: NewOrder, session: DB, user: Annotated[User, Depends(require_role("buyer"))]
    ) -> dict[str, Any]:
        order = Order(owner_id=user.id, notes=body.notes)
        session.add(order)
        session.flush()  # gives the order its id
        session.add_all(OrderItem(order_id=order.id, **item.model_dump()) for item in body.items)
        session.commit()
        return order_json(order)

    @router.get("/{order_id}")
    def get_order(order_id: int, session: DB, user: LoggedIn) -> dict[str, Any]:
        order = find_order(session, order_id)
        if Bug.ANY_ORDER_READABLE not in bugs:
            check_owner(order, user)
        return order_json(order)

    @router.patch("/{order_id}")
    def change_order(
        order_id: int,
        body: OrderChange,
        session: DB,
        user: Annotated[User, Depends(require_role("admin", "buyer"))],
    ) -> dict[str, Any]:
        order = find_order(session, order_id)
        if Bug.SAVE_BEFORE_403 not in bugs:
            check_owner(order, user)
        order.notes = body.notes
        session.commit()
        check_owner(order, user)
        return order_json(order)

    @items.get("/{item_id}")
    def get_item(order_id: int, item_id: int, session: DB, user: LoggedIn) -> dict[str, Any]:
        check_owner(find_order(session, order_id), user)
        item = session.get(OrderItem, item_id)
        if item is None or (item.order_id != order_id and Bug.ITEM_PARENT_ONLY not in bugs):
            raise HTTPException(404, "No such item in this order")
        return {"id": item.id, "order_id": item.order_id, "product": item.product, "quantity": item.quantity}

    router.include_router(items)
    return router


def expense_routes(bugs: Collection[Bug]) -> APIRouter:
    router = APIRouter(prefix="/expenses")
    delete_guard = current_user  # broken on purpose: anyone logged in can delete an expense

    @router.get("", dependencies=[Depends(require_staff)])
    def list_expenses(session: DB) -> list[dict[str, Any]]:
        return [expense_json(expense) for expense in session.scalars(select(Expense).order_by(Expense.id))]

    @router.post("", status_code=201, dependencies=[Depends(require_staff)])
    def create_expense(body: NewExpense, session: DB) -> dict[str, Any]:
        expense = Expense(**body.model_dump())
        session.add(expense)
        session.commit()
        return expense_json(expense)

    @router.get("/{expense_id}", dependencies=[Depends(require_staff)])
    def get_expense(expense_id: int, session: DB, user: LoggedIn) -> dict[str, Any]:
        if user.role not in ("admin", "accountant"):  # a second check, in case the first is ever lost
            raise HTTPException(403, "Your role may not do this")
        return expense_json(find_expense(session, expense_id))

    @router.delete("/{expense_id}", status_code=204, dependencies=[Depends(delete_guard)])
    def delete_expense(expense_id: int, session: DB) -> None:
        session.delete(find_expense(session, expense_id))
        session.commit()

    return router


def create_app(database_url: str | None = None, bugs: Collection[Bug] | None = None) -> FastAPI:
    """Build a shop. Anything not given is read from the environment."""
    database_url = database_url or os.environ.get("DEMO_DB_URL")
    if not database_url:
        raise RuntimeError("Set DEMO_DB_URL, for example sqlite:///demo_test.db")
    if bugs is None:
        bugs = parse_bugs(os.environ.get("DEMO_BUGS", ""))
    engine = create_engine(database_url)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        Base.metadata.create_all(engine)
        yield
        engine.dispose()

    app = FastAPI(title="Demo shop", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.engine = engine
    app.include_router(general_routes())
    app.include_router(order_routes(bugs))
    app.include_router(expense_routes(bugs))
    return app


app = create_app()

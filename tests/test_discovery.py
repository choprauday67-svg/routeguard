from pathlib import Path

from fastapi import APIRouter, Depends, FastAPI, WebSocket
from starlette.endpoints import HTTPEndpoint

from routeguard.discovery import discover_routes


def session():
    pass


def login(db=Depends(session)):
    pass


def admin(user=Depends(login), db=Depends(session)):
    pass


def bare_app(**settings) -> FastAPI:
    return FastAPI(docs_url=None, redoc_url=None, openapi_url=None, **settings)


def endpoint():
    pass


def keys(app: FastAPI) -> list[str]:
    return [route.key for route in discover_routes(app)]


def test_nested_routers_have_full_paths_and_inherited_dependencies():
    items = APIRouter(prefix="/{order_id}/items")
    items.get("/{item_id}")(endpoint)
    orders = APIRouter(prefix="/orders", dependencies=[Depends(login)])
    orders.include_router(items)
    app = bare_app()
    app.include_router(orders, prefix="/api", dependencies=[Depends(admin)])

    [route] = discover_routes(app)

    assert route.key == "GET /api/orders/{order_id}/items/{item_id}"
    assert set(route.dependencies) == {admin, login, session}
    assert len(route.dependencies) == 3


def test_one_router_included_twice_gives_two_routes():
    router = APIRouter()
    router.get("/x")(endpoint)
    app = bare_app()
    app.include_router(router, prefix="/a")
    app.include_router(router, prefix="/b")
    assert keys(app) == ["GET /a/x", "GET /b/x"]


def test_each_method_is_a_route_but_head_is_part_of_get():
    app = bare_app()
    app.api_route("/both", methods=["GET", "HEAD", "POST"])(endpoint)
    app.head("/head-only")(endpoint)
    assert keys(app) == ["GET /both", "POST /both", "HEAD /head-only"]


def test_a_separately_written_head_route_is_listed():
    app = bare_app()
    app.get("/file")(endpoint)
    app.head("/file")(endpoint)
    assert keys(app) == ["GET /file", "HEAD /file"]


def test_routes_that_cannot_be_tested_are_still_listed():
    async def socket(websocket: WebSocket):
        pass

    app = bare_app()
    router = APIRouter(prefix="/live")
    router.websocket("/feed")(socket)
    app.include_router(router)
    app.mount("/sub", bare_app())
    app.add_route("/any", HTTPEndpoint)

    routes = discover_routes(app)

    assert [route.key for route in routes] == ["WEBSOCKET /live/feed", "MOUNT /sub", "ANY /any"]
    assert not any(route.testable for route in routes)


def test_fastapi_documentation_routes_are_listed():
    assert {"GET /openapi.json", "GET /docs", "GET /redoc"} <= set(keys(FastAPI()))


def test_only_the_first_of_two_equal_routes_is_listed():
    def second():
        pass

    app = bare_app()
    app.get("/x")(endpoint)
    app.get("/x")(second)
    [route] = discover_routes(app)
    assert route.line == endpoint.__code__.co_firstlineno


def test_file_and_line_point_at_the_endpoint():
    app = bare_app()
    app.get("/x")(endpoint)
    [route] = discover_routes(app)
    assert Path(route.file) == Path(__file__)
    assert route.line == endpoint.__code__.co_firstlineno

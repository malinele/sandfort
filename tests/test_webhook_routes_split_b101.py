"""Round 116 (B101): ``routes/webhooks.py`` is split, with no change a client can see.

The delivery routes moved into ``routes/webhook_deliveries.py`` and the shared dependencies into
``routes/webhook_common.py``. The router keeps the same routes in the same order, with the same
paths, names and tags, every route keeps the org-wide writer dependency, and the exported
OpenAPI document does not change.
"""

from collections.abc import Iterator
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.routing import APIRoute

from sandfort.api.openapi import OPENAPI_PATH, build_document, render_spec
from sandfort.api.routes import webhook_common, webhook_deliveries, webhook_rotate, webhooks

ROOT = Path(__file__).resolve().parents[1]
ROUTES_DIR = ROOT / "src" / "sandfort" / "api" / "routes"
BASE = "/v1/webhooks"
ONE = BASE + "/{endpoint_id}"
DELIVERIES = ONE + "/deliveries"
EXPECTED_ROUTES = [
    ("POST", BASE, "create_endpoint"),
    ("GET", BASE, "list_endpoints"),
    ("GET", ONE, "get_endpoint"),
    ("PATCH", ONE, "update_endpoint"),
    ("DELETE", ONE, "delete_endpoint"),
    ("GET", DELIVERIES, "list_deliveries"),
    ("GET", DELIVERIES + "/{delivery_id}", "get_delivery"),
    ("POST", DELIVERIES + "/{delivery_id}/redeliver", "redeliver"),
    ("POST", ONE + "/rotate-secret", "rotate_secret"),  # round 117, B78
]
MAX_WEBHOOKS_LINES = 300
MAX_MODULE_LINES = 400


def _api_routes() -> list[Any]:
    """The routes ``webhooks.router`` serves, with prefixes applied, in matching order.

    Recent FastAPI keeps an included router as one nested entry, so the routes are read from a
    small app that includes the router, and nested entries are flattened in order.
    """
    app = FastAPI()
    app.include_router(webhooks.router)
    return list(_flatten(app.routes))


def _flatten(routes: list[Any]) -> Iterator[Any]:
    for route in routes:
        if isinstance(route, APIRoute):
            yield route
        elif hasattr(route, "effective_route_contexts"):
            yield from route.effective_route_contexts()


def _dependency_calls(route: Any) -> set[object]:
    found: set[object] = set()
    pending = list(route.dependant.dependencies)
    while pending:
        item = pending.pop()
        found.add(item.call)
        pending.extend(item.dependencies)
    return found


def _line_count(name: str) -> int:
    return len((ROUTES_DIR / name).read_text(encoding="utf-8").splitlines())


def test_the_router_lists_the_same_routes_in_the_same_order() -> None:
    listed = [
        (sorted(route.methods)[0], route.path, route.endpoint.__name__)
        for route in _api_routes()
    ]

    assert listed == EXPECTED_ROUTES


def test_every_route_keeps_its_name_and_tag() -> None:
    for route in _api_routes():
        assert route.name == route.endpoint.__name__
        assert route.tags == ["webhooks"]


def test_every_route_still_needs_the_org_wide_writer() -> None:
    for route in _api_routes():
        assert webhook_common.org_wide_writer in _dependency_calls(route), route.path


def test_the_delivery_routes_live_in_their_own_module() -> None:
    moved = {"list_deliveries", "get_delivery", "redeliver"}

    module_routes = {route.endpoint.__name__ for route in webhook_deliveries.router.routes}  # type: ignore[attr-defined]

    assert module_routes == moved
    for route in _api_routes():
        owner = route.endpoint.__module__
        expected = webhook_deliveries if route.endpoint.__name__ in moved else webhooks
        expected = webhook_rotate if route.endpoint.__name__ == "rotate_secret" else expected
        assert owner == expected.__name__


def test_the_rendered_spec_equals_the_committed_one() -> None:
    assert OPENAPI_PATH.read_text(encoding="utf-8") == render_spec(build_document())


def test_the_split_modules_stay_under_the_size_limits() -> None:
    assert _line_count("webhooks.py") <= MAX_WEBHOOKS_LINES
    assert _line_count("webhook_deliveries.py") < MAX_MODULE_LINES
    assert _line_count("webhook_common.py") < MAX_MODULE_LINES

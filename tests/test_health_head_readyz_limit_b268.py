"""B268: ``HEAD`` on ``/healthz`` and ``/readyz``, and a per-peer limit on ``/readyz``.

``/readyz`` opens a unit of work and calls the driver on every request and takes no key, so the
per-key limiter never sees it. A token bucket per connection peer address bounds it (a burst of
20, then 1 per second), with the same switch as the console page. ``/healthz`` and
``/v1/status`` stay unlimited. Uptime probes often send ``HEAD``: both probes answer it with the
``GET`` status and headers and no body, out of the exported spec.
"""

import re
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from types import TracebackType
from typing import Any

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI

from sandfort.api.app import create_app, create_worker_app
from sandfort.api.openapi import OPENAPI_PATH, build_document, render_spec
from sandfort.api.routes.health import (
    READYZ_BURST,
    READYZ_LIMITED_MESSAGE,
    READYZ_LIMITER_ATTR,
    READYZ_REFILL_PER_S,
)
from sandfort.config import Settings

ROOT = Path(__file__).resolve().parents[1]
PEER = "203.0.113.7"

Make = Callable[..., FastAPI]


def migrated_url(tmp_path: Path) -> str:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'b268.db'}"
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    return url


@pytest.fixture
async def make_app(tmp_path: Path) -> AsyncIterator[Make]:
    url = migrated_url(tmp_path)
    apps: list[FastAPI] = []

    def build(*, worker: bool = False, **overrides: Any) -> FastAPI:
        settings = Settings(
            driver="fake", database_url=url, api_key_pepper="test-pepper", **overrides
        )
        app = create_worker_app(settings) if worker else create_app(settings)
        apps.append(app)
        return app

    try:
        yield build
    finally:
        for app in apps:
            await app.state.engine.dispose()


def client(app: FastAPI, peer: str = PEER) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=app, client=(peer, 4000), raise_app_exceptions=False)
    return httpx.AsyncClient(transport=transport, base_url="http://test")


def count_driver_calls(app: FastAPI) -> list[int]:
    calls = [0]
    original = app.state.driver.list_managed

    async def counted(*args: Any, **kwargs: Any) -> Any:
        calls[0] += 1
        return await original(*args, **kwargs)

    app.state.driver.list_managed = counted
    return calls


class BrokenUnitOfWork:
    async def __aenter__(self) -> "BrokenUnitOfWork":
        raise RuntimeError("database down")

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        return None


def break_driver(app: FastAPI) -> None:
    async def broken(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("daemon unreachable")

    app.state.driver.list_managed = broken


def break_database(app: FastAPI) -> None:
    app.state.uow_factory = BrokenUnitOfWork


# --- HEAD ---------------------------------------------------------------------------------


@pytest.mark.parametrize("path", ["/healthz", "/readyz"])
async def test_head_answers_the_get_status_and_length_with_an_empty_body(
    make_app: Make, path: str
) -> None:
    app = make_app()
    async with client(app) as http:
        got = await http.get(path)
        head = await http.head(path)

    assert got.status_code == head.status_code == 200
    assert head.content == b""
    assert head.headers["content-length"] == str(len(got.content))
    assert head.headers["content-type"] == got.headers["content-type"] == "application/json"


@pytest.mark.parametrize("breaker", [break_driver, break_database], ids=["driver", "database"])
async def test_head_readyz_answers_503_with_no_body_when_a_check_fails(
    make_app: Make, breaker: Callable[[FastAPI], None]
) -> None:
    app = make_app()
    breaker(app)
    async with client(app) as http:
        got = await http.get("/readyz")
        head = await http.head("/readyz")

    assert got.status_code == head.status_code == 503
    assert head.content == b""
    assert head.headers["retry-after"] == got.headers["retry-after"]
    assert head.headers["content-type"] == got.headers["content-type"]


async def test_get_readyz_keeps_the_failing_component(make_app: Make) -> None:
    app = make_app()
    break_database(app)
    async with client(app) as http:
        database = await http.get("/readyz")
    other = make_app()
    break_driver(other)
    async with client(other) as http:
        driver = await http.get("/readyz")

    assert database.json()["error"]["details"]["component"] == "database"
    assert driver.json()["error"]["details"]["component"] == "driver"
    assert database.json()["error"]["code"] == driver.json()["error"]["code"] == "CAPACITY"


async def test_head_on_another_route_still_answers_405(make_app: Make) -> None:
    app = make_app()
    async with client(app) as http:
        response = await http.head("/v1/sandboxes")

    assert response.status_code == 405


def test_the_exported_spec_is_unchanged_and_lists_get_only() -> None:
    document = build_document()

    assert OPENAPI_PATH.read_bytes() == render_spec(document).encode("utf-8")
    assert sorted(document["paths"]["/healthz"]) == ["get"]
    assert sorted(document["paths"]["/readyz"]) == ["get"]


# --- the /readyz limit ----------------------------------------------------------------------


def test_the_limit_constants() -> None:
    assert READYZ_BURST == 20
    assert READYZ_REFILL_PER_S == 1
    assert READYZ_LIMITED_MESSAGE == "too many readiness checks from this address"
    assert READYZ_LIMITER_ATTR == "readyz_rate_limiter"


async def test_readyz_stops_a_burst_per_peer_before_touching_the_driver(make_app: Make) -> None:
    app = make_app()
    calls = count_driver_calls(app)
    async with client(app) as http:
        statuses = [(await http.get("/readyz")).status_code for _ in range(READYZ_BURST)]
        refused = await http.get("/readyz")

    assert statuses == [200] * READYZ_BURST
    assert refused.status_code == 429
    assert refused.json()["error"]["code"] == "RATE_LIMITED"
    assert refused.json()["error"]["message"] == READYZ_LIMITED_MESSAGE
    assert int(refused.headers["retry-after"]) >= 1
    assert calls[0] == READYZ_BURST


class CountingUnitOfWork:
    """Wraps a unit of work and counts how often it is opened (built is not opened)."""

    def __init__(self, inner: Any, opened: list[int]) -> None:
        self._inner = inner
        self._opened = opened

    async def __aenter__(self) -> Any:
        self._opened[0] += 1
        return await self._inner.__aenter__()

    async def __aexit__(self, *exc_info: Any) -> Any:
        return await self._inner.__aexit__(*exc_info)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


async def test_an_empty_bucket_opens_no_unit_of_work(make_app: Make) -> None:
    app = make_app()
    opened = [0]
    factory = app.state.uow_factory
    app.state.uow_factory = lambda: CountingUnitOfWork(factory(), opened)
    async with client(app) as http:
        for _ in range(READYZ_BURST):
            await http.get("/readyz")
        refused = await http.get("/readyz")

    assert refused.status_code == 429
    assert opened[0] == READYZ_BURST


async def test_head_readyz_takes_a_token_from_the_same_bucket(make_app: Make) -> None:
    app = make_app()
    calls = count_driver_calls(app)
    async with client(app) as http:
        for _ in range(READYZ_BURST):
            await http.head("/readyz")
        head = await http.head("/readyz")
        got = await http.get("/readyz")

    assert head.status_code == got.status_code == 429
    assert head.content == b""
    assert int(head.headers["retry-after"]) >= 1
    assert calls[0] == READYZ_BURST


async def test_another_peer_is_unaffected(make_app: Make) -> None:
    app = make_app()
    async with client(app, "198.51.100.1") as first:
        for _ in range(READYZ_BURST):
            await first.get("/readyz")
        blocked = await first.get("/readyz")
    async with client(app, "198.51.100.2") as second:
        other = await second.get("/readyz")

    assert blocked.status_code == 429
    assert other.status_code == 200


async def test_ipv6_peers_in_one_64_share_a_bucket(make_app: Make) -> None:
    app = make_app()
    async with client(app, "2001:db8:1:2::1") as first:
        for _ in range(READYZ_BURST):
            await first.get("/readyz")
    async with client(app, "2001:db8:1:2:ffff::9") as same_64:
        shared = await same_64.get("/readyz")
    async with client(app, "2001:db8:1:3::1") as other_64:
        other = await other_64.get("/readyz")

    assert shared.status_code == 429
    assert other.status_code == 200


async def test_the_limit_is_off_when_rate_limiting_is_off(make_app: Make) -> None:
    app = make_app(rate_limit_enabled=False)
    async with client(app) as http:
        statuses = {(await http.get("/readyz")).status_code for _ in range(READYZ_BURST + 5)}

    assert statuses == {200}


@pytest.mark.parametrize("path", ["/healthz", "/v1/status"])
async def test_healthz_and_status_are_never_limited(make_app: Make, path: str) -> None:
    app = make_app()
    async with client(app) as http:
        statuses = {(await http.get(path)).status_code for _ in range(100)}

    assert statuses == {200}


async def test_the_worker_app_limits_readyz_with_the_same_bucket(make_app: Make) -> None:
    app = make_app(worker=True)
    async with client(app) as http:
        statuses = [(await http.get("/readyz")).status_code for _ in range(READYZ_BURST)]
        refused = await http.get("/readyz")
        head = await http.head("/healthz")

    assert statuses == [200] * READYZ_BURST
    assert refused.status_code == 429
    assert refused.json()["error"]["code"] == "RATE_LIMITED"
    assert int(refused.headers["retry-after"]) >= 1
    assert head.status_code == 200
    assert head.content == b""


async def test_an_app_without_settings_on_its_state_keeps_the_limit_on(make_app: Make) -> None:
    app = make_app(worker=True)
    del app.state.settings
    async with client(app) as http:
        statuses = [(await http.get("/readyz")).status_code for _ in range(READYZ_BURST)]
        refused = await http.get("/readyz")

    assert statuses == [200] * READYZ_BURST
    assert refused.status_code == 429


async def test_the_worker_app_follows_the_rate_limit_switch(make_app: Make) -> None:
    app = make_app(worker=True, rate_limit_enabled=False)
    async with client(app) as http:
        statuses = {(await http.get("/readyz")).status_code for _ in range(READYZ_BURST + 5)}

    assert statuses == {200}


# --- the connect guide ----------------------------------------------------------------------

GUIDE_SENTENCES = (
    "`HEAD /v1/status`, `HEAD /healthz` and `HEAD /readyz` answer with the status and headers of "
    "the `GET` answer and no body, for uptime probes;",
    "`HEAD` on `/docs`, `/redoc` and `/docs/init.js` does the same.",
    "`/readyz` is limited per connection peer address (a burst of 20, then 1 per second, 429 "
    "`RATE_LIMITED` with `Retry-After`); `/healthz` and `/v1/status` are not.",
)


@pytest.mark.parametrize("sentence", GUIDE_SENTENCES)
def test_the_connect_guide_carries_the_sentence(sentence: str) -> None:
    text = re.sub(r"\s+", " ", (ROOT / "docs" / "connect-guide.md").read_text(encoding="utf-8"))

    assert sentence in text

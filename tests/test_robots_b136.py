"""B136: the api tells crawlers to stay out (``/robots.txt`` and ``X-Robots-Tag: noindex``).

The full ``create_app`` on the fake driver and a temp SQLite database. The header test walks the
answers a crawler meets: 200, 401, 404, 405, 422, 429 and 5xx. The proxy apps are separate ASGI
apps that do not run the api middleware, so they get neither the header nor the route.
"""

from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from sqlalchemy import text

from sandfort.api.app import create_app
from sandfort.api.deps import get_uow
from sandfort.api.robots import ROBOTS_BODY, ROBOTS_PATH
from sandfort.auth.api_keys import generate_api_key
from sandfort.config import Settings
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.org import ApiKey, Org, Scope
from sandfort.ids import new_api_key_id, new_org_id

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
PEPPER = "test-pepper"
TAG = "x-robots-tag"


async def make_app(tmp_path: Path, **overrides: Any) -> AsyncIterator[FastAPI]:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'robots.db'}"
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    application = create_app(
        Settings(driver="fake", database_url=url, api_key_pepper=PEPPER, **overrides)
    )
    try:
        yield application
    finally:
        await application.state.engine.dispose()


@pytest.fixture
async def app(tmp_path: Path) -> AsyncIterator[FastAPI]:
    async for application in make_app(tmp_path):
        yield application


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
        yield http


async def seed_key(app: FastAPI) -> dict[str, str]:
    org = Org(id=new_org_id(), name="Acme", slug="acme", created_at=NOW)
    generated = generate_api_key(PEPPER)
    stored = ApiKey(
        id=new_api_key_id(),
        org_id=org.id,
        name="ci",
        prefix=generated.prefix,
        secret_hash=generated.secret_hash,
        scopes=frozenset(Scope),
        created_at=NOW,
    )
    async with UnitOfWork(app.state.session_factory) as uow:
        await uow.orgs.add(org)
        await uow.api_keys.add(stored)
        await uow.commit()
    return {"Authorization": f"Bearer {generated.key}"}


async def audit_row_count(app: FastAPI) -> int:
    async with app.state.session_factory() as session:
        return int((await session.execute(text("SELECT count(*) FROM audit_events"))).scalar_one())


async def test_robots_txt_disallows_everything_without_authentication(
    client: httpx.AsyncClient,
) -> None:
    response = await client.get("/robots.txt")

    assert response.status_code == 200
    assert response.content == b"User-agent: *\nDisallow: /\n"
    assert response.text == ROBOTS_BODY
    assert response.headers["content-type"].split(";")[0] == "text/plain"
    assert response.headers[TAG] == "noindex"


async def test_robots_txt_answers_head_with_the_same_headers_and_no_body(
    client: httpx.AsyncClient,
) -> None:
    get = await client.get("/robots.txt")
    head = await client.head("/robots.txt")

    assert head.status_code == 200
    assert head.content == b""
    assert head.headers["content-type"] == get.headers["content-type"]
    assert head.headers["content-length"] == get.headers["content-length"] == "26"
    assert head.headers[TAG] == "noindex"


async def test_robots_txt_refuses_other_methods(client: httpx.AsyncClient) -> None:
    response = await client.post("/robots.txt")

    assert response.status_code == 405
    assert set(response.headers["allow"].replace(" ", "").split(",")) == {"GET", "HEAD"}


async def test_robots_txt_writes_no_audit_row_even_with_a_key(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    headers = await seed_key(app)
    before = await audit_row_count(app)

    got = await client.get("/robots.txt", headers=headers)
    head = await client.head("/robots.txt", headers=headers)

    assert (got.status_code, head.status_code) == (200, 200)
    assert head.content == b""
    assert await audit_row_count(app) == before


async def test_robots_txt_is_not_in_the_openapi_spec(client: httpx.AsyncClient) -> None:
    assert (await client.get(ROBOTS_PATH)).status_code == 200

    spec = (await client.get("/openapi.json")).json()

    assert ROBOTS_PATH not in spec["paths"]


async def test_robots_txt_does_not_consume_a_rate_limit_bucket(tmp_path: Path) -> None:
    async for app in make_app(tmp_path, rate_limit_burst=1, rate_limit_refill_per_s=1):
        headers = await seed_key(app)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
            for _ in range(5):
                assert (await http.get("/robots.txt", headers=headers)).status_code == 200
            assert (await http.get("/v1/auth/whoami", headers=headers)).status_code == 200


async def test_healthz_carries_the_tag(client: httpx.AsyncClient) -> None:
    response = await client.get("/healthz")

    assert response.status_code == 200
    assert response.headers[TAG] == "noindex"


async def test_a_401_carries_the_tag(client: httpx.AsyncClient) -> None:
    response = await client.get("/v1/sandboxes")

    assert response.status_code == 401
    assert response.headers[TAG] == "noindex"


async def test_a_404_carries_the_tag(client: httpx.AsyncClient) -> None:
    response = await client.get("/v1/nothing-here")

    assert response.status_code == 404
    assert response.headers[TAG] == "noindex"


async def test_a_405_carries_the_tag(client: httpx.AsyncClient) -> None:
    response = await client.post("/healthz")

    assert response.status_code == 405
    assert response.headers[TAG] == "noindex"


async def test_a_422_carries_the_tag(app: FastAPI, client: httpx.AsyncClient) -> None:
    headers = await seed_key(app)

    response = await client.get("/v1/auth/whoami", params={"bogus": "1"}, headers=headers)

    assert response.status_code == 422
    assert response.headers[TAG] == "noindex"


async def test_a_429_carries_the_tag(tmp_path: Path) -> None:
    async for app in make_app(tmp_path, rate_limit_burst=1, rate_limit_refill_per_s=1):
        headers = await seed_key(app)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
            statuses = [(await http.get("/v1/auth/whoami", headers=headers)) for _ in range(3)]

        limited = [r for r in statuses if r.status_code == 429]
        assert limited
        assert all(r.headers[TAG] == "noindex" for r in limited)


async def test_a_503_carries_the_tag(app: FastAPI, client: httpx.AsyncClient) -> None:
    class BrokenUow:
        async def __aenter__(self) -> None:
            raise RuntimeError("database down")

    app.dependency_overrides[get_uow] = BrokenUow
    response = await client.get("/readyz")

    assert response.status_code == 503
    assert response.headers[TAG] == "noindex"


async def test_an_unhandled_500_carries_the_tag(app: FastAPI, client: httpx.AsyncClient) -> None:
    async def boom() -> None:
        raise RuntimeError("secret detail")

    app.add_api_route("/boom-b136", boom, methods=["GET"], include_in_schema=False)
    response = await client.get("/boom-b136")

    assert response.status_code == 500
    assert response.headers[TAG] == "noindex"


async def test_a_route_that_sets_its_own_tag_keeps_it(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    from fastapi.responses import JSONResponse

    async def own() -> JSONResponse:
        return JSONResponse({"ok": True}, headers={"X-Robots-Tag": "none"})

    app.add_api_route("/own-b136", own, methods=["GET"], include_in_schema=False)
    response = await client.get("/own-b136")

    assert response.headers[TAG] == "none"

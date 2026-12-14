"""B269: the COOP, Permissions-Policy and CORP security headers (no COEP).

Every answer carries COOP ``same-origin`` and a ``Permissions-Policy`` that turns off the device
features (clipboard and fullscreen stay on for the Swagger UI copy buttons). JSON and empty
answers, the same set that gets the CSP, also carry CORP ``same-origin``; the HTML pages and the
docs init script do not, so nothing the pages load is refused. No answer carries
``Cross-Origin-Embedder-Policy``: ``/docs`` and ``/redoc`` load their bundles from a CDN.
"""

import re
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse

from sandfort.api.app import create_app, create_worker_app
from sandfort.api.docs_pages import SWAGGER_INIT_PATH
from sandfort.api.security_headers import (
    CROSS_ORIGIN_OPENER_POLICY_HEADER,
    CROSS_ORIGIN_OPENER_POLICY_VALUE,
    CROSS_ORIGIN_RESOURCE_POLICY_HEADER,
    CROSS_ORIGIN_RESOURCE_POLICY_VALUE,
    PERMISSIONS_POLICY_HEADER,
    PERMISSIONS_POLICY_VALUE,
    SecurityHeadersMiddleware,
)
from sandfort.config import Settings

ROOT = Path(__file__).resolve().parents[1]
COOP = "cross-origin-opener-policy"
CORP = "cross-origin-resource-policy"
PERMISSIONS = "permissions-policy"
COEP = "cross-origin-embedder-policy"
EXPECTED_PERMISSIONS = (
    "accelerometer=(), camera=(), display-capture=(), geolocation=(), gyroscope=(), hid=(), "
    "magnetometer=(), microphone=(), midi=(), payment=(), serial=(), usb=(), "
    "xr-spatial-tracking=()"
)
JSON_PATHS = ("/healthz", "/readyz", "/v1/status", "/v1/no-such-route")
PAGE_PATHS = ("/docs", "/redoc", SWAGGER_INIT_PATH, "/console")


def migrated_settings(tmp_path: Path) -> Settings:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'b269.db'}"
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    return Settings(driver="fake", database_url=url, api_key_pepper="test-pepper")


@pytest.fixture
async def real_app(tmp_path: Path) -> AsyncIterator[FastAPI]:
    app = create_app(migrated_settings(tmp_path))
    try:
        yield app
    finally:
        await app.state.engine.dispose()


async def fetch(app: FastAPI, path: str) -> httpx.Response:
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        return await client.get(path)


def assert_every_answer_headers(response: httpx.Response) -> None:
    assert response.headers[COOP] == "same-origin"
    assert response.headers[PERMISSIONS] == EXPECTED_PERMISSIONS
    assert COEP not in response.headers


def test_the_constants_carry_the_exact_values() -> None:
    assert CROSS_ORIGIN_OPENER_POLICY_HEADER == "Cross-Origin-Opener-Policy"
    assert CROSS_ORIGIN_OPENER_POLICY_VALUE == "same-origin"
    assert CROSS_ORIGIN_RESOURCE_POLICY_HEADER == "Cross-Origin-Resource-Policy"
    assert CROSS_ORIGIN_RESOURCE_POLICY_VALUE == "same-origin"
    assert PERMISSIONS_POLICY_HEADER == "Permissions-Policy"
    assert PERMISSIONS_POLICY_VALUE == EXPECTED_PERMISSIONS
    assert "clipboard" not in PERMISSIONS_POLICY_VALUE
    assert "fullscreen" not in PERMISSIONS_POLICY_VALUE


@pytest.mark.parametrize("path", JSON_PATHS)
async def test_json_answers_carry_all_three_headers(real_app: FastAPI, path: str) -> None:
    response = await fetch(real_app, path)

    assert response.headers["content-type"].startswith("application/json")
    assert_every_answer_headers(response)
    assert response.headers[CORP] == "same-origin"


async def test_the_404_error_envelope_carries_all_three_headers(real_app: FastAPI) -> None:
    response = await fetch(real_app, "/v1/no-such-route")

    assert response.status_code == 404
    assert response.json()["error"]["code"] == "NOT_FOUND"
    assert_every_answer_headers(response)
    assert response.headers[CORP] == "same-origin"


@pytest.mark.parametrize("path", PAGE_PATHS)
async def test_pages_and_the_init_script_get_coop_and_permissions_but_no_corp(
    real_app: FastAPI, path: str
) -> None:
    response = await fetch(real_app, path)

    assert response.status_code == 200, path
    assert_every_answer_headers(response)
    assert CORP not in response.headers


async def test_head_status_carries_all_three_headers(real_app: FastAPI) -> None:
    transport = httpx.ASGITransport(app=real_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.head("/v1/status")

    assert response.status_code == 200
    assert_every_answer_headers(response)
    assert response.headers[CORP] == "same-origin"


async def test_the_worker_app_carries_the_headers(tmp_path: Path) -> None:
    app = create_worker_app(migrated_settings(tmp_path))
    try:
        response = await fetch(app, "/healthz")
    finally:
        await app.state.engine.dispose()

    assert response.status_code == 200
    assert_every_answer_headers(response)
    assert response.headers[CORP] == "same-origin"


def small_app() -> FastAPI:
    app = FastAPI()
    app.add_middleware(SecurityHeadersMiddleware)

    @app.get("/own")
    async def own_route() -> JSONResponse:
        return JSONResponse(
            {"ok": True},
            headers={COOP: "unsafe-none", PERMISSIONS: "camera=(self)", CORP: "cross-origin"},
        )

    @app.get("/page", response_class=HTMLResponse)
    async def page_route() -> str:
        return "<html></html>"

    @app.get("/boom")
    async def boom_route() -> None:
        raise RuntimeError("secret detail")

    return app


async def test_values_a_route_set_are_not_overwritten() -> None:
    response = await fetch(small_app(), "/own")

    assert response.headers[COOP] == "unsafe-none"
    assert response.headers[PERMISSIONS] == "camera=(self)"
    assert response.headers[CORP] == "cross-origin"


async def test_an_html_answer_gets_no_corp() -> None:
    response = await fetch(small_app(), "/page")

    assert_every_answer_headers(response)
    assert CORP not in response.headers


async def test_the_500_built_by_the_middleware_carries_all_three_headers() -> None:
    response = await fetch(small_app(), "/boom")

    assert response.status_code == 500
    assert "secret detail" not in response.text
    assert_every_answer_headers(response)
    assert response.headers[CORP] == "same-origin"


GUIDE_SENTENCE = (
    "Every answer also carries `Cross-Origin-Opener-Policy: same-origin` and a "
    "`Permissions-Policy` that turns off camera, microphone, geolocation, payment, USB and the "
    "other device features, and JSON and empty answers carry `Cross-Origin-Resource-Policy: "
    "same-origin`. No answer sends `Cross-Origin-Embedder-Policy`, because `/docs` and `/redoc` "
    "load their bundles from `cdn.jsdelivr.net`."
)


def test_the_connect_guide_names_the_three_headers_and_no_coep() -> None:
    text = re.sub(r"\s+", " ", (ROOT / "docs" / "connect-guide.md").read_text(encoding="utf-8"))

    assert GUIDE_SENTENCE in text

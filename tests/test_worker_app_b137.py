"""B137: the worker-role app serves health probes only, with no docs pages and the api headers.

``create_worker_app`` used to keep FastAPI's default ``/docs``, ``/redoc`` and ``/openapi.json``
(an unauthenticated spec of an app that has no business routes) and skipped the security
headers middleware. Neither page nor spec is served now, and ``/healthz`` carries the same
fixed headers as the api role's ``/healthz``.
"""

from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI

from sandfort.api.app import create_app, create_worker_app
from sandfort.api.security_headers import ROBOTS_TAG_HEADER, ROBOTS_TAG_VALUE
from sandfort.config import Settings

ROOT = Path(__file__).resolve().parents[1]
HEADER_NAMES = (
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "x-robots-tag",
    "content-security-policy",
    "cache-control",
)


def settings_for(tmp_path: Path, role: str) -> Settings:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'worker-b137.db'}"
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    return Settings(driver="fake", database_url=url, api_key_pepper="test-pepper", role=role)


async def probe(app: FastAPI, path: str) -> httpx.Response:
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        return await client.get(path)


@pytest.fixture
async def worker_app(tmp_path: Path) -> AsyncIterator[FastAPI]:
    app = create_worker_app(settings_for(tmp_path, "worker"))
    try:
        yield app
    finally:
        await app.state.engine.dispose()


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json"])
async def test_the_worker_app_serves_no_docs_pages_or_spec(worker_app: FastAPI, path: str) -> None:
    response = await probe(worker_app, path)

    assert response.status_code == 404


async def test_the_worker_app_disables_the_docs_and_spec_urls_themselves(
    worker_app: FastAPI,
) -> None:
    # Review fix: FastAPI mounts the docs pages only while the spec url is set, so an
    # openapi_url set again later must not bring /docs and /redoc back unauthenticated.
    assert worker_app.openapi_url is None
    assert worker_app.docs_url is None
    assert worker_app.redoc_url is None


async def test_the_worker_app_healthz_carries_the_api_security_headers(
    tmp_path: Path, worker_app: FastAPI
) -> None:
    api = create_app(settings_for(tmp_path, "api"))
    try:
        expected = await probe(api, "/healthz")
        actual = await probe(worker_app, "/healthz")
    finally:
        await api.state.engine.dispose()

    assert actual.status_code == 200
    assert actual.headers[ROBOTS_TAG_HEADER] == ROBOTS_TAG_VALUE == "noindex"
    for name in HEADER_NAMES:
        assert actual.headers[name] == expected.headers[name], name


def test_create_worker_app_is_still_importable_from_the_app_module() -> None:
    from sandfort.api.app import create_worker_app as imported

    assert imported is create_worker_app

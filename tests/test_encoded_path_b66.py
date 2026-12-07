"""B66: an encoded slash or backslash in a ``/v1`` path is refused with 400 before routing.

No route takes a path-typed parameter, so ``/v1/sandboxes/sbx_1%2Ftoolbox`` never matched and
answered 404. It now answers 400 ``VALIDATION_ERROR`` before routing and authentication, with
the security headers, and writes no audit row. Query strings (a fs ``path`` value) are not
part of the path and stay unaffected, as does every other prefix.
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
from sandfort.api.encoded_path_guard import (
    DOT_SEGMENT_MESSAGE,
    ENCODED_PATH_MESSAGE,
    EncodedPathGuardMiddleware,
)
from sandfort.api.openapi import OPENAPI_PATH, build_document, render_spec
from sandfort.auth.api_keys import generate_api_key
from sandfort.config import Settings
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.org import ApiKey, Org, Scope
from sandfort.ids import new_api_key_id, new_org_id

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
PEPPER = "test-pepper"
SANDBOX = "sbx_00000000000000000000000000"
ENCODED_PATHS = [
    f"/v1/sandboxes/{SANDBOX}%2Ftoolbox",
    f"/v1/sandboxes/{SANDBOX}%2ftoolbox",
    f"/v1/sandboxes/{SANDBOX}%5Ctoolbox",
    f"/v1/sandboxes/{SANDBOX}%5ctoolbox",
    "/v1%2Fsandboxes",
]
# Review fix: the decoded forms of the same disagreement (a proxy that reads "\\" as "/", or one
# that decodes and resolves %2E%2E) reach the same handler with the same path parameter.
DISAGREEING_PATHS = [
    f"/v1/sandboxes/{SANDBOX}%2E%2E",
    "/v1/sandboxes/%2E%2E/stop",
    "/v1/sandboxes/%2e/stop",
    "/v1/sandboxes/%2E%2e",
]


@pytest.fixture
async def app(tmp_path: Path) -> AsyncIterator[FastAPI]:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'encoded-path.db'}"
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    application = create_app(Settings(driver="fake", database_url=url, api_key_pepper=PEPPER))
    try:
        yield application
    finally:
        await application.state.engine.dispose()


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


@pytest.mark.parametrize("path", ENCODED_PATHS)
async def test_an_encoded_slash_or_backslash_answers_400_before_authentication(
    client: httpx.AsyncClient, path: str
) -> None:
    response = await client.get(path)

    assert response.status_code == 400
    error = response.json()["error"]
    assert error["code"] == "VALIDATION_ERROR"
    assert error["message"] == ENCODED_PATH_MESSAGE
    assert ENCODED_PATH_MESSAGE == "encoded slash or backslash in the path is not allowed"


@pytest.mark.parametrize("path", ENCODED_PATHS)
async def test_the_refusal_writes_no_audit_row_even_with_a_key(
    app: FastAPI, client: httpx.AsyncClient, path: str
) -> None:
    headers = await seed_key(app)
    before = await audit_row_count(app)

    response = await client.get(path, headers=headers)

    assert response.status_code == 400
    assert await audit_row_count(app) == before


async def test_a_post_with_an_encoded_slash_is_refused_the_same_way(
    client: httpx.AsyncClient,
) -> None:
    response = await client.post(f"/v1/sandboxes/{SANDBOX}%2Fstop", json={})

    assert response.status_code == 400
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"


async def test_the_400_carries_the_security_headers_and_the_request_id(
    client: httpx.AsyncClient,
) -> None:
    response = await client.get(ENCODED_PATHS[0])

    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["x-robots-tag"] == "noindex"
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["error"]["request_id"] == response.headers["x-request-id"]


async def test_a_normal_sandbox_id_answers_as_before(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    headers = await seed_key(app)

    anonymous = await client.get(f"/v1/sandboxes/{SANDBOX}")
    authenticated = await client.get(f"/v1/sandboxes/{SANDBOX}", headers=headers)

    assert anonymous.status_code == 401
    assert authenticated.status_code == 404


async def test_an_encoded_slash_in_the_query_string_is_unaffected(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    headers = await seed_key(app)
    path = f"/v1/sandboxes/{SANDBOX}/toolbox/fs/stat"

    anonymous = await client.get(path, params={"path": "/tmp/a"})
    authenticated = await client.get(path + "?path=%2Ftmp%2Fa%5Cb", headers=headers)

    assert anonymous.status_code == 401
    assert authenticated.status_code == 404


@pytest.mark.parametrize("path", ["/robots.txt", "/healthz", "/console/x%2Fy"])
async def test_paths_outside_v1_are_not_touched(client: httpx.AsyncClient, path: str) -> None:
    response = await client.get(path)

    assert response.status_code != 400


async def test_a_websocket_handshake_with_an_encoded_slash_is_refused() -> None:
    sent: list[dict[str, Any]] = []
    reached: list[bool] = []

    async def downstream(scope: Any, receive: Any, send: Any) -> None:
        reached.append(True)

    async def receive() -> dict[str, Any]:
        return {"type": "websocket.connect"}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    guard = EncodedPathGuardMiddleware(downstream)
    scope = {
        "type": "websocket",
        "path": f"/v1/sandboxes/{SANDBOX}/x/y",
        "raw_path": f"/v1/sandboxes/{SANDBOX}%2Fx/y".encode(),
        "headers": [],
    }

    await guard(scope, receive, send)

    assert reached == []
    assert sent == [{"type": "websocket.close", "code": 1008}]


def test_the_exported_spec_is_unchanged() -> None:
    committed = OPENAPI_PATH.read_text(encoding="utf-8")

    assert committed == render_spec(build_document())


@pytest.mark.parametrize("path", DISAGREEING_PATHS[1:])
async def test_an_encoded_dot_segment_answers_400(client: httpx.AsyncClient, path: str) -> None:
    response = await client.get(path)

    assert response.status_code == 400
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"
    assert response.json()["error"]["message"] == DOT_SEGMENT_MESSAGE


async def test_a_name_that_merely_holds_dots_is_not_a_dot_segment(
    client: httpx.AsyncClient,
) -> None:
    response = await client.get(DISAGREEING_PATHS[0])

    assert response.status_code == 401


@pytest.mark.parametrize(
    "path",
    [
        f"/v1/sandboxes/{SANDBOX}\\toolbox",
        "/v1/sandboxes/a\\b",
    ],
)
async def test_a_literal_backslash_in_the_decoded_path_is_refused(path: str) -> None:
    sent: list[dict[str, Any]] = []
    reached: list[bool] = []

    async def downstream(scope: Any, receive: Any, send: Any) -> None:
        reached.append(True)

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    scope = {
        "type": "http",
        "method": "GET",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": [],
        "state": {},
    }

    await EncodedPathGuardMiddleware(downstream)(scope, receive, send)

    assert reached == []
    assert sent[0]["status"] == 400


def test_the_guard_sits_outside_the_auth_failure_limiter_and_the_body_guards(
    tmp_path: Path,
) -> None:
    settings = Settings(
        driver="fake",
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'order.db'}",
        api_key_pepper=PEPPER,
        auth_failure_limit_per_minute=1,
    )
    stack = [entry.cls.__name__ for entry in create_app(settings).user_middleware]

    guard = stack.index("EncodedPathGuardMiddleware")
    for inner in ("AuthFailureLimitMiddleware", "TextGuardMiddleware", "BodyLimitMiddleware"):
        assert guard < stack.index(inner), inner  # user_middleware lists the outermost first


async def test_the_refusal_comes_before_the_auth_failure_limiter(tmp_path: Path) -> None:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'limited.db'}"
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    limited = create_app(
        Settings(
            driver="fake",
            database_url=url,
            api_key_pepper=PEPPER,
            auth_failure_limit_per_minute=1,
        )
    )
    bad = {"Authorization": "Bearer sf_not-a-key"}
    transport = httpx.ASGITransport(app=limited, raise_app_exceptions=False)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
            used_up = await http.get(f"/v1/sandboxes/{SANDBOX}", headers=bad)
            refused = await http.get(ENCODED_PATHS[0], headers=bad)
            limited_now = await http.get(f"/v1/sandboxes/{SANDBOX}", headers=bad)
    finally:
        await limited.state.engine.dispose()

    assert used_up.status_code == 401
    assert limited_now.status_code == 429
    assert refused.status_code == 400
    assert refused.json()["error"]["code"] == "VALIDATION_ERROR"

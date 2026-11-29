"""Round 109 (B60): ``GET /v1/auth/whoami`` names the caller's org, key id and scopes.

The audit facades of both SDKs default ``expected_org_id`` to the caller's org, so they need a
route that any valid key can read, an audit-only key included. It answers in the usual envelope,
401 without a key, writes no audit row, and is in the exported OpenAPI with the bearer scheme.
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

from sandfort.api.app import create_app
from sandfort.api.openapi import OPENAPI_PATH, build_document, render_spec
from sandfort.auth.api_keys import generate_api_key
from sandfort.config import Settings
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.org import ApiKey, Org, Scope
from sandfort.ids import new_api_key_id, new_org_id

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)
PEPPER = "test-pepper"
WHOAMI = "/v1/auth/whoami"
AUDIT_ONLY = frozenset({Scope.AUDIT_READ})


@pytest.fixture
async def app(tmp_path: Path) -> AsyncIterator[FastAPI]:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'whoami.db'}"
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


async def add_org(app: FastAPI, slug: str) -> str:
    org = Org(id=new_org_id(), name=slug, slug=slug, created_at=NOW)
    async with UnitOfWork(app.state.session_factory) as uow:
        await uow.orgs.add(org)
        await uow.commit()
    return org.id


async def add_key(app: FastAPI, org_id: str, scopes: frozenset[Scope]) -> tuple[str, str]:
    """``(raw key, key id)``."""
    generated = generate_api_key(PEPPER)
    stored = ApiKey(
        id=new_api_key_id(),
        org_id=org_id,
        name="reviewer",
        prefix=generated.prefix,
        secret_hash=generated.secret_hash,
        scopes=scopes,
        created_at=NOW,
    )
    async with UnitOfWork(app.state.session_factory) as uow:
        await uow.api_keys.add(stored)
        await uow.commit()
    return generated.key, stored.id


async def audit_rows(app: FastAPI, org_id: str) -> int:
    async with UnitOfWork(app.state.session_factory) as uow:
        return len(list(await uow.audit.list(org_id, limit=500)))


def bearer(key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}"}


async def test_an_audit_only_key_reads_its_org_key_id_and_scopes(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    org_id = await add_org(app, "acme")
    key, key_id = await add_key(app, org_id, AUDIT_ONLY)

    reply = await client.get(WHOAMI, headers=bearer(key))

    assert reply.status_code == 200
    body = reply.json()
    assert body["success"] is True and body["error"] is None
    assert body["data"] == {"org_id": org_id, "key_id": key_id, "scopes": ["audit:read"]}


async def test_the_scopes_are_sorted_and_each_org_sees_its_own_id(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    org_a, org_b = await add_org(app, "org-a"), await add_org(app, "org-b")
    key_a, _ = await add_key(app, org_a, frozenset({Scope.SANDBOXES_WRITE, Scope.AUDIT_READ}))
    key_b, _ = await add_key(app, org_b, AUDIT_ONLY)

    seen_a = (await client.get(WHOAMI, headers=bearer(key_a))).json()["data"]
    seen_b = (await client.get(WHOAMI, headers=bearer(key_b))).json()["data"]

    assert seen_a["org_id"] == org_a and seen_b["org_id"] == org_b
    assert seen_a["scopes"] == ["audit:read", "sandboxes:write"]


async def test_without_a_key_or_with_a_wrong_one_it_is_401(client: httpx.AsyncClient) -> None:
    missing = await client.get(WHOAMI)
    wrong = await client.get(WHOAMI, headers=bearer("sf_not_a_real_key"))

    assert missing.status_code == 401 and wrong.status_code == 401
    assert missing.json()["success"] is False


async def test_an_unknown_query_parameter_is_a_422(app: FastAPI, client: httpx.AsyncClient) -> None:
    org_id = await add_org(app, "strict")
    key, _ = await add_key(app, org_id, AUDIT_ONLY)

    reply = await client.get(WHOAMI, headers=bearer(key), params={"org_id": "org_other"})

    assert reply.status_code == 422
    assert reply.json()["error"]["code"] == "VALIDATION_ERROR"


async def test_it_writes_no_audit_row(app: FastAPI, client: httpx.AsyncClient) -> None:
    org_id = await add_org(app, "quiet")
    key, _ = await add_key(app, org_id, AUDIT_ONLY)
    before = await audit_rows(app, org_id)

    for _ in range(3):
        assert (await client.get(WHOAMI, headers=bearer(key))).status_code == 200

    assert await audit_rows(app, org_id) == before


def test_the_route_is_in_the_exported_spec_with_the_bearer_scheme() -> None:
    document: dict[str, Any] = build_document()

    operation = document["paths"][WHOAMI]["get"]

    # The document requires the bearer scheme; only the public routes override it with [].
    assert document["security"] == [{"ApiKeyBearer": []}]
    assert "security" not in operation
    assert "200" in operation["responses"] and "401" in operation["responses"]
    assert operation["tags"] == ["auth"]
    assert set(document["paths"][WHOAMI]) == {"get"}


def test_the_committed_spec_carries_the_route_and_counts_92_operations_in_71_paths() -> None:
    committed = OPENAPI_PATH.read_text(encoding="utf-8")
    document = build_document()
    methods = {"get", "post", "put", "patch", "delete", "head"}

    operations = sum(1 for item in document["paths"].values() for name in item if name in methods)

    assert committed == render_spec(document)
    assert WHOAMI in document["paths"]
    assert (operations, len(document["paths"])) == (92, 71)

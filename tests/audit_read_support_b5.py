"""Fixtures and helpers for tests/test_audit_read_rows_b5.py (B5 phase 5).

An app on the fake driver and a temp SQLite database, a coalescer on a frozen clock, and the
reading helpers. Kept apart so the test file stays under the line limit.
"""

import json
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
from sandfort.api.deps import AUDIT_READ_COALESCER_ATTR
from sandfort.auth.api_keys import generate_api_key
from sandfort.clock import FrozenClock
from sandfort.config import Settings
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.events import AuditEvent
from sandfort.domain.org import ApiKey, Org, Scope
from sandfort.ids import new_api_key_id, new_org_id
from sandfort.services.admission import RefusalCoalescer
from sandfort.services.audit_reads import READ_COALESCE_WINDOW

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)
PEPPER = "test-pepper"
AUDIT = "/v1/audit-events"
EXPORT = f"{AUDIT}/export"
VERIFY = f"{AUDIT}/verify"
READ = "audit.read"
EXPORTED = "audit.exported"
SCOPES = frozenset({Scope.AUDIT_READ, Scope.SANDBOXES_READ, Scope.SANDBOXES_WRITE})


@pytest.fixture
async def app(tmp_path: Path) -> AsyncIterator[FastAPI]:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'read_rows.db'}"
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    application = create_app(Settings(driver="fake", database_url=url, api_key_pepper=PEPPER))
    try:
        yield application
    finally:
        await application.state.engine.dispose()


@pytest.fixture
def clock(app: FastAPI) -> FrozenClock:
    """The coalescer's clock: the hour moves only when the test moves it."""
    frozen = FrozenClock(NOW)
    coalescer = RefusalCoalescer(frozen, window=READ_COALESCE_WINDOW)
    setattr(app.state, AUDIT_READ_COALESCER_ATTR, coalescer)
    return frozen


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
        yield http


@pytest.fixture
async def org_id(app: FastAPI) -> str:
    org = Org(id=new_org_id(), name="Acme", slug="acme", created_at=NOW)
    async with UnitOfWork(app.state.session_factory) as uow:
        await uow.orgs.add(org)
        await uow.commit()
    return org.id


async def add_key(
    app: FastAPI, org_id: str, name: str, labels: dict[str, str] | None = None
) -> tuple[str, str]:
    """``(raw key, key id)``."""
    generated = generate_api_key(PEPPER)
    stored = ApiKey(
        id=new_api_key_id(),
        org_id=org_id,
        name=name,
        prefix=generated.prefix,
        secret_hash=generated.secret_hash,
        scopes=SCOPES,
        created_at=NOW,
        sandbox_labels=labels,
    )
    async with UnitOfWork(app.state.session_factory) as uow:
        await uow.api_keys.add(stored)
        await uow.commit()
    return generated.key, stored.id


@pytest.fixture
async def reviewer(app: FastAPI, org_id: str) -> tuple[str, str]:
    return await add_key(app, org_id, "reviewer")


async def rows(app: FastAPI, org_id: str, action: str | None = None) -> list[AuditEvent]:
    async with UnitOfWork(app.state.session_factory) as uow:
        return list(await uow.audit.list(org_id, action=action, limit=500))


async def get(client: httpx.AsyncClient, path: str, key: str, **params: Any) -> httpx.Response:
    return await client.get(path, headers={"Authorization": f"Bearer {key}"}, params=params)


def export_actions(response: httpx.Response) -> list[str]:
    """The action of each row line of an export (the trailer line has no action)."""
    lines = [json.loads(line) for line in response.text.splitlines()]
    return [line["action"] for line in lines if "action" in line]

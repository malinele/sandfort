"""Round 119 (B195): an upload whose held audit row settles an unexpected error logs it once.

``DeferredAudit.settle`` describes the error to write the upload's refusal row. With the default
``audit_outcome_for(error)`` that description logs ``unhandled error`` for an exception no handler
maps, and the security headers middleware then logs the same error again when it answers the
500 (B178 allows one line). The settle now leaves the line to the handler that answers.
FakeDriver, temp SQLite, httpx, the full api app.
"""

import logging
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
from sandfort.api.middleware.request_id import DeferredAudit
from sandfort.auth.api_keys import generate_api_key
from sandfort.clock import FrozenClock
from sandfort.config import Settings
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.events import ActorType
from sandfort.domain.org import ApiKey, Org, Scope
from sandfort.ids import new_api_key_id, new_org_id
from sandfort.services.audit import AuditRecorder

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)
PEPPER = "test-pepper"
SANDBOXES = "/v1/sandboxes"
UPLOAD_ACTION = "toolbox.fs.upload"
UNHANDLED = "unhandled error"
SCOPES = frozenset({Scope.SANDBOXES_READ, Scope.SANDBOXES_WRITE, Scope.TOOLBOX, Scope.AUDIT_READ})


@pytest.fixture
async def app(tmp_path: Path) -> AsyncIterator[FastAPI]:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'b195.db'}"
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    application = create_app(
        Settings(driver="fake", database_url=url, api_key_pepper=PEPPER, rate_limit_enabled=False)
    )
    try:
        yield application
    finally:
        await application.state.engine.dispose()


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
        yield http


async def seed(app: FastAPI) -> tuple[str, str]:
    """An org and a key: ``(org_id, secret)``."""
    org = Org(id=new_org_id(), name="Acme", slug="acme", created_at=NOW)
    generated = generate_api_key(PEPPER)
    stored = ApiKey(
        id=new_api_key_id(),
        org_id=org.id,
        name="ci",
        prefix=generated.prefix,
        secret_hash=generated.secret_hash,
        scopes=SCOPES,
        created_at=NOW,
    )
    async with UnitOfWork(app.state.session_factory) as uow:
        await uow.orgs.add(org)
        await uow.api_keys.add(stored)
        await uow.commit()
    return org.id, generated.key


def unhandled_lines(caplog: pytest.LogCaptureFixture) -> int:
    return sum(record.getMessage() == UNHANDLED for record in caplog.records)


def break_put_archive(app: FastAPI) -> None:
    """The archive write fails with an exception no handler maps (after the row is held)."""

    async def broken(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("archive bug")

    app.state.driver.put_archive = broken


async def test_an_upload_settling_an_unexpected_error_logs_it_once(
    app: FastAPI, client: httpx.AsyncClient, caplog: pytest.LogCaptureFixture
) -> None:
    org_id, key = await seed(app)
    auth = {"Authorization": f"Bearer {key}"}
    created = await client.post(SANDBOXES, headers=auth, json={})
    assert created.status_code == 201, created.text
    sandbox_id = created.json()["data"]["id"]
    break_put_archive(app)
    caplog.set_level(logging.ERROR)
    caplog.clear()

    response = await client.put(
        f"{SANDBOXES}/{sandbox_id}/toolbox/fs/upload",
        params={"path": "/tmp/x.bin"},
        content=b"payload",
        headers={**auth, "Content-Type": "application/octet-stream"},
    )

    assert response.status_code == 500, response.text
    assert unhandled_lines(caplog) == 1, caplog.text
    async with UnitOfWork(app.state.session_factory) as uow:
        rows = list(await uow.audit.list(org_id, action=UPLOAD_ACTION, limit=10))
    outcomes = sorted(row.outcome.value for row in rows)
    assert outcomes == ["error", "success"]  # the settle still writes the error row
    [error_row] = [row for row in rows if row.outcome.value == "error"]
    assert error_row.details["error_code"] == "INTERNAL"
    assert "supersedes" in error_row.details


class _Uow:
    """Enough of a unit of work for one held row: the recorder writes into ``rows``."""

    def __init__(self) -> None:
        self.rows: list[Any] = []
        self.audit = self

    async def __aenter__(self) -> "_Uow":
        return self

    async def __aexit__(self, *_exc: object) -> None:
        return None

    async def commit(self) -> None:
        return None

    async def latest_link(self, _org_id: str) -> None:
        return None

    async def add(self, event: Any, **_chain: Any) -> None:
        self.rows.append(event)


async def test_settle_itself_logs_no_unhandled_line(caplog: pytest.LogCaptureFixture) -> None:
    audit = DeferredAudit(AuditRecorder(FrozenClock(NOW)))
    uow = _Uow()
    await audit.record(  # what the toolbox records before the write; the row is held
        uow,  # type: ignore[arg-type]
        org_id="org_x",
        actor_type=ActorType.API_KEY,
        actor_id="key_x",
        action=UPLOAD_ACTION,
        target_type="sandbox",
        target_id="sbx_x",
        details={"path": "/tmp/x.bin"},
    )
    caplog.set_level(logging.ERROR)

    await audit.settle(uow, RuntimeError("archive bug"))  # type: ignore[arg-type]

    assert unhandled_lines(caplog) == 0, caplog.text
    [row] = uow.rows
    assert row.outcome.value == "error"
    assert row.details["error_code"] == "INTERNAL"

"""B55: a sandbox reports an issue it found, as an audit row, through ``/v1/sandboxes/{id}/issues``.

``POST`` answers 201 with the report, whose id is the id of the audit row it wrote. The text is
untrusted: it is normalised and secrets are replaced before anything is stored. ``GET`` lists the
newest 200 reports of the sandbox, newest first. Daemon-free: FakeDriver and a temp SQLite
database migrated to head. The helpers here are shared by the limits and event test files.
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
from sandfort.api.deps import AUDIT_RECORDER_ATTR
from sandfort.api.routes.sandbox_issues import get_issue_reports
from sandfort.auth.api_keys import generate_api_key
from sandfort.clock import Clock
from sandfort.config import Settings
from sandfort.db.repositories.ports import OutboxEventRecord
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.events import AuditEvent, AuditOutcome
from sandfort.domain.org import ApiKey, Org, Scope
from sandfort.ids import new_api_key_id, new_org_id
from sandfort.services.audit import AuditRecorder
from sandfort.services.events import EventPublisher, OutboxEventPublisher
from sandfort.services.issue_reports import IssueReportService
from sandfort.services.issue_text import digest

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
PEPPER = "test-pepper"
SANDBOXES = "/v1/sandboxes"
ACTION = "sandbox.issue_reported"
WRITER = frozenset({Scope.SANDBOXES_READ, Scope.SANDBOXES_WRITE})
READER = frozenset({Scope.SANDBOXES_READ})
RAW_KEY = "sf_" + "Q7x" * 12  # shaped like an API key, 36 key characters
REPORT = {"category": "network_policy", "summary": "egress reached a host off the allowlist"}


# --- shared helpers (imported by the limits and event test files) -------------------------


@pytest.fixture
async def app(tmp_path: Path) -> AsyncIterator[FastAPI]:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'b55.db'}"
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


async def add_key(
    app: FastAPI,
    org_id: str,
    scopes: frozenset[Scope] = WRITER,
    labels: dict[str, str] | None = None,
) -> tuple[str, str]:
    """Return ``(raw key, key id)``."""
    generated = generate_api_key(PEPPER)
    stored = ApiKey(
        id=new_api_key_id(),
        org_id=org_id,
        name="agent",
        prefix=generated.prefix,
        secret_hash=generated.secret_hash,
        scopes=scopes,
        sandbox_labels=labels,
        created_at=NOW,
    )
    async with UnitOfWork(app.state.session_factory) as uow:
        await uow.api_keys.add(stored)
        await uow.commit()
    return generated.key, stored.id


@pytest.fixture
async def org_id(app: FastAPI) -> str:
    return await add_org(app, "acme")


@pytest.fixture
async def key_pair(app: FastAPI, org_id: str) -> tuple[str, str]:
    return await add_key(app, org_id)


async def call(
    client: httpx.AsyncClient, method: str, path: str, key: str, **kwargs: Any
) -> httpx.Response:
    return await client.request(method, path, headers={"Authorization": f"Bearer {key}"}, **kwargs)


async def send(
    client: httpx.AsyncClient, method: str, path: str, key: str, *, status: int, **kwargs: Any
) -> dict[str, Any]:
    response = await call(client, method, path, key, **kwargs)
    assert response.status_code == status, response.text
    body: dict[str, Any] = response.json()
    return body


async def create_sandbox(
    client: httpx.AsyncClient, key: str, labels: dict[str, str] | None = None
) -> str:
    body = await send(client, "POST", SANDBOXES, key, status=201, json={"labels": labels or {}})
    sandbox_id: str = body["data"]["id"]
    return sandbox_id


def issues_path(sandbox_id: str) -> str:
    return f"{SANDBOXES}/{sandbox_id}/issues"


async def report(
    client: httpx.AsyncClient, key: str, sandbox_id: str, *, status: int = 201, **fields: Any
) -> dict[str, Any]:
    return await send(
        client, "POST", issues_path(sandbox_id), key, status=status, json={**REPORT, **fields}
    )


async def all_rows(app: FastAPI, org_id: str) -> list[AuditEvent]:
    async with UnitOfWork(app.state.session_factory) as uow:
        return list(await uow.audit.list(org_id, limit=200))


async def issue_rows(app: FastAPI, org_id: str) -> list[AuditEvent]:
    return [row for row in await all_rows(app, org_id) if row.action == ACTION]


async def outbox(app: FastAPI, event_type: str = ACTION) -> list[OutboxEventRecord]:
    async with UnitOfWork(app.state.session_factory) as uow:
        events = await uow.events.list_undispatched(limit=1000)
    return [event for event in events if event.event_type == event_type]


def dump(events: list[AuditEvent]) -> str:
    return json.dumps([event.model_dump(mode="json") for event in events])


def use_clock(
    app: FastAPI,
    clock: Clock,
    recorder: AuditRecorder | None = None,
    publisher: EventPublisher | None = None,
) -> None:
    """Report through ``clock`` (rows, windows and the outbox), with an optional stand-in."""
    chosen = recorder or AuditRecorder(clock)
    setattr(app.state, AUDIT_RECORDER_ATTR, chosen)
    service = IssueReportService(clock, chosen, publisher or OutboxEventPublisher(clock))
    app.dependency_overrides[get_issue_reports] = lambda: service


# --- POST --------------------------------------------------------------------------------


async def test_a_report_answers_201_with_the_id_of_the_new_audit_row(
    app: FastAPI, client: httpx.AsyncClient, org_id: str, key_pair: tuple[str, str]
) -> None:
    key, key_id = key_pair
    sandbox_id = await create_sandbox(client, key)

    body = await report(client, key, sandbox_id, detail="curl example.org answered 200")

    [row] = await issue_rows(app, org_id)
    data = body["data"]
    assert (data["id"], data["sandbox_id"], data["redacted"]) == (row.id, sandbox_id, False)
    assert (data["category"], data["summary"]) == ("network_policy", REPORT["summary"])
    assert data["detail"] == "curl example.org answered 200"
    assert data["sha256"] == digest("network_policy", REPORT["summary"], data["detail"])
    assert datetime.fromisoformat(data["created_at"]) == row.occurred_at.replace(tzinfo=UTC)
    assert row.outcome is AuditOutcome.SUCCESS
    assert (row.actor_id, row.target_type, row.target_id) == (key_id, "sandbox", sandbox_id)
    assert row.details == {
        "category": "network_policy",
        "summary": REPORT["summary"],
        "detail": "curl example.org answered 200",
        "redacted": False,
        "sha256": data["sha256"],
    }


async def test_a_pasted_key_is_redacted_and_never_reaches_the_audit_table(
    app: FastAPI, client: httpx.AsyncClient, org_id: str, key_pair: tuple[str, str]
) -> None:
    key, _ = key_pair
    sandbox_id = await create_sandbox(client, key)

    body = await report(
        client, key, sandbox_id, summary=f"found {RAW_KEY} in env", detail=f"token={RAW_KEY}."
    )

    [row] = await issue_rows(app, org_id)
    assert body["data"]["redacted"] is True
    assert row.details["redacted"] is True
    assert row.details["summary"] == "found [redacted] in env"
    assert row.details["detail"] == "token=[redacted]."
    assert body["data"]["detail"] == "token=[redacted]."
    assert RAW_KEY not in dump(await all_rows(app, org_id))
    assert RAW_KEY not in json.dumps([event.payload for event in await outbox(app)])


async def test_a_stopped_sandbox_can_still_report(
    client: httpx.AsyncClient, key_pair: tuple[str, str]
) -> None:
    key, _ = key_pair
    sandbox_id = await create_sandbox(client, key)
    await send(client, "POST", f"{SANDBOXES}/{sandbox_id}/stop", key, status=200)

    await report(client, key, sandbox_id, status=201)


async def test_a_read_only_key_is_refused_with_403(
    app: FastAPI, client: httpx.AsyncClient, org_id: str, key_pair: tuple[str, str]
) -> None:
    sandbox_id = await create_sandbox(client, key_pair[0])
    reader, _ = await add_key(app, org_id, READER)

    body = await report(client, reader, sandbox_id, status=403)

    assert body["error"]["code"] == "FORBIDDEN"
    assert await issue_rows(app, org_id) == []


async def test_a_sandbox_outside_the_label_scope_answers_404(
    app: FastAPI, client: httpx.AsyncClient, org_id: str, key_pair: tuple[str, str]
) -> None:
    other = await create_sandbox(client, key_pair[0], {"team": "red"})
    scoped, _ = await add_key(app, org_id, WRITER, {"team": "blue"})
    own = await create_sandbox(client, scoped, {"team": "blue"})

    body = await report(client, scoped, other, status=404)
    await send(client, "GET", issues_path(other), scoped, status=404)
    await report(client, scoped, own, status=201)

    assert body["error"]["code"] == "NOT_FOUND"
    assert [row.target_id for row in await issue_rows(app, org_id)] == [own]


async def test_a_destroyed_sandbox_answers_404(
    app: FastAPI, client: httpx.AsyncClient, org_id: str, key_pair: tuple[str, str]
) -> None:
    key, _ = key_pair
    sandbox_id = await create_sandbox(client, key)
    await send(client, "DELETE", f"{SANDBOXES}/{sandbox_id}", key, status=200)
    state = await send(client, "GET", f"{SANDBOXES}/{sandbox_id}", key, status=200)
    assert state["data"]["state"] == "destroyed"

    body = await report(client, key, sandbox_id, status=404)

    assert body["error"]["code"] == "NOT_FOUND"
    assert await issue_rows(app, org_id) == []


async def test_a_foreign_or_missing_sandbox_answers_404(
    app: FastAPI, client: httpx.AsyncClient, org_id: str, key_pair: tuple[str, str]
) -> None:
    other_org = await add_org(app, "globex")
    foreign_key, _ = await add_key(app, other_org)
    foreign = await create_sandbox(client, foreign_key)

    await report(client, key_pair[0], foreign, status=404)
    await send(client, "GET", issues_path(foreign), key_pair[0], status=404)
    await report(client, key_pair[0], "sbx_missing", status=404)

    assert await issue_rows(app, org_id) == []
    assert await issue_rows(app, other_org) == []


@pytest.mark.parametrize(
    ("fields", "location"),
    [
        ({"category": "kernel_panic"}, "category"),
        ({"summary": "s" * 201}, "summary"),
        ({"summary": ""}, "summary"),
        ({"summary": "bell \x07 rang"}, "summary"),
        ({"detail": "d" * 2001}, "detail"),
        ({"detail": "line\rfeed"}, "detail"),
        ({"severity": "high"}, "severity"),
    ],
)
async def test_a_bad_body_answers_422_and_writes_no_report(
    app: FastAPI,
    client: httpx.AsyncClient,
    org_id: str,
    key_pair: tuple[str, str],
    fields: dict[str, Any],
    location: str,
) -> None:
    key, _ = key_pair
    sandbox_id = await create_sandbox(client, key)

    body = await report(client, key, sandbox_id, status=422, **fields)

    assert body["error"]["code"] == "VALIDATION_ERROR"
    assert location in json.dumps(body["error"]["details"])
    assert await issue_rows(app, org_id) == []


async def test_a_summary_of_200_characters_is_accepted(
    client: httpx.AsyncClient, key_pair: tuple[str, str]
) -> None:
    key, _ = key_pair
    sandbox_id = await create_sandbox(client, key)

    body = await report(client, key, sandbox_id, summary="s" * 200, detail="d" * 2000)

    assert len(body["data"]["summary"]) == 200


async def test_a_text_that_outgrows_its_bound_once_redacted_answers_422(
    app: FastAPI, client: httpx.AsyncClient, org_id: str, key_pair: tuple[str, str]
) -> None:
    key, _ = key_pair
    sandbox_id = await create_sandbox(client, key)
    # 200 characters, and "Bearer x" (8) becomes "[redacted]" (10): 202 once redacted.
    summary = "s" * 191 + " Bearer x"
    assert len(summary) == 200

    await report(client, key, sandbox_id, status=422, summary=summary)

    assert await issue_rows(app, org_id) == []


# --- GET ---------------------------------------------------------------------------------


async def test_the_listing_answers_200_newest_first(
    client: httpx.AsyncClient, key_pair: tuple[str, str]
) -> None:
    key, _ = key_pair
    sandbox_id = await create_sandbox(client, key)
    other = await create_sandbox(client, key)
    ids = [
        (await report(client, key, sandbox_id, summary=f"finding {n}"))["data"]["id"]
        for n in range(3)
    ]
    await report(client, key, other, summary="elsewhere")

    body = await send(client, "GET", issues_path(sandbox_id), key, status=200)

    assert [item["id"] for item in body["data"]] == list(reversed(ids))
    assert [item["summary"] for item in body["data"]] == ["finding 2", "finding 1", "finding 0"]
    assert {item["sandbox_id"] for item in body["data"]} == {sandbox_id}


async def test_a_read_only_key_may_list_and_no_report_is_an_empty_list(
    app: FastAPI, client: httpx.AsyncClient, org_id: str, key_pair: tuple[str, str]
) -> None:
    sandbox_id = await create_sandbox(client, key_pair[0])
    reader, _ = await add_key(app, org_id, READER)
    empty = await send(client, "GET", issues_path(sandbox_id), reader, status=200)
    await report(client, key_pair[0], sandbox_id)

    body = await send(client, "GET", issues_path(sandbox_id), reader, status=200)

    assert empty["data"] == []
    assert len(body["data"]) == 1


async def test_the_reports_of_a_destroyed_sandbox_stay_listed(
    client: httpx.AsyncClient, key_pair: tuple[str, str]
) -> None:
    key, _ = key_pair
    sandbox_id = await create_sandbox(client, key)
    first = await report(client, key, sandbox_id)
    await send(client, "DELETE", f"{SANDBOXES}/{sandbox_id}", key, status=200)

    body = await send(client, "GET", issues_path(sandbox_id), key, status=200)

    assert [item["id"] for item in body["data"]] == [first["data"]["id"]]

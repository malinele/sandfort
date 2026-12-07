"""B55: every new issue report publishes one text-free ``sandbox.issue_reported`` outbox event.

The payload is exactly ``{sandbox_id, report_id, category, redacted, state}``: the summary and
the detail stay in the audit row, so a webhook endpoint never receives agent text. The event is
written in the unit of work of the audit row, so a failure leaves neither. A duplicate, a refusal
and a missing sandbox publish nothing.

A listing reads audit rows, so it leaves an ``audit.read`` row with ``route`` ``issues``, at
most one per key and hour, like the other reads of the audit log. A refused listing leaves none.
"""

import json
from collections.abc import Mapping
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from sandfort.clock import FrozenClock
from sandfort.db.repositories.ports import UnitOfWorkPort
from sandfort.domain.events import AuditEvent
from sandfort.services.audit import AuditRecorder
from sandfort.services.events import OutboxEventPublisher
from sandfort.workers.webhook_dispatcher import matches
from test_issue_reports_api_b55 import (
    ACTION,
    NOW,
    RAW_KEY,
    add_key,
    all_rows,
    app,
    client,
    create_sandbox,
    issue_rows,
    issues_path,
    key_pair,
    org_id,
    outbox,
    report,
    send,
    use_clock,
)

__all__ = ["app", "client", "key_pair", "org_id"]  # fixtures used by name
READ_ACTION = "audit.read"
SUMMARY = "the proxy let a CONNECT through to 10.0.0.5"
DETAIL = "steps: curl --proxy $HTTPS_PROXY https://10.0.0.5/"


class RecordThenFail(AuditRecorder):
    """Adds the row to the unit of work, then fails before the caller commits."""

    async def record(self, uow: UnitOfWorkPort, **kwargs: Any) -> AuditEvent:
        await super().record(uow, **kwargs)
        raise RuntimeError("audit store unavailable")


class PublishThenFail(OutboxEventPublisher):
    """Appends the event to the unit of work, then fails before the caller commits."""

    async def publish(
        self, uow: UnitOfWorkPort, event_type: str, org_id: str, payload: Mapping[str, Any]
    ) -> None:
        await super().publish(uow, event_type, org_id, payload)
        raise RuntimeError("outbox unavailable")


async def test_a_new_report_publishes_one_event_with_exactly_five_keys(
    app: FastAPI, client: httpx.AsyncClient, key_pair: tuple[str, str]
) -> None:
    key, _ = key_pair
    sandbox_id = await create_sandbox(client, key)

    body = await report(client, key, sandbox_id, summary=SUMMARY, detail=f"{DETAIL} {RAW_KEY}")

    [event] = await outbox(app)
    assert event.event_type == ACTION
    assert event.payload == {
        "sandbox_id": sandbox_id,
        "report_id": body["data"]["id"],
        "category": "network_policy",
        "redacted": True,
        "state": "started",
    }


async def test_the_event_carries_no_report_text(
    app: FastAPI, client: httpx.AsyncClient, key_pair: tuple[str, str]
) -> None:
    key, _ = key_pair
    sandbox_id = await create_sandbox(client, key)

    await report(client, key, sandbox_id, summary=SUMMARY, detail=DETAIL)

    stored = json.dumps([event.payload for event in await outbox(app)])
    assert SUMMARY not in stored
    assert DETAIL not in stored
    assert "10.0.0.5" not in stored


async def test_the_event_names_the_state_of_a_stopped_sandbox(
    app: FastAPI, client: httpx.AsyncClient, key_pair: tuple[str, str]
) -> None:
    key, _ = key_pair
    sandbox_id = await create_sandbox(client, key)
    await send(client, "POST", f"/v1/sandboxes/{sandbox_id}/stop", key, status=200)

    await report(client, key, sandbox_id)

    [event] = await outbox(app)
    assert event.payload["state"] == "stopped"


async def test_a_duplicate_a_refusal_and_a_missing_sandbox_publish_nothing(
    app: FastAPI, client: httpx.AsyncClient, key_pair: tuple[str, str]
) -> None:
    use_clock(app, FrozenClock(NOW))
    key, _ = key_pair
    sandbox_id = await create_sandbox(client, key)
    for n in range(10):
        await report(client, key, sandbox_id, summary=f"finding {n}")

    await report(client, key, sandbox_id, status=200, summary="finding 3")
    await report(client, key, sandbox_id, status=429, summary="one too many")
    await report(client, key, "sbx_missing", status=404)

    assert len(await outbox(app)) == 10


@pytest.mark.parametrize("failing", ["recorder", "publisher"])
async def test_a_failure_inside_the_unit_of_work_leaves_neither_row_nor_event(
    app: FastAPI,
    client: httpx.AsyncClient,
    org_id: str,
    key_pair: tuple[str, str],
    failing: str,
) -> None:
    clock = FrozenClock(NOW)
    if failing == "recorder":
        use_clock(app, clock, recorder=RecordThenFail(clock))
    else:
        use_clock(app, clock, publisher=PublishThenFail(clock))
    key, _ = key_pair
    sandbox_id = await create_sandbox(client, key)

    body = await report(client, key, sandbox_id, status=500)

    assert body["error"]["code"] == "INTERNAL"
    assert await issue_rows(app, org_id) == []
    assert await outbox(app) == []


@pytest.mark.parametrize("pattern", ["sandbox.*", "*", ACTION])
def test_the_dispatcher_delivers_to_matching_filters(pattern: str) -> None:
    assert matches([pattern], ACTION)
    assert matches([], ACTION)


@pytest.mark.parametrize("pattern", ["snapshot.*", "sandbox.created", "sandbox.issue"])
def test_the_dispatcher_skips_other_filters(pattern: str) -> None:
    assert not matches([pattern], ACTION)


async def read_rows(app: FastAPI, org_id: str) -> list[AuditEvent]:
    return [row for row in await all_rows(app, org_id) if row.action == READ_ACTION]


async def test_a_listing_leaves_one_audit_read_row_per_key_and_hour(
    app: FastAPI, client: httpx.AsyncClient, org_id: str, key_pair: tuple[str, str]
) -> None:
    key, key_id = key_pair
    sandbox_id = await create_sandbox(client, key)
    await report(client, key, sandbox_id)
    assert await read_rows(app, org_id) == []

    for _ in range(3):
        await send(client, "GET", issues_path(sandbox_id), key, status=200)
    reader, reader_id = await add_key(app, org_id)
    await send(client, "GET", issues_path(sandbox_id), reader, status=200)

    rows = await read_rows(app, org_id)
    assert [(row.actor_id, row.details) for row in rows] == [
        (key_id, {"route": "issues"}),
        (reader_id, {"route": "issues"}),
    ]
    assert {(row.target_type, row.target_id) for row in rows} == {("org", org_id)}


async def test_a_refused_listing_leaves_no_audit_read_row(
    app: FastAPI, client: httpx.AsyncClient, org_id: str, key_pair: tuple[str, str]
) -> None:
    key, _ = key_pair

    await send(client, "GET", issues_path("sbx_missing"), key, status=404)

    assert await read_rows(app, org_id) == []

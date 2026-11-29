"""Read auditing for the audit routes (B5 phase 5, ``docs/egress-v2-design.md`` 16.7 and 16.9).

Through the API on the fake driver and a temp SQLite database:

* an export writes one ``audit.exported`` row before its first byte, and the export contains it;
* list and verify write one ``audit.read`` row per API key and route per hour, the calls
  suppressed in between counted as ``reads_coalesced`` in the next row;
* a label-scoped key still gets 403 and its ``request.denied`` row, and no read row.
"""

# ruff: noqa: F401, F811  (fixtures come from the support module and are named as arguments)

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from audit_read_support_b5 import (
    AUDIT,
    EXPORT,
    EXPORTED,
    READ,
    VERIFY,
    add_key,
    app,
    client,
    clock,
    export_actions,
    get,
    org_id,
    reviewer,
    rows,
)
from sandfort.clock import FrozenClock
from sandfort.domain.events import AuditEvent, AuditOutcome
from sandfort.services.audit import AuditRecorder

# --- export ---------------------------------------------------------------------------


async def test_an_export_writes_one_row_that_the_export_contains(
    app: FastAPI,
    client: httpx.AsyncClient,
    clock: FrozenClock,
    org_id: str,
    reviewer: tuple[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SANDFORT_AUDIT_CHAIN_KEY", "c" * 40)
    key, key_id = reviewer

    response = await get(client, EXPORT, key)

    assert response.status_code == 200, response.text
    written = await rows(app, org_id, EXPORTED)
    assert len(written) == 1
    assert written[0].actor_id == key_id
    assert written[0].outcome is AuditOutcome.SUCCESS
    assert export_actions(response).count(EXPORTED) == 1
    trailer = json.loads(response.text.splitlines()[-1])
    assert trailer["row_id"] == written[0].id  # the signed head names the export's own row


async def test_an_export_row_carries_the_filters_and_no_content(
    app: FastAPI,
    client: httpx.AsyncClient,
    clock: FrozenClock,
    org_id: str,
    reviewer: tuple[str, str],
) -> None:
    key, _ = reviewer

    response = await get(client, EXPORT, key, outcome="success", request_id="req_abc")

    assert response.status_code == 200, response.text
    (row,) = await rows(app, org_id, EXPORTED)
    assert row.details == {"filters": {"request_id": "req_abc", "outcome": "success"}}
    assert row.target_type == "org"
    assert row.target_id == org_id


async def test_an_unfiltered_export_row_has_an_empty_filter_set(
    app: FastAPI,
    client: httpx.AsyncClient,
    clock: FrozenClock,
    org_id: str,
    reviewer: tuple[str, str],
) -> None:
    key, _ = reviewer

    await get(client, EXPORT, key)

    (row,) = await rows(app, org_id, EXPORTED)
    assert row.details == {"filters": {}}


async def test_an_export_cut_off_before_now_does_not_contain_its_own_row(
    app: FastAPI,
    client: httpx.AsyncClient,
    clock: FrozenClock,
    org_id: str,
    reviewer: tuple[str, str],
) -> None:
    key, _ = reviewer
    past = (datetime.now(UTC) - timedelta(days=1)).isoformat()

    response = await get(client, EXPORT, key, to=past)

    assert response.status_code == 200, response.text
    assert len(await rows(app, org_id, EXPORTED)) == 1
    assert EXPORTED not in export_actions(response)


async def test_every_export_writes_its_own_row_with_no_coalescing(
    app: FastAPI,
    client: httpx.AsyncClient,
    clock: FrozenClock,
    org_id: str,
    reviewer: tuple[str, str],
) -> None:
    key, _ = reviewer

    first = await get(client, EXPORT, key)
    second = await get(client, EXPORT, key)

    assert len(await rows(app, org_id, EXPORTED)) == 2
    assert export_actions(first).count(EXPORTED) == 1
    assert export_actions(second).count(EXPORTED) == 2


async def test_a_failed_export_row_means_no_export_body(
    app: FastAPI,
    client: httpx.AsyncClient,
    clock: FrozenClock,
    org_id: str,
    reviewer: tuple[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key, _ = reviewer
    original = AuditRecorder.record

    async def failing(self: AuditRecorder, *args: Any, **kwargs: Any) -> AuditEvent:
        if kwargs.get("action") == EXPORTED:
            raise RuntimeError("audit store unavailable")
        return await original(self, *args, **kwargs)

    monkeypatch.setattr(AuditRecorder, "record", failing)

    response = await get(client, EXPORT, key)

    assert response.status_code == 500
    assert "application/x-ndjson" not in response.headers.get("content-type", "")
    assert await rows(app, org_id, EXPORTED) == []


async def test_a_rejected_export_query_writes_no_row(
    app: FastAPI,
    client: httpx.AsyncClient,
    clock: FrozenClock,
    org_id: str,
    reviewer: tuple[str, str],
) -> None:
    key, _ = reviewer
    until = datetime.now(UTC) - timedelta(days=2)
    since = until + timedelta(days=1)

    response = await get(client, EXPORT, key, to=until.isoformat(), **{"from": since.isoformat()})

    assert response.status_code == 422
    assert await rows(app, org_id, EXPORTED) == []


# --- list and verify ------------------------------------------------------------------


async def test_the_first_list_writes_one_read_row_without_a_coalesced_count(
    app: FastAPI,
    client: httpx.AsyncClient,
    clock: FrozenClock,
    org_id: str,
    reviewer: tuple[str, str],
) -> None:
    key, key_id = reviewer

    response = await get(client, AUDIT, key)

    assert response.status_code == 200, response.text
    (row,) = await rows(app, org_id, READ)
    assert row.actor_id == key_id
    assert row.outcome is AuditOutcome.SUCCESS
    assert row.details == {"route": "list"}


async def test_repeated_lists_in_the_hour_write_no_row_and_are_counted_in_the_next(
    app: FastAPI,
    client: httpx.AsyncClient,
    clock: FrozenClock,
    org_id: str,
    reviewer: tuple[str, str],
) -> None:
    key, _ = reviewer

    for _ in range(3):
        assert (await get(client, AUDIT, key)).status_code == 200
    assert len(await rows(app, org_id, READ)) == 1

    clock.advance(timedelta(hours=1))
    assert (await get(client, AUDIT, key)).status_code == 200

    written = await rows(app, org_id, READ)
    assert len(written) == 2
    assert written[1].details == {"route": "list", "reads_coalesced": 2}


async def test_a_list_just_inside_the_hour_is_still_coalesced(
    app: FastAPI,
    client: httpx.AsyncClient,
    clock: FrozenClock,
    org_id: str,
    reviewer: tuple[str, str],
) -> None:
    key, _ = reviewer

    await get(client, AUDIT, key)
    clock.advance(timedelta(minutes=59))
    await get(client, AUDIT, key)

    assert len(await rows(app, org_id, READ)) == 1


async def test_list_and_verify_coalesce_separately_per_route(
    app: FastAPI,
    client: httpx.AsyncClient,
    clock: FrozenClock,
    org_id: str,
    reviewer: tuple[str, str],
) -> None:
    key, _ = reviewer

    await get(client, AUDIT, key)
    await get(client, VERIFY, key)
    await get(client, VERIFY, key)

    written = await rows(app, org_id, READ)
    assert [row.details["route"] for row in written] == ["list", "verify"]


async def test_each_key_coalesces_on_its_own(
    app: FastAPI,
    client: httpx.AsyncClient,
    clock: FrozenClock,
    org_id: str,
    reviewer: tuple[str, str],
) -> None:
    key, key_id = reviewer
    other_key, other_id = await add_key(app, org_id, "second")

    await get(client, AUDIT, key)
    await get(client, AUDIT, other_key)
    await get(client, AUDIT, other_key)

    written = await rows(app, org_id, READ)
    assert sorted(row.actor_id or "" for row in written) == sorted([key_id, other_id])


async def test_verify_checks_the_row_its_own_call_wrote(
    app: FastAPI,
    client: httpx.AsyncClient,
    clock: FrozenClock,
    org_id: str,
    reviewer: tuple[str, str],
) -> None:
    key, _ = reviewer

    response = await get(client, VERIFY, key)

    assert response.status_code == 200, response.text
    data = response.json()["data"]
    (row,) = await rows(app, org_id, READ)
    assert data["ok"] is True
    assert data["last_id"] == row.id
    assert data["checked"] == len(await rows(app, org_id))


async def test_a_suppressed_verify_still_answers_and_stays_chain_valid(
    app: FastAPI,
    client: httpx.AsyncClient,
    clock: FrozenClock,
    org_id: str,
    reviewer: tuple[str, str],
) -> None:
    key, _ = reviewer

    first = await get(client, VERIFY, key)
    second = await get(client, VERIFY, key)

    assert first.json()["data"]["ok"] is True
    assert second.json()["data"]["ok"] is True
    assert len(await rows(app, org_id, READ)) == 1


async def test_a_failed_read_row_keeps_the_suppressed_count_for_the_next_row(
    app: FastAPI,
    client: httpx.AsyncClient,
    clock: FrozenClock,
    org_id: str,
    reviewer: tuple[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key, _ = reviewer
    await get(client, AUDIT, key)
    await get(client, AUDIT, key)
    await get(client, AUDIT, key)
    clock.advance(timedelta(hours=1))
    original = AuditRecorder.record
    failures = {"left": 1}

    async def flaky(self: AuditRecorder, *args: Any, **kwargs: Any) -> AuditEvent:
        if kwargs.get("action") == READ and failures["left"]:
            failures["left"] -= 1
            raise RuntimeError("audit store unavailable")
        return await original(self, *args, **kwargs)

    monkeypatch.setattr(AuditRecorder, "record", flaky)

    assert (await get(client, AUDIT, key)).status_code == 500
    assert (await get(client, AUDIT, key)).status_code == 200

    written = await rows(app, org_id, READ)
    assert written[-1].details == {"route": "list", "reads_coalesced": 2}


async def test_a_list_with_a_bad_cursor_writes_no_read_row(
    app: FastAPI,
    client: httpx.AsyncClient,
    clock: FrozenClock,
    org_id: str,
    reviewer: tuple[str, str],
) -> None:
    key, _ = reviewer

    response = await get(client, AUDIT, key, cursor="not-a-cursor")

    assert response.status_code == 422
    assert await rows(app, org_id, READ) == []


# --- label-scoped keys ----------------------------------------------------------------


@pytest.mark.parametrize("path", [AUDIT, EXPORT, VERIFY])
async def test_a_label_scoped_key_still_gets_403_and_its_denied_row_and_no_read_row(
    app: FastAPI,
    client: httpx.AsyncClient,
    clock: FrozenClock,
    org_id: str,
    path: str,
) -> None:
    scoped, scoped_id = await add_key(app, org_id, "scoped", {"team": "a"})

    response = await get(client, path, scoped)

    assert response.status_code == 403, response.text
    assert await rows(app, org_id, READ) == []
    assert await rows(app, org_id, EXPORTED) == []
    (denied,) = await rows(app, org_id, "request.denied")
    assert denied.actor_id == scoped_id
    assert denied.outcome is AuditOutcome.DENIED
    assert denied.details["status"] == 403
    assert denied.details["path"] == path

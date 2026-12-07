"""B183, B176 and B185: the dispatcher reads and writes an endpoint row consistently.

B183: an attempt signs from one consistent view of the row. A rotation that lands between the
read of the current secret and the read of the previous one must not yield a delivery signed
with the old secret twice. B176 and B185: after an attempt the dispatcher writes only the fields
it owns (the failure count and the automatic disable), so a PATCH of ``url``, ``enabled`` or
``event_types`` that lands between its read and its write survives.

SQLite opens every transaction with ``BEGIN IMMEDIATE``, so a second connection cannot commit in
the middle of the dispatcher's transaction. The tests model Postgres READ COMMITTED (every
statement sees what committed before it) by applying the concurrent change to the row from
inside the dispatcher's own session, right after its endpoint read (B183) or right before its
endpoint write (B176, B185). The PATCH route is held to the same rule from the other side: it
writes only the columns its body names, so a failure count or an automatic disable the
dispatcher commits between the PATCH's read and its write survives (B176, B185, PATCH side).
Fixtures come from ``test_webhook_rotate_b78``.
"""

from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import Select, Update, update
from sqlalchemy.ext.asyncio import AsyncSession

import test_webhook_rotate_b78 as base
from sandfort.clock import FrozenClock
from sandfort.db.models.webhooks import WebhookEndpointRow
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.events import EventType
from sandfort.services.events import OutboxEventPublisher
from sandfort.webhooks import signing
from sandfort.webhooks.secret_box import SecretBox
from sandfort.workers.webhook_dispatcher import (
    DISABLE_THRESHOLD,
    ENDPOINT_DISABLED,
    WebhookDispatcher,
)
from test_webhook_rotate_b78 import (
    FERNET_KEY,
    HOOKS,
    NOW,
    World,
    audit_rows,
    bearer,
    previous_of,
    stored,
)
from test_webhook_rotate_dispatch_b78 import SIGNATURE, verifies

app, client, clock, world = base.app, base.client, base.clock, base.world
public_dns = base.public_dns
PATCHED_URL = "https://other.example.com/in"
PATCHED_TYPES = ["sandbox.stopped"]

type Hook = Callable[[AsyncSession], Awaitable[None]]


async def dispatch(app: FastAPI, world: World, at: datetime, status: int) -> list[httpx.Request]:
    """Publish one event at ``at`` and run one dispatcher pass whose receiver answers ``status``."""
    seen: list[httpx.Request] = []

    def receive(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(status)

    async with UnitOfWork(app.state.session_factory) as uow:
        payload = {"sandbox_id": "sbx_b183", "state": "started"}
        await OutboxEventPublisher(FrozenClock(at)).publish(
            uow, EventType.SANDBOX_STARTED, world.org_id, payload
        )
        await uow.commit()
    worker = WebhookDispatcher(
        lambda: UnitOfWork(app.state.session_factory),
        FrozenClock(at),
        interval_s=1,
        transport=httpx.MockTransport(receive),
        secret_box=SecretBox(FERNET_KEY),
    )
    await worker.run_once()
    return seen


def _reads_one_endpoint(statement: Any) -> bool:
    return isinstance(statement, Select) and "webhook_endpoints.id = " in str(statement)


def _writes_an_endpoint(statement: Any) -> bool:
    """An UPDATE of one endpoint row (the sweep of ended windows names no endpoint id)."""
    is_update = isinstance(statement, Update) and statement.table.name == "webhook_endpoints"
    return is_update and "webhook_endpoints.id = " in str(statement)


def hook_session(
    monkeypatch: pytest.MonkeyPatch,
    *,
    change: Hook,
    after: Callable[[Any], bool] | None = None,
    before: Callable[[Any], bool] | None = None,
) -> dict[str, int]:
    """Run ``change`` once in the same session, after (or before) the first matching statement."""
    original = AsyncSession.execute
    fired = {"count": 0}

    async def spy(self: AsyncSession, statement: Any, *args: Any, **kwargs: Any) -> Any:
        if fired["count"] == 0 and before is not None and before(statement):
            fired["count"] += 1
            await change(self)
        result = await original(self, statement, *args, **kwargs)
        if fired["count"] == 0 and after is not None and after(statement):
            fired["count"] += 1
            await change(self)
        return result

    monkeypatch.setattr(AsyncSession, "execute", spy)
    return fired


_PLAIN_EXECUTE = AsyncSession.execute  # captured before any test replaces it


async def _plain_execute(session: AsyncSession, statement: Any) -> None:
    await _PLAIN_EXECUTE(session, statement)


def _row_write(endpoint_id: str, **values: Any) -> Hook:
    """The concurrent change: one UPDATE of the endpoint row, as another transaction would."""

    async def change(session: AsyncSession) -> None:
        await _plain_execute(
            session,
            update(WebhookEndpointRow)
            .where(WebhookEndpointRow.id == endpoint_id)
            .values(**values)
            .execution_options(synchronize_session=False),
        )

    return change


# --- B183: one consistent view of the secrets ----------------------------------------------


async def test_a_rotation_between_the_reads_never_signs_with_the_old_secret_twice(
    app: FastAPI, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    new = signing.generate_secret()
    box = SecretBox(FERNET_KEY)
    rotation = _row_write(
        world.endpoint.id,
        secret=box.encrypt(new),
        previous_secret=world.endpoint.secret,
        previous_secret_expires_at=NOW + timedelta(days=1),
    )
    fired = hook_session(monkeypatch, after=_reads_one_endpoint, change=rotation)

    (request,) = await dispatch(app, world, NOW, 200)

    assert fired["count"] == 1  # the rotation did land in the middle of the attempt
    entries = request.headers[SIGNATURE].split(" ")
    assert len(set(entries)) == len(entries), "the same secret signed twice"
    seen = (len(entries), verifies(new, request, NOW), verifies(world.plaintext, request, NOW))
    assert seen in {(1, False, True), (2, True, True)}  # before the rotation, or after it


async def test_an_attempt_signs_from_the_row_it_read(app: FastAPI, world: World) -> None:
    (request,) = await dispatch(app, world, NOW, 200)

    assert len(request.headers[SIGNATURE].split(" ")) == 1
    assert verifies(world.plaintext, request, NOW)


# --- B176 and B185: the dispatcher writes only what it owns --------------------------------


def _patch(world: World) -> Hook:
    return _row_write(world.endpoint.id, url=PATCHED_URL, enabled=False, event_types=PATCHED_TYPES)


async def test_a_patch_between_read_and_write_survives_a_failed_attempt(
    app: FastAPI, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    fired = hook_session(monkeypatch, before=_writes_an_endpoint, change=_patch(world))

    await dispatch(app, world, NOW, 500)

    assert fired["count"] == 1
    current = await stored(app, world.org_id, world.endpoint.id)
    assert (current.url, current.enabled, list(current.event_types)) == (
        PATCHED_URL,
        False,
        PATCHED_TYPES,
    )
    assert current.failure_count == world.endpoint.failure_count + 1
    assert unseal_ok(current.secret, world.plaintext)


async def test_a_patch_between_read_and_write_survives_a_successful_attempt(
    app: FastAPI, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert world.endpoint.failure_count > 0  # a success has a count to reset
    fired = hook_session(monkeypatch, before=_writes_an_endpoint, change=_patch(world))

    await dispatch(app, world, NOW, 200)

    assert fired["count"] == 1
    current = await stored(app, world.org_id, world.endpoint.id)
    assert (current.url, current.enabled, list(current.event_types)) == (
        PATCHED_URL,
        False,
        PATCHED_TYPES,
    )
    assert current.failure_count == 0


async def test_reaching_the_threshold_disables_the_endpoint_once_with_one_audit_row(
    app: FastAPI, world: World
) -> None:
    await _set_failures(app, world, DISABLE_THRESHOLD - 1)

    await dispatch(app, world, NOW, 500)

    current = await stored(app, world.org_id, world.endpoint.id)
    assert (current.enabled, current.failure_count) == (False, DISABLE_THRESHOLD)
    rows = [row for row in await audit_rows(app, world.org_id) if row.action == ENDPOINT_DISABLED]
    assert [row.details for row in rows] == [{"failure_count": DISABLE_THRESHOLD}]
    assert (current.url, list(current.event_types)) == (world.endpoint.url, ["sandbox.*"])


async def test_an_operator_disable_between_read_and_write_is_not_audited_as_automatic(
    app: FastAPI, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _set_failures(app, world, DISABLE_THRESHOLD - 1)
    operator = _row_write(world.endpoint.id, enabled=False)
    fired = hook_session(monkeypatch, before=_writes_an_endpoint, change=operator)

    await dispatch(app, world, NOW, 500)

    assert fired["count"] == 1
    current = await stored(app, world.org_id, world.endpoint.id)
    assert (current.enabled, current.failure_count) == (False, DISABLE_THRESHOLD)
    actions = {row.action for row in await audit_rows(app, world.org_id)}
    assert ENDPOINT_DISABLED not in actions


async def test_a_reenable_between_read_and_write_counts_from_the_stored_value(
    app: FastAPI, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    reenable = _row_write(world.endpoint.id, failure_count=0, enabled=True)
    fired = hook_session(monkeypatch, before=_writes_an_endpoint, change=reenable)

    await dispatch(app, world, NOW, 500)

    assert fired["count"] == 1
    current = await stored(app, world.org_id, world.endpoint.id)
    assert (current.enabled, current.failure_count) == (True, 1)


async def test_the_rotation_columns_are_untouched_by_the_failure_count_write(
    app: FastAPI, client: httpx.AsyncClient, world: World
) -> None:
    secret = (await base.rotate(client, world.key, world.endpoint.id)).json()["data"]["secret"]

    await dispatch(app, world, NOW, 500)

    current = await stored(app, world.org_id, world.endpoint.id)
    assert unseal_ok(current.secret, secret)
    previous, expires_at = await previous_of(app, world.org_id, world.endpoint.id)
    assert unseal_ok(previous, world.plaintext) and expires_at == NOW + timedelta(days=1)


# --- B176 and B185, the PATCH side: PATCH writes only what its body names --------------------


async def _patch_meanwhile(
    client: httpx.AsyncClient,
    world: World,
    monkeypatch: pytest.MonkeyPatch,
    body: dict[str, Any],
    **meanwhile: Any,
) -> dict[str, Any]:
    """PATCH ``body`` while the dispatcher's write ``meanwhile`` lands before the PATCH write."""
    change = _row_write(world.endpoint.id, **meanwhile)
    fired = hook_session(monkeypatch, before=_writes_an_endpoint, change=change)
    path = f"{HOOKS}/{world.endpoint.id}"
    response = await client.patch(path, headers=bearer(world.key), json=body)
    assert fired["count"] == 1 and response.status_code == 200, response.text
    answer: dict[str, Any] = response.json()["data"]
    return answer


async def test_an_automatic_disable_between_a_patchs_read_and_write_survives(
    app: FastAPI, client: httpx.AsyncClient, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    body = {"event_types": PATCHED_TYPES}
    disable = {"enabled": False, "failure_count": DISABLE_THRESHOLD}
    answer = await _patch_meanwhile(client, world, monkeypatch, body, **disable)

    current = await stored(app, world.org_id, world.endpoint.id)
    assert (current.enabled, current.failure_count) == (False, DISABLE_THRESHOLD)
    assert (current.url, list(current.event_types)) == (world.endpoint.url, PATCHED_TYPES)
    assert (answer["enabled"], answer["failure_count"]) == (False, DISABLE_THRESHOLD)


async def test_a_failure_counted_between_a_patchs_read_and_write_is_kept(
    app: FastAPI, client: httpx.AsyncClient, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    counted = world.endpoint.failure_count + 4
    await _patch_meanwhile(client, world, monkeypatch, {"url": PATCHED_URL}, failure_count=counted)

    current = await stored(app, world.org_id, world.endpoint.id)
    assert (current.url, current.enabled, current.failure_count) == (PATCHED_URL, True, counted)
    assert list(current.event_types) == ["sandbox.*"]


async def test_a_reenable_resets_the_count_the_row_holds_when_the_patch_writes(
    app: FastAPI, client: httpx.AsyncClient, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    disable = {"enabled": False, "failure_count": DISABLE_THRESHOLD}
    await _patch_meanwhile(client, world, monkeypatch, {"enabled": True}, **disable)

    current = await stored(app, world.org_id, world.endpoint.id)
    assert (current.enabled, current.failure_count) == (True, 0)


async def test_a_patch_that_keeps_enabled_keeps_the_stored_count(
    app: FastAPI, client: httpx.AsyncClient, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    counted = world.endpoint.failure_count + 1
    await _patch_meanwhile(client, world, monkeypatch, {"enabled": True}, failure_count=counted)

    current = await stored(app, world.org_id, world.endpoint.id)
    assert (current.enabled, current.failure_count) == (True, counted)
    assert unseal_ok(current.secret, world.plaintext)


async def _set_failures(app: FastAPI, world: World, count: int) -> None:
    async with UnitOfWork(app.state.session_factory) as uow:
        await _plain_execute(
            uow._session,  # noqa: SLF001 - test setup writes the row directly
            update(WebhookEndpointRow)
            .where(WebhookEndpointRow.id == world.endpoint.id)
            .values(failure_count=count)
            .execution_options(synchronize_session=False),
        )
        await uow.commit()


def unseal_ok(value: str | None, plaintext: str) -> bool:
    return value is not None and SecretBox(FERNET_KEY).decrypt(value) == plaintext

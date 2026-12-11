"""B78: deliveries during and after a secret rotation window, the stored row, the migration.

Inside the window a delivery carries two ``v1`` entries in ``webhook-signature`` (the new secret
first, then the previous one), so a receiver that holds either secret verifies it. From the end
of the window on (``previous_secret_expires_at`` itself included) only the new secret signs. The
helpers and fixtures come from ``test_webhook_rotate_b78``. A stale endpoint write (what the
dispatcher does after an attempt) never puts an old secret back, and migration 0031 adds and
removes its two columns on SQLite.
"""

import sqlite3
from collections.abc import Callable
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI

import test_webhook_rotate_b78 as base
from sandfort.clock import FrozenClock
from sandfort.db.repositories.webhooks import secret_rotations
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.events import EventType
from sandfort.services.events import OutboxEventPublisher
from sandfort.webhooks import signing
from sandfort.webhooks.secret_box import SecretBox
from sandfort.workers.webhook_dispatcher import WebhookDispatcher
from test_webhook_rotate_b78 import (
    FERNET_KEY,
    NOW,
    ROOT,
    ROTATED,
    World,
    add_endpoint,
    audit_rows,
    previous_of,
    rotate,
    stored,
    unseal,
)
from test_webhooks import reference_verify

# The fixtures of the API module, under the names the tests ask for.
app, client, clock, world = base.app, base.client, base.clock, base.world
public_dns = base.public_dns
SIGNATURE = "webhook-signature"


async def deliver_one(app: FastAPI, world: World, at: datetime) -> httpx.Request:
    """Publish one event at ``at`` and let a dispatcher whose clock reads ``at`` send it."""
    seen: list[httpx.Request] = []

    def receive(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200)

    async with UnitOfWork(app.state.session_factory) as uow:
        payload = {"sandbox_id": "sbx_b78", "state": "started"}
        await OutboxEventPublisher(FrozenClock(at)).publish(
            uow, EventType.SANDBOX_STARTED, world.org_id, payload
        )
        await uow.commit()
    factory: Callable[[], UnitOfWork] = lambda: UnitOfWork(app.state.session_factory)  # noqa: E731
    worker = WebhookDispatcher(
        factory,
        FrozenClock(at),
        interval_s=1,
        transport=httpx.MockTransport(receive),
        secret_box=SecretBox(FERNET_KEY),
    )
    await worker.run_once()
    assert len(seen) == 1
    return seen[0]


def verifies(secret: str, request: httpx.Request, at: datetime) -> bool:
    ours = signing.verify(secret, request.headers, request.content, now=int(at.timestamp()))
    assert ours == reference_verify(secret, request.headers, request.content)
    return ours


# --- the dual-signing window --------------------------------------------------------------


async def test_inside_the_window_a_delivery_verifies_with_the_old_and_the_new_secret(
    app: FastAPI, client: httpx.AsyncClient, world: World
) -> None:
    new = (await rotate(client, world.key, world.endpoint.id)).json()["data"]["secret"]
    at = NOW + timedelta(hours=23, minutes=59, seconds=59)

    request = await deliver_one(app, world, at)

    entries = request.headers[SIGNATURE].split(" ")
    assert len(entries) == 2 and all(entry.startswith("v1,") for entry in entries)
    expected_new = signing.compute_signature(
        new, request.headers["webhook-id"], int(at.timestamp()), request.content
    )
    assert entries[0] == expected_new  # the new secret signs first
    assert verifies(new, request, at)
    assert verifies(world.plaintext, request, at)
    assert not verifies(signing.generate_secret(), request, at)


@pytest.mark.parametrize("after", [timedelta(days=1), timedelta(days=1, seconds=1)])
async def test_from_the_window_end_on_only_the_new_secret_signs(
    app: FastAPI, client: httpx.AsyncClient, world: World, after: timedelta
) -> None:
    new = (await rotate(client, world.key, world.endpoint.id)).json()["data"]["secret"]
    at = NOW + after

    request = await deliver_one(app, world, at)

    assert len(request.headers[SIGNATURE].split(" ")) == 1
    assert verifies(new, request, at)
    assert not verifies(world.plaintext, request, at)


async def test_a_rotation_without_a_window_switches_at_once(
    app: FastAPI, client: httpx.AsyncClient, world: World
) -> None:
    body = {"expires_in_s": 0}
    new = (await rotate(client, world.key, world.endpoint.id, body)).json()["data"]["secret"]

    request = await deliver_one(app, world, NOW)

    assert len(request.headers[SIGNATURE].split(" ")) == 1
    assert verifies(new, request, NOW)
    assert not verifies(world.plaintext, request, NOW)


async def test_before_any_rotation_one_signature_is_sent(app: FastAPI, world: World) -> None:
    request = await deliver_one(app, world, NOW)

    assert len(request.headers[SIGNATURE].split(" ")) == 1
    assert verifies(world.plaintext, request, NOW)


def test_sign_headers_puts_the_previous_secret_second() -> None:
    new, old = signing.generate_secret(), signing.generate_secret()

    both = signing.sign_headers(new, "msg_1", 1700000000, b"{}", previous_secret=old)
    one = signing.sign_headers(new, "msg_1", 1700000000, b"{}")

    first = signing.compute_signature(new, "msg_1", 1700000000, b"{}")
    second = signing.compute_signature(old, "msg_1", 1700000000, b"{}")
    assert both[SIGNATURE] == f"{first} {second}"
    assert one[SIGNATURE] == first
    assert {k: v for k, v in both.items() if k != SIGNATURE} == {
        k: v for k, v in one.items() if k != SIGNATURE
    }


# --- a second rotation --------------------------------------------------------------------


async def test_a_second_rotation_inside_the_window_replaces_it(
    app: FastAPI, client: httpx.AsyncClient, world: World, clock: FrozenClock
) -> None:
    first = (await rotate(client, world.key, world.endpoint.id)).json()["data"]["secret"]
    clock.advance(timedelta(hours=2))

    response = await rotate(client, world.key, world.endpoint.id, {"expires_in_s": 600})

    assert response.status_code == 200, response.text
    second = response.json()["data"]["secret"]
    assert second not in (first, world.plaintext)
    current = await stored(app, world.org_id, world.endpoint.id)
    previous, expires_at = await previous_of(app, world.org_id, world.endpoint.id)
    assert unseal(current.secret) == second
    assert unseal(previous) == first  # the original secret is dropped
    assert expires_at == NOW + timedelta(hours=2, seconds=600)
    rows = [row for row in await audit_rows(app, world.org_id) if row.action == ROTATED]
    assert sorted(row.details["replaced_window"] for row in rows) == [False, True]
    at = NOW + timedelta(hours=2, seconds=1)
    request = await deliver_one(app, world, at)
    assert verifies(second, request, at) and verifies(first, request, at)
    assert not verifies(world.plaintext, request, at)


async def test_a_rotation_after_the_window_does_not_count_as_replacing_it(
    app: FastAPI, client: httpx.AsyncClient, world: World, clock: FrozenClock
) -> None:
    await rotate(client, world.key, world.endpoint.id, {"expires_in_s": 60})
    clock.advance(timedelta(seconds=60))

    await rotate(client, world.key, world.endpoint.id)

    rows = [row for row in await audit_rows(app, world.org_id) if row.action == ROTATED]
    assert [row.details["replaced_window"] for row in rows] == [False, False]


# --- the stored row -----------------------------------------------------------------------


async def test_a_stale_endpoint_write_does_not_put_the_old_secret_back(
    app: FastAPI, client: httpx.AsyncClient, world: World
) -> None:
    stale = await stored(app, world.org_id, world.endpoint.id)  # read before the rotation
    secret = (await rotate(client, world.key, world.endpoint.id)).json()["data"]["secret"]

    async with UnitOfWork(app.state.session_factory) as uow:  # what the dispatcher does
        saved = await uow.webhooks.update_endpoint(
            world.org_id, replace(stale, failure_count=7, enabled=True)
        )
        await uow.commit()

    assert saved is not None and saved.failure_count == 7
    current = await stored(app, world.org_id, world.endpoint.id)
    assert unseal(current.secret) == secret and current.failure_count == 7
    previous, _ = await previous_of(app, world.org_id, world.endpoint.id)
    assert unseal(previous) == world.plaintext


async def test_update_endpoint_still_seals_a_plaintext_secret_and_replaces_nothing_else(
    app: FastAPI, world: World
) -> None:
    legacy, plaintext = await add_endpoint(app, world.org_id, sealed=False)
    other, other_plain = await add_endpoint(app, world.org_id, sealed=False)
    sealed = SecretBox(FERNET_KEY).encrypt(plaintext)

    async with UnitOfWork(app.state.session_factory) as uow:
        await uow.webhooks.update_endpoint(world.org_id, replace(legacy, secret=sealed))
        await uow.webhooks.update_endpoint(
            world.org_id, replace(other, secret=signing.generate_secret())
        )
        await uow.webhooks.update_endpoint(
            world.org_id, replace(world.endpoint, secret=SecretBox(FERNET_KEY).encrypt("x"))
        )
        await uow.commit()

    assert (await stored(app, world.org_id, legacy.id)).secret == sealed
    assert (await stored(app, world.org_id, other.id)).secret == other_plain
    assert (await stored(app, world.org_id, world.endpoint.id)).secret == world.endpoint.secret


async def test_rotate_secret_is_a_compare_and_swap_on_the_current_secret(
    app: FastAPI, world: World
) -> None:
    async with UnitOfWork(app.state.session_factory) as uow:
        store = secret_rotations(uow)
        fields = {"secret": "enc1:new", "previous_secret": None, "previous_secret_expires_at": None}
        stale = await store.rotate_secret(
            world.org_id, world.endpoint.id, expected_secret="enc1:old", **fields
        )
        cross_org = await store.rotate_secret(
            "org_other", world.endpoint.id, expected_secret=world.endpoint.secret, **fields
        )
        await uow.commit()

    assert (stale, cross_org) == (False, False)
    assert (await stored(app, world.org_id, world.endpoint.id)).secret == world.endpoint.secret


async def test_a_lost_compare_and_swap_answers_409_and_writes_no_row(
    app: FastAPI, client: httpx.AsyncClient, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sandfort.db.repositories.webhooks import SqlWebhookRepository

    async def lost(self: object, *args: object, **kwargs: object) -> bool:
        return False

    monkeypatch.setattr(SqlWebhookRepository, "rotate_secret", lost)

    response = await rotate(client, world.key, world.endpoint.id)

    assert response.status_code == 409, response.text
    error = response.json()["error"]
    assert (error["code"], error["details"]["reason"]) == ("CONFLICT", "concurrent_update")
    assert "whsec_" not in response.text
    assert ROTATED not in {row.action for row in await audit_rows(app, world.org_id)}


async def test_the_previous_secret_is_read_only_inside_its_window(
    app: FastAPI, client: httpx.AsyncClient, world: World
) -> None:
    await rotate(client, world.key, world.endpoint.id, {"expires_in_s": 60})

    async with UnitOfWork(app.state.session_factory) as uow:
        store = secret_rotations(uow)
        endpoint_id = world.endpoint.id
        inside = await store.previous_secret(world.org_id, endpoint_id, NOW)
        last = await store.previous_secret(world.org_id, endpoint_id, NOW + timedelta(seconds=59))
        end = await store.previous_secret(world.org_id, endpoint_id, NOW + timedelta(seconds=60))
        other = await store.previous_secret("org_other", endpoint_id, NOW)

    assert inside is not None and unseal(inside) == world.plaintext
    assert last == inside
    assert (end, other) == (None, None)


# --- migration and the published contract ------------------------------------------------


def _columns(database: Path) -> set[str]:
    with sqlite3.connect(database) as connection:
        rows = connection.execute("PRAGMA table_info(webhook_endpoints)").fetchall()
    return {row[1] for row in rows}


def test_migration_0031_upgrades_and_downgrades_on_sqlite(tmp_path: Path) -> None:
    database = tmp_path / "migrate-b78.db"
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", f"sqlite:///{database}")
    added = {"previous_secret", "previous_secret_expires_at"}

    command.upgrade(config, "0029")
    with sqlite3.connect(database) as connection:  # foreign keys are off on a plain connection
        connection.execute(
            "INSERT INTO webhook_endpoints (id, org_id, url, secret, enabled, failure_count, "
            "event_types, created_at) VALUES ('whk_1', 'org_1', 'https://h.example/in', "
            "'whsec_x', 1, 0, '[]', '2026-12-02 12:00:00')"
        )
    assert not added & _columns(database)
    command.upgrade(config, "head")
    assert added <= _columns(database)
    with sqlite3.connect(database) as connection:
        row = connection.execute(
            "SELECT secret, previous_secret, previous_secret_expires_at FROM webhook_endpoints"
        ).fetchone()
    assert row == ("whsec_x", None, None)
    command.downgrade(config, "0029")
    assert not added & _columns(database)
    command.upgrade(config, "head")
    assert added <= _columns(database)


def test_migration_0031_follows_the_current_head() -> None:
    from alembic.script import ScriptDirectory

    script = ScriptDirectory.from_config(Config(str(ROOT / "alembic.ini")))
    revision = script.get_revision("0031")

    assert revision is not None and revision.down_revision == "0029"
    assert len(script.get_heads()) == 1
    successor = script.get_revision("0032")
    assert successor is not None and successor.down_revision == "0031"


def test_the_route_is_in_the_openapi_document_with_its_answer_schema(app: FastAPI) -> None:
    document = app.openapi()
    operation = document["paths"]["/v1/webhooks/{endpoint_id}/rotate-secret"]["post"]
    schemas = document["components"]["schemas"]

    assert "previous" in operation["description"].lower()
    answer = schemas["RotatedSecretResponse"]["properties"]
    assert {"secret", "previous_secret_expires_at", "id", "url"} <= set(answer)
    request = schemas["RotateSecretRequest"]["properties"]["expires_in_s"]
    assert (request["minimum"], request["maximum"], request["default"]) == (0, 604800, 86400)


def test_the_committed_spec_lists_the_route() -> None:
    import json

    spec = json.loads((ROOT / "openapi" / "sandfort.v1.json").read_text(encoding="utf-8"))

    assert "post" in spec["paths"]["/v1/webhooks/{endpoint_id}/rotate-secret"]

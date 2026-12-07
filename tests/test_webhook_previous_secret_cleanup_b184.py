"""B184 and B170: an expired previous secret is cleared, and reads show an open window.

B184: once a rotation window has ended, the gc pass clears ``previous_secret`` and
``previous_secret_expires_at`` of every endpoint whose window ended, in every org. The current
secret is never touched and still signs, and an open window is kept. The webhook dispatcher
runs the same sweep at most once per ``SECRET_SWEEP_INTERVAL_S``, so the clearing does not
depend on ``SANDFORT_GC_ENABLED``. B170: ``GET``, list and
``PATCH`` of an endpoint carry ``previous_secret_expires_at`` while a window is open, and null
otherwise. Fixtures come from ``test_webhook_rotate_b78``.
"""

from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any, cast

import httpx
import pytest
from fastapi import FastAPI

import test_webhook_rotate_b78 as base
from sandfort.clock import FrozenClock
from sandfort.db.repositories.webhooks import secret_rotations
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.services.webhook_rotation import SECRET_SWEEP_INTERVAL_S
from sandfort.webhooks.secret_box import SecretBox
from sandfort.workers.gc import GarbageCollector, GcReport
from sandfort.workers.webhook_dispatcher import WebhookDispatcher
from test_webhook_rotate_b78 import (
    FERNET_KEY,
    HOOKS,
    NOW,
    World,
    add_endpoint,
    add_org,
    bearer,
    previous_of,
    rotate,
    stored,
    unseal,
)
from test_webhook_rotate_dispatch_b78 import SIGNATURE, deliver_one, verifies

app, client, clock, world = base.app, base.client, base.clock, base.world
public_dns = base.public_dns
DAY = timedelta(days=1)
FIELD = "previous_secret_expires_at"


class NoInventory:
    """A driver without an inventory: the gc skips its image and volume passes."""

    name = "none"


def collector(app: FastAPI, at: datetime, factory: Callable[[], Any] | None = None) -> Any:
    return GarbageCollector(
        factory or app.state.uow_factory,
        app.state.session_factory,
        cast(Any, NoInventory()),
        FrozenClock(at),
        interval_s=1,
        grace_s=0,
    )


async def sweep(app: FastAPI, at: datetime) -> GcReport:
    report: GcReport = await collector(app, at).collect_once()
    return report


@pytest.fixture
def read_clock(monkeypatch: pytest.MonkeyPatch) -> FrozenClock:
    frozen = FrozenClock(NOW)
    monkeypatch.setattr("sandfort.api.routes.webhooks._CLOCK", frozen)
    return frozen


# --- B184: the sweep ----------------------------------------------------------------------


async def test_after_the_window_gc_clears_the_previous_secret_and_the_new_one_signs(
    app: FastAPI, client: httpx.AsyncClient, world: World
) -> None:
    new = (await rotate(client, world.key, world.endpoint.id)).json()["data"]["secret"]
    sealed = (await stored(app, world.org_id, world.endpoint.id)).secret

    report = await sweep(app, NOW + DAY)

    assert report.webhook_secrets_cleared == 1 and report.errors == 0
    assert await previous_of(app, world.org_id, world.endpoint.id) == (None, None)
    current = await stored(app, world.org_id, world.endpoint.id)
    assert current.secret == sealed and unseal(current.secret) == new
    request = await deliver_one(app, world, NOW + DAY + timedelta(seconds=1))
    assert len(request.headers[SIGNATURE].split(" ")) == 1
    assert verifies(new, request, NOW + DAY + timedelta(seconds=1))


async def test_inside_the_window_gc_keeps_the_previous_secret(
    app: FastAPI, client: httpx.AsyncClient, world: World
) -> None:
    await rotate(client, world.key, world.endpoint.id)
    before = await previous_of(app, world.org_id, world.endpoint.id)

    report = await sweep(app, NOW + DAY - timedelta(seconds=1))

    assert report.webhook_secrets_cleared == 0
    assert await previous_of(app, world.org_id, world.endpoint.id) == before
    assert unseal(before[0]) == world.plaintext


async def test_the_sweep_clears_only_ended_windows_in_every_org(
    app: FastAPI, client: httpx.AsyncClient, world: World
) -> None:
    await rotate(client, world.key, world.endpoint.id, {"expires_in_s": 60})
    other_org = await add_org(app, "globex")
    other, _ = await add_endpoint(app, other_org)
    ended, _ = await add_endpoint(app, other_org)
    async with UnitOfWork(app.state.session_factory) as uow:
        store = secret_rotations(uow)
        for endpoint, ends in ((other, NOW + DAY), (ended, NOW + timedelta(seconds=30))):
            assert await store.rotate_secret(
                other_org,
                endpoint.id,
                expected_secret=endpoint.secret,
                secret=endpoint.secret + "x",
                previous_secret=endpoint.secret,
                previous_secret_expires_at=ends,
            )
        await uow.commit()

    report = await sweep(app, NOW + timedelta(seconds=60))

    assert report.webhook_secrets_cleared == 2
    assert await previous_of(app, world.org_id, world.endpoint.id) == (None, None)
    assert await previous_of(app, other_org, ended.id) == (None, None)
    assert await previous_of(app, other_org, other.id) == (other.secret, NOW + DAY)
    assert (await stored(app, other_org, ended.id)).secret == ended.secret + "x"


async def test_a_rotation_without_a_window_leaves_nothing_to_clear(
    app: FastAPI, client: httpx.AsyncClient, world: World
) -> None:
    await rotate(client, world.key, world.endpoint.id, {"expires_in_s": 0})

    assert (await sweep(app, NOW + DAY)).webhook_secrets_cleared == 0


async def test_a_failed_sweep_is_counted_and_does_not_end_the_pass(app: FastAPI) -> None:
    def broken() -> Any:
        raise RuntimeError("database unavailable")

    report = await collector(app, NOW, broken).collect_once()

    assert (report.webhook_secrets_cleared, report.errors) == (0, 1)


async def test_a_rotation_after_the_sweep_opens_a_fresh_window(
    app: FastAPI, client: httpx.AsyncClient, world: World, clock: FrozenClock
) -> None:
    await rotate(client, world.key, world.endpoint.id, {"expires_in_s": 60})
    await sweep(app, NOW + timedelta(seconds=60))
    clock.advance(timedelta(seconds=120))

    response = await rotate(client, world.key, world.endpoint.id, {"expires_in_s": 60})

    assert response.status_code == 200, response.text
    previous, ends = await previous_of(app, world.org_id, world.endpoint.id)
    assert previous is not None and ends == NOW + timedelta(seconds=180)


# --- B184 without the gc: the dispatcher sweeps too ----------------------------------------


def dispatcher(app: FastAPI, clock: FrozenClock) -> WebhookDispatcher:
    return WebhookDispatcher(
        app.state.uow_factory,
        clock,
        interval_s=1,
        transport=httpx.MockTransport(lambda request: httpx.Response(200)),
        secret_box=SecretBox(FERNET_KEY),
    )


async def test_the_dispatcher_clears_an_ended_window_without_any_gc_pass(
    app: FastAPI, client: httpx.AsyncClient, world: World
) -> None:
    await rotate(client, world.key, world.endpoint.id)
    sealed = (await stored(app, world.org_id, world.endpoint.id)).secret

    await dispatcher(app, FrozenClock(NOW + DAY)).run_once()

    assert await previous_of(app, world.org_id, world.endpoint.id) == (None, None)
    assert (await stored(app, world.org_id, world.endpoint.id)).secret == sealed


async def test_the_dispatcher_keeps_an_open_window(
    app: FastAPI, client: httpx.AsyncClient, world: World
) -> None:
    await rotate(client, world.key, world.endpoint.id)
    before = await previous_of(app, world.org_id, world.endpoint.id)

    await dispatcher(app, FrozenClock(NOW + DAY - timedelta(seconds=1))).run_once()

    assert await previous_of(app, world.org_id, world.endpoint.id) == before


async def test_the_dispatcher_sweeps_at_most_once_per_interval(
    app: FastAPI, client: httpx.AsyncClient, world: World
) -> None:
    await rotate(client, world.key, world.endpoint.id, {"expires_in_s": 60})
    at = FrozenClock(NOW + timedelta(seconds=30))
    worker = dispatcher(app, at)
    await worker.run_once()  # sweeps, but the window is still open
    at.advance(timedelta(seconds=60))

    await worker.run_once()  # the window has ended, the sweep is not due yet

    assert (await previous_of(app, world.org_id, world.endpoint.id))[0] is not None
    at.advance(timedelta(seconds=SECRET_SWEEP_INTERVAL_S - 60))
    await worker.run_once()
    assert await previous_of(app, world.org_id, world.endpoint.id) == (None, None)


async def test_a_failed_dispatcher_sweep_does_not_end_the_pass(
    app: FastAPI, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(uow: Any) -> Any:
        raise RuntimeError("database unavailable")

    monkeypatch.setattr("sandfort.services.webhook_rotation.endpoint_health", broken)

    request = await deliver_one(app, world, NOW)

    assert verifies(world.plaintext, request, NOW)


# --- B170: the window on reads ------------------------------------------------------------


async def _read(client: httpx.AsyncClient, world: World) -> tuple[Any, Any]:
    one = await client.get(f"{HOOKS}/{world.endpoint.id}", headers=bearer(world.key))
    many = await client.get(HOOKS, headers=bearer(world.key))
    assert one.status_code == 200 and many.status_code == 200, (one.text, many.text)
    (listed,) = [item for item in many.json()["data"] if item["id"] == world.endpoint.id]
    return one.json()["data"][FIELD], listed[FIELD]


def _moment(value: Any) -> datetime | None:
    return None if value is None else datetime.fromisoformat(value)


async def test_reads_show_the_end_of_an_open_window(
    client: httpx.AsyncClient, world: World, read_clock: FrozenClock
) -> None:
    await rotate(client, world.key, world.endpoint.id)

    one, listed = await _read(client, world)

    assert _moment(one) == NOW + DAY and _moment(listed) == NOW + DAY


async def test_reads_show_null_before_any_rotation_and_after_the_window(
    client: httpx.AsyncClient, world: World, read_clock: FrozenClock
) -> None:
    assert await _read(client, world) == (None, None)
    await rotate(client, world.key, world.endpoint.id)
    read_clock.advance(DAY)

    assert await _read(client, world) == (None, None)


async def test_reads_show_null_after_a_rotation_without_a_window(
    client: httpx.AsyncClient, world: World, read_clock: FrozenClock
) -> None:
    await rotate(client, world.key, world.endpoint.id, {"expires_in_s": 0})

    assert await _read(client, world) == (None, None)


async def test_a_patch_answer_shows_the_open_window(
    client: httpx.AsyncClient, world: World, read_clock: FrozenClock
) -> None:
    await rotate(client, world.key, world.endpoint.id, {"expires_in_s": 600})

    response = await client.patch(
        f"{HOOKS}/{world.endpoint.id}", headers=bearer(world.key), json={"enabled": False}
    )

    assert response.status_code == 200, response.text
    assert _moment(response.json()["data"][FIELD]) == NOW + timedelta(seconds=600)


async def test_the_create_answer_has_no_window(
    client: httpx.AsyncClient, world: World, read_clock: FrozenClock
) -> None:
    body = {"url": "https://hooks.example.com/other", "event_types": ["sandbox.*"]}

    response = await client.post(HOOKS, headers=bearer(world.key), json=body)

    assert response.status_code == 201, response.text
    assert response.json()["data"][FIELD] is None


def test_the_endpoint_answer_schema_documents_the_window(app: FastAPI) -> None:
    schemas = app.openapi()["components"]["schemas"]
    field = schemas["EndpointResponse"]["properties"][FIELD]

    assert "rotation" in field["description"].lower()
    assert {"type": "null"} in field["anyOf"]

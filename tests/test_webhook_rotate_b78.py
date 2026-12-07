"""B78: ``POST /v1/webhooks/{id}/rotate-secret`` replaces the signing secret with an overlap window.

The answer carries the new ``whsec_`` secret once, next to ``previous_secret_expires_at``, the end
of the window in which deliveries still carry a signature made with the old secret too. The old
secret is kept sealed in the row until then. Another org's endpoint is a 404, a label-scoped key
a 403 (B70), and each rotation writes one ``webhook.secret_rotated`` audit row that holds no
secret. FakeDriver, temp SQLite database, ASGI client and a fake resolver (no network). The
second rotation, the stored row and the published contract are in the dispatch test module.
"""

import base64
import json
from collections.abc import AsyncIterator
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from alembic import command
from alembic.config import Config
from cryptography.fernet import Fernet
from fastapi import FastAPI

from sandfort.api.app import create_app
from sandfort.api.errors import DENIED_ACTION
from sandfort.auth.api_keys import generate_api_key
from sandfort.clock import FrozenClock
from sandfort.config import Settings
from sandfort.db.repositories.ports import WebhookEndpointRecord
from sandfort.db.repositories.webhooks import secret_rotations
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.events import AuditEvent
from sandfort.domain.org import ApiKey, Org, Scope
from sandfort.ids import WEBHOOK, new_api_key_id, new_id, new_org_id
from sandfort.webhooks import signing
from sandfort.webhooks.secret_box import SECRET_MARKER, SecretBox

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
PEPPER = "test-pepper"
PUBLIC_IP = "93.184.216.34"
HOOKS = "/v1/webhooks"
SCOPES = frozenset({Scope.WEBHOOKS_WRITE, Scope.AUDIT_READ})
ROTATED = "webhook.secret_rotated"
DAY_S = 86400
WEEK_S = 7 * DAY_S
REFUSAL = "webhook endpoints are org-wide, use an API key without sandbox labels"
FERNET_KEY = Fernet.generate_key().decode()


@dataclass(frozen=True)
class World:
    org_id: str
    key: str
    key_id: str
    endpoint: WebhookEndpointRecord
    plaintext: str  # the endpoint's secret before any rotation


@pytest.fixture(autouse=True)
def public_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    async def resolve(host: str) -> list[str]:
        return [PUBLIC_IP]

    monkeypatch.setattr("sandfort.webhooks.ssrf.resolve_host", resolve)


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> FrozenClock:
    frozen = FrozenClock(NOW)
    monkeypatch.setattr("sandfort.api.routes.webhook_rotate._CLOCK", frozen)
    return frozen


@pytest.fixture
async def app(tmp_path: Path) -> AsyncIterator[FastAPI]:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'rotate-b78.db'}"
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    settings = Settings(database_url=url, api_key_pepper=PEPPER, webhook_secret_key=FERNET_KEY)
    application = create_app(replace(settings, driver="fake"))
    try:
        yield application
    finally:
        await application.state.engine.dispose()


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as http:
        yield http


async def add_org(app: FastAPI, slug: str) -> str:
    org = Org(id=new_org_id(), name=slug.title(), slug=slug, created_at=NOW)
    async with UnitOfWork(app.state.session_factory) as uow:
        await uow.orgs.add(org)
        await uow.commit()
    return org.id


async def add_key(
    app: FastAPI, org_id: str, scopes: frozenset[Scope] = SCOPES, labels: Any = None
) -> tuple[str, str]:
    generated = generate_api_key(PEPPER)
    stored = ApiKey(
        id=new_api_key_id(),
        org_id=org_id,
        name="ci",
        prefix=generated.prefix,
        secret_hash=generated.secret_hash,
        scopes=scopes,
        created_at=NOW,
        sandbox_labels=labels,
    )
    async with UnitOfWork(app.state.session_factory) as uow:
        await uow.api_keys.add(stored)
        await uow.commit()
    return stored.id, generated.key


async def add_endpoint(app: FastAPI, org_id: str, *, sealed: bool = True) -> tuple[Any, str]:
    plaintext = signing.generate_secret()
    stored = SecretBox(FERNET_KEY).encrypt(plaintext) if sealed else plaintext
    endpoint = WebhookEndpointRecord(
        id=new_id(WEBHOOK),
        org_id=org_id,
        url="https://hooks.example.com/in",
        secret=stored,
        enabled=True,
        failure_count=3,
        event_types=["sandbox.*"],
        created_at=NOW,
    )
    async with UnitOfWork(app.state.session_factory) as uow:
        await uow.webhooks.add_endpoint(endpoint)
        await uow.commit()
    return endpoint, plaintext


@pytest.fixture
async def world(app: FastAPI, clock: FrozenClock) -> World:
    org_id = await add_org(app, "acme")
    key_id, key = await add_key(app, org_id)
    endpoint, plaintext = await add_endpoint(app, org_id)
    return World(org_id, key, key_id, endpoint, plaintext)


def bearer(key: str, request_id: str | None = None) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {key}"}
    if request_id is not None:
        headers["X-Request-Id"] = request_id
    return headers


async def rotate(
    client: httpx.AsyncClient, key: str, endpoint_id: str, body: Any = None, request_id: Any = None
) -> httpx.Response:
    """POST to the rotate route; ``body`` None sends no body at all."""
    sent: dict[str, Any] = {} if body is None else {"json": body}
    path = f"{HOOKS}/{endpoint_id}/rotate-secret"
    return await client.post(path, headers=bearer(key, request_id), **sent)


async def audit_rows(app: FastAPI, org_id: str) -> list[AuditEvent]:
    async with UnitOfWork(app.state.session_factory) as uow:
        return list(await uow.audit.list(org_id, limit=200))


async def stored(app: FastAPI, org_id: str, endpoint_id: str) -> WebhookEndpointRecord:
    async with UnitOfWork(app.state.session_factory) as uow:
        found = await uow.webhooks.get_endpoint(org_id, endpoint_id)
    assert found is not None
    return found


async def previous_of(app: FastAPI, org_id: str, endpoint_id: str) -> tuple[Any, Any]:
    async with UnitOfWork(app.state.session_factory) as uow:
        found = await secret_rotations(uow).rotation(org_id, endpoint_id)
    assert found is not None
    return found.previous_secret, found.previous_secret_expires_at


def unseal(value: str) -> str:
    return SecretBox(FERNET_KEY).decrypt(value)


# --- the answer --------------------------------------------------------------------------


async def test_rotate_returns_a_new_secret_and_the_window_end(
    client: httpx.AsyncClient, world: World
) -> None:
    response = await rotate(client, world.key, world.endpoint.id)

    assert response.status_code == 200, response.text
    data = response.json()["data"]
    secret = data["secret"]
    assert secret.startswith("whsec_") and secret != world.plaintext
    assert len(base64.b64decode(secret.removeprefix("whsec_"))) == 32
    assert datetime.fromisoformat(data["previous_secret_expires_at"]) == NOW + timedelta(days=1)
    assert data["id"] == world.endpoint.id
    assert data["url"] == world.endpoint.url
    assert data["event_types"] == ["sandbox.*"]
    assert data["enabled"] is True
    assert data["failure_count"] == 3


async def test_the_new_secret_is_stored_sealed_and_the_old_one_kept_as_previous(
    app: FastAPI, client: httpx.AsyncClient, world: World
) -> None:
    secret = (await rotate(client, world.key, world.endpoint.id)).json()["data"]["secret"]

    current = await stored(app, world.org_id, world.endpoint.id)
    previous, expires_at = await previous_of(app, world.org_id, world.endpoint.id)
    assert current.secret.startswith(SECRET_MARKER) and unseal(current.secret) == secret
    assert previous.startswith(SECRET_MARKER) and unseal(previous) == world.plaintext
    assert expires_at == NOW + timedelta(days=1)


async def test_a_legacy_plaintext_secret_is_sealed_when_it_becomes_the_previous_one(
    app: FastAPI, client: httpx.AsyncClient, world: World
) -> None:
    legacy, plaintext = await add_endpoint(app, world.org_id, sealed=False)

    response = await rotate(client, world.key, legacy.id)

    assert response.status_code == 200, response.text
    previous, _ = await previous_of(app, world.org_id, legacy.id)
    assert previous.startswith(SECRET_MARKER) and unseal(previous) == plaintext


async def test_get_and_list_after_a_rotation_carry_no_secret(
    client: httpx.AsyncClient, world: World
) -> None:
    secret = (await rotate(client, world.key, world.endpoint.id)).json()["data"]["secret"]

    one = await client.get(f"{HOOKS}/{world.endpoint.id}", headers=bearer(world.key))
    every = await client.get(HOOKS, headers=bearer(world.key))

    for text, item in ((one.text, one.json()["data"]), (every.text, every.json()["data"][0])):
        assert "secret" not in item
        assert "previous_secret" not in item
        assert secret not in text and world.plaintext not in text


@pytest.mark.parametrize(
    ("body", "window_s"),
    [(None, DAY_S), ({}, DAY_S), ({"expires_in_s": 60}, 60), ({"expires_in_s": WEEK_S}, WEEK_S)],
    ids=["no-body", "empty-body", "one-minute", "seven-days"],
)
async def test_expires_in_s_sets_the_window(
    app: FastAPI,
    client: httpx.AsyncClient,
    world: World,
    body: dict[str, Any] | None,
    window_s: int,
) -> None:
    response = await rotate(client, world.key, world.endpoint.id, body)

    assert response.status_code == 200, response.text
    expected = NOW + timedelta(seconds=window_s)
    assert datetime.fromisoformat(response.json()["data"]["previous_secret_expires_at"]) == expected
    assert (await previous_of(app, world.org_id, world.endpoint.id))[1] == expected


async def test_expires_in_s_zero_keeps_no_previous_secret(
    app: FastAPI, client: httpx.AsyncClient, world: World
) -> None:
    response = await rotate(client, world.key, world.endpoint.id, {"expires_in_s": 0})

    assert response.status_code == 200, response.text
    assert response.json()["data"]["previous_secret_expires_at"] is None
    assert await previous_of(app, world.org_id, world.endpoint.id) == (None, None)


@pytest.mark.parametrize(
    "body",
    [
        {"expires_in_s": -1},
        {"expires_in_s": WEEK_S + 1},
        {"expires_in_s": "60"},
        {"expires_in_s": True},
        {"expires_in_s": 1.5},
        {"expires_in_s": None},
        {"secret": "whsec_QUJD"},
    ],
    ids=["negative", "over-seven-days", "string", "bool", "float", "null", "caller-secret"],
)
async def test_a_bad_body_is_a_422_and_changes_nothing(
    app: FastAPI, client: httpx.AsyncClient, world: World, body: dict[str, Any]
) -> None:
    response = await rotate(client, world.key, world.endpoint.id, body)

    assert response.status_code == 422, response.text
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"
    assert (await stored(app, world.org_id, world.endpoint.id)).secret == world.endpoint.secret
    assert await previous_of(app, world.org_id, world.endpoint.id) == (None, None)
    assert ROTATED not in {row.action for row in await audit_rows(app, world.org_id)}


# --- refusals -----------------------------------------------------------------------------


async def test_another_orgs_endpoint_is_a_404_and_stays_unchanged(
    app: FastAPI, client: httpx.AsyncClient, world: World
) -> None:
    other_org = await add_org(app, "globex")
    theirs, _ = await add_endpoint(app, other_org)

    response = await rotate(client, world.key, theirs.id)

    assert response.status_code == 404, response.text
    assert response.json()["error"]["code"] == "NOT_FOUND"
    assert (await stored(app, other_org, theirs.id)).secret == theirs.secret
    assert await previous_of(app, other_org, theirs.id) == (None, None)


async def test_a_label_scoped_key_is_refused_with_one_denied_row(
    app: FastAPI, client: httpx.AsyncClient, world: World
) -> None:
    scoped_id, scoped = await add_key(app, world.org_id, labels={"team": "a"})

    response = await rotate(client, scoped, world.endpoint.id, request_id="rq-b78-scoped")

    assert response.status_code == 403, response.text
    error = response.json()["error"]
    assert (error["code"], error["message"]) == ("FORBIDDEN", REFUSAL)
    rows = [r for r in await audit_rows(app, world.org_id) if r.request_id == "rq-b78-scoped"]
    assert [(r.action, r.outcome, r.actor_id) for r in rows] == [
        (DENIED_ACTION, "denied", scoped_id)
    ]
    assert (await stored(app, world.org_id, world.endpoint.id)).secret == world.endpoint.secret
    assert await previous_of(app, world.org_id, world.endpoint.id) == (None, None)


async def test_a_key_without_webhooks_write_is_refused(
    app: FastAPI, client: httpx.AsyncClient, world: World
) -> None:
    _, reader = await add_key(app, world.org_id, frozenset({Scope.AUDIT_READ}))

    response = await rotate(client, reader, world.endpoint.id)

    assert response.status_code == 403, response.text
    assert "webhooks:write" in response.json()["error"]["message"]
    assert (await stored(app, world.org_id, world.endpoint.id)).secret == world.endpoint.secret


# --- audit --------------------------------------------------------------------------------


async def test_one_audit_row_per_rotation_without_any_secret(
    app: FastAPI, client: httpx.AsyncClient, world: World
) -> None:
    response = await rotate(client, world.key, world.endpoint.id, request_id="rq-b78-audit")
    secret = response.json()["data"]["secret"]

    rows = await audit_rows(app, world.org_id)
    mine = [row for row in rows if row.action == ROTATED]
    assert len(mine) == 1
    row = mine[0]
    assert (row.actor_id, row.target_type, row.target_id) == (
        world.key_id,
        "webhook_endpoint",
        world.endpoint.id,
    )
    assert row.request_id == "rq-b78-audit"
    assert row.details == {
        "expires_in_s": DAY_S,
        "previous_secret_expires_at": (NOW + timedelta(days=1)).isoformat(),
        "replaced_window": False,
    }
    current = (await stored(app, world.org_id, world.endpoint.id)).secret
    previous, _ = await previous_of(app, world.org_id, world.endpoint.id)
    dumped = json.dumps([r.details for r in rows]) + repr(rows)
    for value in (secret, world.plaintext, current, previous, world.endpoint.secret):
        assert value not in dumped
        assert value.removeprefix("whsec_") not in dumped


async def test_a_refused_rotation_writes_no_rotation_row(
    app: FastAPI, client: httpx.AsyncClient, world: World
) -> None:
    _, scoped = await add_key(app, world.org_id, labels={"team": "a"})

    await rotate(client, scoped, world.endpoint.id)
    await rotate(client, world.key, "whk_missing")

    assert ROTATED not in {row.action for row in await audit_rows(app, world.org_id)}

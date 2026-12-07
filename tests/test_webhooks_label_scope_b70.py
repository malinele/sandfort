"""Label-scoped keys are refused on every ``/v1/webhooks`` route (round 110, B70).

Webhook endpoints are org-wide: an endpoint receives the events of every sandbox in the org, so
a key limited to some sandboxes by labels must not read, create, change or redeliver any of
them. Each refusal is a 403 ``FORBIDDEN`` and leaves one ``request.denied`` audit row. FakeDriver,
temp SQLite database and the ASGI client. The resolver is a fake, so no test touches the network.
"""

from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI

from sandfort.api.app import create_app
from sandfort.api.errors import DENIED_ACTION
from sandfort.api.routes import webhooks as routes
from sandfort.auth.api_keys import generate_api_key
from sandfort.config import Settings
from sandfort.db.repositories.ports import (
    OutboxEventRecord,
    WebhookDeliveryRecord,
    WebhookEndpointRecord,
)
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.events import AuditEvent
from sandfort.domain.org import ApiKey, Org, Scope
from sandfort.ids import EVENT, WEBHOOK, new_api_key_id, new_id, new_org_id
from sandfort.webhooks import signing, ssrf

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)
PEPPER = "test-pepper"
PUBLIC_IP = "93.184.216.34"
HOOKS = "/v1/webhooks"
SCOPES = frozenset({Scope.WEBHOOKS_WRITE, Scope.AUDIT_READ})
REFUSAL = "webhook endpoints are org-wide, use an API key without sandbox labels"
ORIGINAL_URL = "https://hooks.example.com/in"
WRITE_ACTIONS = {
    "webhook.endpoint_created",
    "webhook.endpoint_updated",
    "webhook.endpoint_deleted",
    "webhook.redelivered",
    "webhook.secret_rotated",
}
EID = "{eid}"
DID = "{did}"
CALLS: list[tuple[str, str, dict[str, Any] | None]] = [
    ("GET", HOOKS, None),
    ("GET", f"{HOOKS}/{EID}", None),
    ("GET", f"{HOOKS}/{EID}/deliveries", None),
    ("GET", f"{HOOKS}/{EID}/deliveries/{DID}", None),
    ("POST", f"{HOOKS}/{EID}/deliveries/{DID}/redeliver", None),
    ("PATCH", f"{HOOKS}/{EID}", {"url": "https://example.org/x"}),
    ("POST", HOOKS, {"url": "https://example.com/h", "enabled": False}),
    ("POST", f"{HOOKS}/{EID}/rotate-secret", None),  # round 117, B78
    ("DELETE", f"{HOOKS}/{EID}", None),
]
SUCCESS = {("POST", HOOKS): 201}
CALL_IDS = [f"{method} {path}" for method, path, _ in CALLS]


@dataclass(frozen=True)
class World:
    org_id: str
    wide: str
    wide_id: str
    scoped: str
    scoped_id: str
    endpoint_id: str
    delivery_id: str


class CountingResolver:
    """A public-IP resolver that counts its calls."""

    def __init__(self) -> None:
        self.calls = 0

    async def __call__(self, host: str) -> list[str]:
        self.calls += 1
        return [PUBLIC_IP]


@pytest.fixture
def resolver(monkeypatch: pytest.MonkeyPatch) -> CountingResolver:
    counting = CountingResolver()
    monkeypatch.setattr("sandfort.webhooks.ssrf.resolve_host", counting)
    monkeypatch.setattr(ssrf, "RETRY_PAUSE_S", 0.01)
    return counting


@pytest.fixture
async def app(tmp_path: Path) -> AsyncIterator[FastAPI]:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'scope-b70.db'}"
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
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as http:
        yield http


def make_key(
    org_id: str, scopes: frozenset[Scope], labels: dict[str, str] | None
) -> tuple[ApiKey, str]:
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
    return stored, generated.key


async def add_key(
    app: FastAPI, org_id: str, scopes: frozenset[Scope], labels: dict[str, str] | None
) -> tuple[str, str]:
    stored, secret = make_key(org_id, scopes, labels)
    async with UnitOfWork(app.state.session_factory) as uow:
        await uow.api_keys.add(stored)
        await uow.commit()
    return stored.id, secret


async def seed_hook(app: FastAPI, org_id: str) -> tuple[str, str]:
    """One endpoint and one failed delivery on it, straight into the database."""
    endpoint = WebhookEndpointRecord(
        id=new_id(WEBHOOK),
        org_id=org_id,
        url=ORIGINAL_URL,
        secret=signing.generate_secret(),
        enabled=True,
        failure_count=0,
        event_types=[],
        created_at=NOW,
    )
    event = OutboxEventRecord(
        id=new_id(EVENT), org_id=org_id, event_type="sandbox.started", payload={}, created_at=NOW
    )
    delivery = WebhookDeliveryRecord(
        id=new_id(WEBHOOK),
        endpoint_id=endpoint.id,
        event_id=event.id,
        state="failed",
        attempts=6,
        next_attempt_at=None,
        last_status=500,
        created_at=NOW,
        updated_at=NOW,
    )
    async with UnitOfWork(app.state.session_factory) as uow:
        await uow.webhooks.add_endpoint(endpoint)
        await uow.events.append(event)
        await uow.webhooks.record_delivery(delivery)
        await uow.commit()
    return endpoint.id, delivery.id


@pytest.fixture
async def world(app: FastAPI, resolver: CountingResolver) -> World:
    org = Org(id=new_org_id(), name="Acme", slug="acme", created_at=NOW)
    async with UnitOfWork(app.state.session_factory) as uow:
        await uow.orgs.add(org)
        await uow.commit()
    wide_id, wide = await add_key(app, org.id, SCOPES, None)
    scoped_id, scoped = await add_key(app, org.id, SCOPES, {"team": "a"})
    endpoint_id, delivery_id = await seed_hook(app, org.id)
    return World(org.id, wide, wide_id, scoped, scoped_id, endpoint_id, delivery_id)


def bearer(key: str, request_id: str | None = None) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {key}"}
    if request_id is not None:
        headers["X-Request-Id"] = request_id
    return headers


def concrete(path: str, world: World) -> str:
    return path.replace(EID, world.endpoint_id).replace(DID, world.delivery_id)


async def send(
    client: httpx.AsyncClient,
    key: str,
    method: str,
    path: str,
    body: dict[str, Any] | None,
    request_id: str | None = None,
) -> httpx.Response:
    return await client.request(method, path, headers=bearer(key, request_id), json=body)


async def audit_rows(app: FastAPI, org_id: str) -> list[AuditEvent]:
    async with UnitOfWork(app.state.session_factory) as uow:
        return list(await uow.audit.list(org_id, limit=200))


def test_the_message_constant_is_the_documented_text() -> None:
    assert routes.WEBHOOKS_LABEL_SCOPED_MESSAGE == REFUSAL


@pytest.mark.parametrize(("method", "template", "body"), CALLS, ids=CALL_IDS)
async def test_a_label_scoped_key_is_forbidden_on_every_webhook_route(
    client: httpx.AsyncClient,
    world: World,
    method: str,
    template: str,
    body: dict[str, Any] | None,
) -> None:
    path = concrete(template, world)

    response = await send(client, world.scoped, method, path, body, f"rq-{method}-{len(path)}")

    assert response.status_code == 403, response.text
    payload = response.json()
    assert payload["success"] is False
    assert payload["error"]["code"] == "FORBIDDEN"
    assert payload["error"]["message"] == REFUSAL


@pytest.mark.parametrize(("method", "template", "body"), CALLS, ids=CALL_IDS)
async def test_each_refusal_writes_one_request_denied_row(
    app: FastAPI,
    client: httpx.AsyncClient,
    world: World,
    method: str,
    template: str,
    body: dict[str, Any] | None,
) -> None:
    path = concrete(template, world)
    request_id = f"rq-denied-{method}-{len(path)}"

    await send(client, world.scoped, method, path, body, request_id)

    mine = [row for row in await audit_rows(app, world.org_id) if row.request_id == request_id]
    assert len(mine) == 1, [row.action for row in mine]
    row = mine[0]
    assert row.action == DENIED_ACTION
    assert row.outcome == "denied"
    assert row.actor_id == world.scoped_id
    assert row.details["status"] == 403
    assert row.details["error_code"] == "FORBIDDEN"
    assert row.details["method"] == method
    assert row.details["path"] == path


async def test_a_refused_call_changes_nothing(
    client: httpx.AsyncClient, world: World, app: FastAPI
) -> None:
    patch = f"{HOOKS}/{world.endpoint_id}"
    redeliver = f"{HOOKS}/{world.endpoint_id}/deliveries/{world.delivery_id}/redeliver"

    await send(client, world.scoped, "PATCH", patch, {"url": "https://example.org/x"})
    await send(client, world.scoped, "DELETE", patch, None)
    await send(client, world.scoped, "POST", redeliver, None)

    after = await send(client, world.wide, "GET", patch, None)
    assert after.status_code == 200, after.text
    assert after.json()["data"]["url"] == ORIGINAL_URL
    shown = await send(client, world.wide, "GET", f"{patch}/deliveries/{world.delivery_id}", None)
    assert shown.json()["data"]["state"] == "failed"
    actions = {row.action for row in await audit_rows(app, world.org_id)}
    assert not actions & WRITE_ACTIONS


async def test_a_refused_create_or_patch_does_no_dns_lookup(
    client: httpx.AsyncClient, world: World, resolver: CountingResolver
) -> None:
    await send(client, world.scoped, "POST", HOOKS, {"url": "https://example.com/h"})
    await send(
        client,
        world.scoped,
        "PATCH",
        f"{HOOKS}/{world.endpoint_id}",
        {"url": "https://example.org/x"},
    )

    assert resolver.calls == 0


@pytest.mark.parametrize(("method", "template", "body"), CALLS, ids=CALL_IDS)
async def test_an_org_wide_key_still_uses_every_route(
    client: httpx.AsyncClient,
    world: World,
    method: str,
    template: str,
    body: dict[str, Any] | None,
) -> None:
    path = concrete(template, world)

    response = await send(client, world.wide, method, path, body)

    assert response.status_code == SUCCESS.get((method, template), 200), response.text


async def test_a_scoped_key_without_webhooks_write_still_gets_the_scope_error(
    app: FastAPI, client: httpx.AsyncClient, world: World
) -> None:
    _, reader = await add_key(app, world.org_id, frozenset({Scope.AUDIT_READ}), {"team": "a"})

    response = await send(client, reader, "GET", HOOKS, None)

    assert response.status_code == 403
    message = response.json()["error"]["message"]
    assert message != REFUSAL
    assert "webhooks:write" in message


async def test_the_case_list_covers_every_webhook_route(app: FastAPI) -> None:
    # The app wraps included routers, so the served pairs come from the OpenAPI paths.
    served = {
        (method.upper(), path)
        for path, item in app.openapi()["paths"].items()
        if path.startswith(HOOKS)
        for method in item
    }

    listed = {
        (method, template.replace(EID, "{endpoint_id}").replace(DID, "{delivery_id}"))
        for method, template, _ in CALLS
    }
    assert served == listed

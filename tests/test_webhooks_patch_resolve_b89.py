"""PATCH vets a new url before the unit of work opens (round 110, B89).

Create already ran the SSRF guard and the DNS lookup before it opened a transaction. PATCH ran
them inside ``async with uow``, so a lookup of up to a few seconds held a unit of work open.
The lookup now comes first on both routes. A side effect is documented: a refused url on an
unknown id answers 422, not 404. The resolver is a fake, so no test touches the network.
"""

import asyncio
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Any

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI

from sandfort.api.app import create_app
from sandfort.api.deps import UOW_FACTORY_ATTR
from sandfort.auth.api_keys import generate_api_key
from sandfort.config import Settings
from sandfort.db.repositories.ports import WebhookEndpointRecord
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.org import ApiKey, Org, Scope
from sandfort.ids import WEBHOOK, new_api_key_id, new_id, new_org_id
from sandfort.webhooks import signing, ssrf

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)
PEPPER = "test-pepper"
PUBLIC_IP = "93.184.216.34"
PRIVATE_IP = "10.1.2.3"
HOOKS = "/v1/webhooks"
SCOPES = frozenset({Scope.WEBHOOKS_WRITE, Scope.AUDIT_READ})
ORIGINAL_URL = "https://hooks.example.com/in"
NEW_URL = "https://example.org/x"


class ScriptedResolver:
    """Answers every call with ``answer`` (or raises it when it is an exception)."""

    def __init__(self, answer: list[str] | BaseException) -> None:
        self.answer = answer
        self.calls = 0

    async def __call__(self, host: str) -> list[str]:
        self.calls += 1
        if isinstance(self.answer, BaseException):
            raise self.answer
        return self.answer


def install(monkeypatch: pytest.MonkeyPatch, answer: list[str] | BaseException) -> ScriptedResolver:
    resolver = ScriptedResolver(answer)
    monkeypatch.setattr("sandfort.webhooks.ssrf.resolve_host", resolver)
    return resolver


@pytest.fixture(autouse=True)
def public_resolver_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test reaches the network, even one that forgets to install its own resolver."""
    monkeypatch.setattr(ssrf, "RETRY_PAUSE_S", 0.01)
    install(monkeypatch, [PUBLIC_IP])


@pytest.fixture
async def app(tmp_path: Path) -> AsyncIterator[FastAPI]:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'patch-b89.db'}"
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


async def seed_org(app: FastAPI, slug: str) -> tuple[str, str]:
    """An org with one key: ``(org_id, secret)``."""
    org = Org(id=new_org_id(), name=slug.title(), slug=slug, created_at=NOW)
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


async def seed_endpoint(app: FastAPI, org_id: str) -> str:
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
    async with UnitOfWork(app.state.session_factory) as uow:
        await uow.webhooks.add_endpoint(endpoint)
        await uow.commit()
    return endpoint.id


@pytest.fixture
async def acme(app: FastAPI) -> tuple[str, str, str]:
    """``(org_id, secret, endpoint_id)`` of an org with one endpoint."""
    org_id, secret = await seed_org(app, "acme")
    return org_id, secret, await seed_endpoint(app, org_id)


def bearer(key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}"}


async def update_rows(app: FastAPI, org_id: str) -> list[Any]:
    async with UnitOfWork(app.state.session_factory) as uow:
        rows = await uow.audit.list(org_id, limit=200)
    return [row for row in rows if row.action == "webhook.endpoint_updated"]


async def test_patch_resolves_the_new_url_before_any_unit_of_work_is_open(
    app: FastAPI,
    client: httpx.AsyncClient,
    acme: tuple[str, str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, secret, endpoint_id = acme
    inner: Callable[[], Any] = getattr(app.state, UOW_FACTORY_ATTR)
    open_units = 0
    seen: list[int] = []
    entered = asyncio.Event()
    release = asyncio.Event()

    class Tracked:
        def __init__(self) -> None:
            self._unit = inner()

        def __getattr__(self, name: str) -> Any:
            return getattr(self._unit, name)

        async def __aenter__(self) -> "Tracked":
            nonlocal open_units
            await self._unit.__aenter__()
            open_units += 1
            return self

        async def __aexit__(
            self,
            exc_type: type[BaseException] | None,
            exc: BaseException | None,
            tb: TracebackType | None,
        ) -> None:
            nonlocal open_units
            open_units -= 1
            await self._unit.__aexit__(exc_type, exc, tb)

    async def blocking(host: str) -> list[str]:
        seen.append(open_units)
        entered.set()
        await release.wait()
        return [PUBLIC_IP]

    monkeypatch.setattr("sandfort.webhooks.ssrf.resolve_host", blocking)
    setattr(app.state, UOW_FACTORY_ATTR, Tracked)
    try:
        task = asyncio.create_task(
            client.patch(f"{HOOKS}/{endpoint_id}", json={"url": NEW_URL}, headers=bearer(secret))
        )
        await asyncio.wait_for(entered.wait(), 5)
        assert open_units == 0
        assert seen == [0]
        release.set()
        response = await asyncio.wait_for(task, 10)
    finally:
        setattr(app.state, UOW_FACTORY_ATTR, inner)

    assert response.status_code == 200, response.text
    assert response.json()["data"]["url"] == NEW_URL


async def test_patch_without_url_does_no_lookup(
    client: httpx.AsyncClient, acme: tuple[str, str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _, secret, endpoint_id = acme
    resolver = install(monkeypatch, [PUBLIC_IP])

    response = await client.patch(
        f"{HOOKS}/{endpoint_id}", json={"enabled": False}, headers=bearer(secret)
    )

    assert response.status_code == 200, response.text
    assert resolver.calls == 0


async def test_a_bad_url_on_an_unknown_id_answers_422_before_404(
    client: httpx.AsyncClient, acme: tuple[str, str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _, secret, _ = acme
    install(monkeypatch, [PRIVATE_IP])

    response = await client.patch(
        f"{HOOKS}/whk_unknown", json={"url": NEW_URL}, headers=bearer(secret)
    )

    assert response.status_code == 422, response.text
    assert response.json()["error"]["code"] == "UNPROCESSABLE"


async def test_a_foreign_org_endpoint_with_a_good_url_is_still_404(
    app: FastAPI, client: httpx.AsyncClient, acme: tuple[str, str, str]
) -> None:
    _, _, endpoint_id = acme
    _, other_secret = await seed_org(app, "other")

    response = await client.patch(
        f"{HOOKS}/{endpoint_id}", json={"url": NEW_URL}, headers=bearer(other_secret)
    )

    assert response.status_code == 404, response.text
    async with UnitOfWork(app.state.session_factory) as uow:
        kept = await uow.webhooks.get_endpoint(acme[0], endpoint_id)
    assert kept is not None
    assert kept.url == ORIGINAL_URL


async def test_a_dns_failure_on_patch_still_answers_503_and_writes_no_update_row(
    app: FastAPI,
    client: httpx.AsyncClient,
    acme: tuple[str, str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    org_id, secret, endpoint_id = acme
    install(monkeypatch, TimeoutError())

    response = await client.patch(
        f"{HOOKS}/{endpoint_id}", json={"url": NEW_URL}, headers=bearer(secret)
    )

    assert response.status_code == 503, response.text
    assert response.json()["error"]["code"] == "DNS_UNAVAILABLE"
    assert await update_rows(app, org_id) == []

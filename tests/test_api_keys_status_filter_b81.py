"""B81: ``GET /v1/api-keys?status=`` also accepts ``expired``.

The status of a row is computed at answer time (revoked wins over expired), and the filter keeps
the rows whose computed status equals the asked one, so ``expired`` never returns a revoked key.
An unknown value still answers 422 VALIDATION_ERROR.
"""

from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI

from sandfort.api.app import create_app
from sandfort.auth.api_keys import generate_api_key
from sandfort.config import Settings
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.org import ApiKey, Org, Scope
from sandfort.ids import new_api_key_id, new_org_id

ROOT = Path(__file__).resolve().parents[1]
PEPPER = "test-pepper"
KEYS = "/v1/api-keys"
LONG_AGO = datetime(2020, 1, 1, tzinfo=UTC)


@dataclass(frozen=True)
class World:
    client: httpx.AsyncClient
    admin_key: str
    ids: dict[str, str]


async def _add_key(
    app: FastAPI,
    org_id: str,
    name: str,
    *,
    expires_at: datetime | None = None,
    revoked_at: datetime | None = None,
) -> tuple[str, str]:
    generated = generate_api_key(PEPPER)
    stored = ApiKey(
        id=new_api_key_id(),
        org_id=org_id,
        name=name,
        prefix=generated.prefix,
        secret_hash=generated.secret_hash,
        scopes=frozenset({Scope.API_KEYS_ADMIN}),
        expires_at=expires_at,
        revoked_at=revoked_at,
        created_at=LONG_AGO,
    )
    async with UnitOfWork(app.state.session_factory) as uow:
        await uow.api_keys.add(stored)
        await uow.commit()
    return generated.key, stored.id


@pytest.fixture
async def world(tmp_path: Path) -> AsyncIterator[World]:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'b81.db'}"
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    app = create_app(Settings(driver="fake", database_url=url, api_key_pepper=PEPPER))
    try:
        org = Org(id=new_org_id(), name="b81", slug="b81", created_at=LONG_AGO)
        async with UnitOfWork(app.state.session_factory) as uow:
            await uow.orgs.add(org)
            await uow.commit()
        future = datetime.now(UTC) + timedelta(days=30)
        admin_key, admin_id = await _add_key(app, org.id, "admin", expires_at=future)
        _, expired_id = await _add_key(app, org.id, "expired", expires_at=LONG_AGO)
        _, revoked_id = await _add_key(app, org.id, "revoked", revoked_at=LONG_AGO)
        _, both_id = await _add_key(
            app, org.id, "revoked-and-expired", expires_at=LONG_AGO, revoked_at=LONG_AGO
        )
        ids = {"admin": admin_id, "expired": expired_id, "revoked": revoked_id, "both": both_id}
        transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
            yield World(client=http, admin_key=admin_key, ids=ids)
    finally:
        await app.state.engine.dispose()


async def _listed(world: World, status: str | None) -> httpx.Response:
    params = {} if status is None else {"status": status}
    headers = {"Authorization": f"Bearer {world.admin_key}"}
    return await world.client.get(KEYS, params=params, headers=headers)


def _ids(reply: httpx.Response) -> set[str]:
    return {row["id"] for row in reply.json()["data"]}


async def test_status_expired_returns_only_the_expired_key(world: World) -> None:
    reply = await _listed(world, "expired")

    assert reply.status_code == 200
    assert _ids(reply) == {world.ids["expired"]}
    assert {row["status"] for row in reply.json()["data"]} == {"expired"}


async def test_status_revoked_returns_both_revoked_keys(world: World) -> None:
    reply = await _listed(world, "revoked")

    assert reply.status_code == 200
    assert _ids(reply) == {world.ids["revoked"], world.ids["both"]}


async def test_status_active_is_unchanged(world: World) -> None:
    reply = await _listed(world, "active")

    assert reply.status_code == 200
    assert _ids(reply) == {world.ids["admin"]}


async def test_no_status_still_returns_every_key(world: World) -> None:
    reply = await _listed(world, None)

    assert reply.status_code == 200
    assert _ids(reply) == set(world.ids.values())


async def test_an_unknown_status_is_a_422_validation_error(world: World) -> None:
    reply = await _listed(world, "bogus")

    assert reply.status_code == 422
    assert reply.json()["error"]["code"] == "VALIDATION_ERROR"

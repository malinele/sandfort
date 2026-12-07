"""B61 step 2: the opt-in create field ``snapshot_only`` refuses an unknown snapshot name at create.

FakeDriver, temp SQLite database migrated to head. Without the flag a value that matches no
visible snapshot stays an image reference (pinned by ``test_create_from_snapshot_name_r31``). With
the flag it is a synchronous 404 that makes no job, no sandbox row and no quota reservation.
"""

import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from sandfort.api.openapi import OPENAPI_PATH, build_app, build_document
from sandfort.db.models import JobRow, QuotaLedgerRow, SandboxRow
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.org import Scope
from test_api_sandboxes import BASE, add_org, migrated_app, seed_key, send
from test_api_snapshots import FULL_TIERS, SNAPSHOTS, snapshot_of
from test_snapshot_scope import BLUE, RED
from test_snapshot_scope import seed_key as seed_scoped_key

SNAPSHOT_NAME = "snap"  # the name ``snapshot_of`` gives its snapshot
MISSING_NAME = "acme/tools"  # a valid Docker Hub repository that is no snapshot
SCOPES = frozenset(
    {Scope.SANDBOXES_READ, Scope.SANDBOXES_WRITE, Scope.SNAPSHOTS_READ, Scope.SNAPSHOTS_WRITE}
)


@pytest.fixture
async def app(tmp_path: Path) -> AsyncIterator[FastAPI]:
    async with migrated_app(tmp_path, isolation_runtimes=FULL_TIERS) as application:
        yield application


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
        yield http


@pytest.fixture
async def org_id(app: FastAPI) -> str:
    return await add_org(app, "only")


@pytest.fixture
async def key(app: FastAPI, org_id: str) -> str:
    return await seed_key(app, org_id, SCOPES)


async def create(
    client: httpx.AsyncClient, key: str, *, status: int, **payload: Any
) -> dict[str, Any]:
    return await send(client, "POST", BASE, key, status=status, json=payload)


async def count(app: FastAPI, model: type) -> int:
    async with app.state.session_factory() as session:
        assert isinstance(session, AsyncSession)
        return int((await session.execute(select(func.count()).select_from(model))).scalar_one())


async def table_counts(app: FastAPI) -> tuple[int, int, int]:
    return (
        await count(app, SandboxRow),
        await count(app, JobRow),
        await count(app, QuotaLedgerRow),
    )


async def test_an_unknown_name_with_the_flag_is_404_and_creates_nothing(
    app: FastAPI, client: httpx.AsyncClient, key: str
) -> None:
    before = await table_counts(app)

    refused = await create(client, key, status=404, snapshot=MISSING_NAME, snapshot_only=True)

    assert refused["error"]["code"] == "NOT_FOUND"
    assert refused["error"]["message"] == f"snapshot {MISSING_NAME} not found"
    assert await table_counts(app) == before


async def test_a_deleted_snapshot_name_with_the_flag_is_404_and_creates_nothing(
    app: FastAPI, client: httpx.AsyncClient, key: str
) -> None:
    source = (await create(client, key, status=201))["data"]
    snapshot = await snapshot_of(app, client, key, source["id"])
    await send(client, "DELETE", f"{SNAPSHOTS}/{snapshot['id']}", key, status=200)
    before = await table_counts(app)

    await create(client, key, status=404, snapshot=SNAPSHOT_NAME, snapshot_only=True)

    assert await table_counts(app) == before


async def test_the_same_unknown_name_without_the_flag_keeps_the_image_fallback(
    app: FastAPI, client: httpx.AsyncClient, key: str, org_id: str
) -> None:
    created = (await create(client, key, status=201, snapshot=MISSING_NAME))["data"]
    explicit = (await create(client, key, status=201, snapshot=MISSING_NAME, snapshot_only=False))[
        "data"
    ]

    for sandbox in (created, explicit):
        async with UnitOfWork(app.state.session_factory) as uow:
            stored = await uow.sandboxes.get(org_id, sandbox["id"])
        assert stored is not None
        assert stored.image_ref == MISSING_NAME


async def test_a_snapshot_id_and_a_visible_name_work_with_the_flag(
    app: FastAPI, client: httpx.AsyncClient, key: str, org_id: str
) -> None:
    source = (await create(client, key, status=201))["data"]
    snapshot = await snapshot_of(app, client, key, source["id"])

    by_id = (await create(client, key, status=201, snapshot=snapshot["id"], snapshot_only=True))[
        "data"
    ]
    by_name = (await create(client, key, status=201, snapshot=SNAPSHOT_NAME, snapshot_only=True))[
        "data"
    ]

    for sandbox in (by_id, by_name):
        async with UnitOfWork(app.state.session_factory) as uow:
            stored = await uow.sandboxes.get(org_id, sandbox["id"])
        assert stored is not None
        assert stored.image_ref == snapshot["image_ref"]


async def test_an_unknown_snap_id_with_the_flag_is_still_404(
    client: httpx.AsyncClient, key: str
) -> None:
    await create(
        client, key, status=404, snapshot="snap_01HZZZZZZZZZZZZZZZZZZZZZZZ", snapshot_only=True
    )


async def test_the_flag_without_a_snapshot_changes_nothing(
    client: httpx.AsyncClient, key: str
) -> None:
    await create(client, key, status=201, snapshot_only=True)


@pytest.mark.parametrize("value", ["true", 1, "yes", None, []], ids=repr)
async def test_a_non_boolean_flag_is_422(
    client: httpx.AsyncClient, key: str, value: object
) -> None:
    refused = await create(client, key, status=422, snapshot=MISSING_NAME, snapshot_only=value)

    assert "snapshot_only" in json.dumps(refused["error"])


async def test_a_name_outside_a_label_scope_looks_like_an_unknown_name_with_the_flag(
    app: FastAPI, client: httpx.AsyncClient, org_id: str, key: str
) -> None:
    blue_source = (await create(client, key, status=201, labels=BLUE))["data"]
    blue = await snapshot_of(app, client, key, blue_source["id"])
    red_key = await seed_scoped_key(app, org_id, RED)
    headers = {"Authorization": f"Bearer {red_key}"}

    out_of_scope = await client.post(
        BASE, headers=headers, json={"snapshot": SNAPSHOT_NAME, "snapshot_only": True}
    )
    unknown = await client.post(
        BASE, headers=headers, json={"snapshot": "no-such-snapshot", "snapshot_only": True}
    )

    assert out_of_scope.status_code == unknown.status_code == 404
    assert out_of_scope.json()["error"]["code"] == unknown.json()["error"]["code"]
    assert out_of_scope.json()["error"]["message"] == f"snapshot {SNAPSHOT_NAME} not found"
    assert unknown.json()["error"]["message"] == "snapshot no-such-snapshot not found"
    assert blue["id"] not in out_of_scope.text


def test_the_published_spec_describes_the_field() -> None:
    spec = build_document(build_app())
    field = spec["components"]["schemas"]["CreateSandboxRequest"]["properties"]["snapshot_only"]

    assert field["type"] == "boolean"
    assert field["default"] is False
    assert "404" in field["description"]
    assert "image reference" in field["description"]
    assert json.loads(OPENAPI_PATH.read_text(encoding="utf-8")) == spec

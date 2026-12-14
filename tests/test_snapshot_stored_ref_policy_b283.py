"""B283: a create by snapshot id checks the snapshot's stored image against the registry policy.

A snapshot row stores the image dockerd pulls when a sandbox is created from it. A row written
before the policy existed, or before the operator narrowed the allowlist, can name a registry the
policy now refuses, and the create would dial it. The create checks the stored image with the
same rules as a user reference (same 422, same text) before anything is written. The local
``sandfort-snapshot:<id>`` images that commits and builds write are exempt.
"""

from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.org import Scope
from sandfort.domain.snapshot import Snapshot, SnapshotState
from sandfort.errors import Unprocessable
from sandfort.ids import new_snapshot_id
from sandfort.services.image_policy import (
    ALLOWED_REGISTRIES_ENV,
    REGISTRY_NOT_ALLOWED_MESSAGE,
    check_stored_image_reference,
)
from test_api_sandboxes import BASE, NOW, add_org, migrated_app, seed_key, send
from test_api_snapshots import FULL_TIERS
from test_snapshot_only_b61 import table_counts

DIGEST = "sha256:" + "0123456789abcdef" * 4
EVIL = f"127.0.0.1:8080/evil@{DIGEST}"
SCOPES = frozenset(
    {Scope.SANDBOXES_READ, Scope.SANDBOXES_WRITE, Scope.SNAPSHOTS_READ, Scope.SNAPSHOTS_WRITE}
)
SNAPSHOT_NAME = "stored"


@pytest.fixture(autouse=True)
def _no_env_allowlist(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.delenv(ALLOWED_REGISTRIES_ENV, raising=False)
    yield


# -- the policy function ---------------------------------------------------------------------


@pytest.mark.parametrize("allowed", [(), ("*",), ("ghcr.io",)])
@pytest.mark.parametrize("reference", ["sandfort-snapshot:snap_x", "sandfort-snapshot:snap_abc12"])
def test_the_local_snapshot_image_is_exempt(reference: str, allowed: tuple[str, ...]) -> None:
    check_stored_image_reference(reference, allowed)


@pytest.mark.parametrize(
    "reference",
    [
        "127.0.0.1:5000/sandfort-snapshot:snap_x",
        "localhost/sandfort-snapshot:snap_x",
        EVIL,
        f"[::1]/x@{DIGEST}",
        "localhost.localdomain:5000/x",
        "localhost6:5000/x",
    ],
)
def test_a_literal_host_is_refused_in_any_mode(reference: str) -> None:
    for allowed in ((), ("*",)):
        with pytest.raises(Unprocessable):
            check_stored_image_reference(reference, allowed)


@pytest.mark.parametrize(
    "reference",
    [
        "registry.example.com/sandfort-snapshot:snap_x",
        "library/sandfort-snapshot:snap_x",
        "sandfort-snapshot-tools:1",
        "sandfort-snapshot",
    ],
)
def test_only_the_exact_local_form_is_exempt(reference: str) -> None:
    with pytest.raises(Unprocessable):
        check_stored_image_reference(reference, ("ghcr.io",))


def test_a_stored_reference_gets_no_shape_check() -> None:
    check_stored_image_reference(f"docker.io/library/python@{DIGEST}", ("docker.io",))
    check_stored_image_reference("alpine:3.20", ())


# -- a create by snapshot id or name ---------------------------------------------------------


@asynccontextmanager
async def _client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
        yield http


async def _seed(app: FastAPI, org_id: str, image_ref: str) -> str:
    snapshot = Snapshot(
        id=new_snapshot_id(),
        org_id=org_id,
        name=SNAPSHOT_NAME,
        image_ref=image_ref,
        digest=DIGEST,
        layer_count=1,
        state=SnapshotState.READY,
        created_at=NOW,
    )
    async with UnitOfWork(app.state.session_factory) as uow:
        await uow.snapshots.add(snapshot)
        await uow.commit()
    return snapshot.id


async def _create(app: FastAPI, image_ref: str, value: str, status: int) -> dict[str, Any]:
    """Seed a READY snapshot storing ``image_ref`` and create from it by ``value`` (id/name)."""
    org_id = await add_org(app, f"stored-{status}-{value}")
    key = await seed_key(app, org_id, SCOPES)
    snapshot_id = await _seed(app, org_id, image_ref)
    snapshot = snapshot_id if value == "id" else SNAPSHOT_NAME
    async with _client(app) as http:
        return await send(http, "POST", BASE, key, status=status, json={"snapshot": snapshot})


@pytest.fixture
async def any_app(tmp_path: Path) -> AsyncIterator[FastAPI]:
    async with migrated_app(tmp_path, isolation_runtimes=FULL_TIERS) as application:
        yield application


@pytest.fixture
async def hub_app(tmp_path: Path) -> AsyncIterator[FastAPI]:
    async with migrated_app(
        tmp_path, isolation_runtimes=FULL_TIERS, allowed_registries=("docker.io",)
    ) as application:
        yield application


@pytest.mark.parametrize("value", ["id", "name"])
async def test_a_stored_loopback_image_is_refused_and_makes_nothing(
    any_app: FastAPI, value: str
) -> None:
    before = await table_counts(any_app)

    refused = await _create(any_app, EVIL, value, 422)

    assert refused["error"]["message"] == REGISTRY_NOT_ALLOWED_MESSAGE.format(
        registry="127.0.0.1:8080"
    )
    assert await table_counts(any_app) == before


async def test_a_stored_image_off_the_allowlist_is_refused(hub_app: FastAPI) -> None:
    before = await table_counts(hub_app)

    refused = await _create(hub_app, f"ghcr.io/o/r@{DIGEST}", "id", 422)

    assert "ghcr.io" in refused["error"]["message"]
    assert await table_counts(hub_app) == before


@pytest.mark.parametrize(
    "image_ref", [f"docker.io/library/python@{DIGEST}", "sandfort-snapshot:snap_x"]
)
async def test_a_stored_image_the_policy_allows_creates(hub_app: FastAPI, image_ref: str) -> None:
    created = await _create(hub_app, image_ref, "id", 201)

    assert created["data"]["state"] == "started"

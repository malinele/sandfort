"""A sandbox create accepts a snapshot name as well as a snapshot id.

FakeDriver, temp SQLite database migrated to head. A name of the org's snapshots is resolved to
the snapshot id before every later step, so a create by name equals a create by id; a name that
matches no snapshot stays an image reference.
"""

import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from sandfort.api.openapi import OPENAPI_PATH, build_app, build_document
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.org import Scope
from sandfort.drivers.fake import FakeDriver
from test_api_sandboxes import BASE, add_org, migrated_app, seed_key, send
from test_api_snapshots import FULL_TIERS, SNAPSHOTS, request_snapshot, snapshot_of
from test_snapshot_scope import BLUE, RED
from test_snapshot_scope import seed_key as seed_scoped_key

SNAPSHOT_NAME = "snap"  # the name ``snapshot_of`` gives its snapshot
UNKNOWN_IMAGE = "python:3.12"
DESCRIBED_SENTENCES = (
    "A snapshot name of the organization wins over an image of the same name.",
    "A value without the `snap_` prefix that matches no snapshot name visible to the key, "
    "including the name of a deleted snapshot or a mistyped name, is not refused at create: "
    "it is pulled as an image reference, and the create job fails as `image_not_found` when "
    "no such image exists.",
    "A `snap_` id that matches no visible snapshot is refused at create with 404.",
    "An image ID or a reserved repository reference is refused at create with 422.",
    "`SANDFORT_ALLOWED_REGISTRIES` limits the registries an image reference may name (422 at "
    "create otherwise).",
    "When it is empty or `*`, any registry is allowed except one named by an IP address or a "
    "loopback name, which the operator must list by name.",
    "A snapshot whose stored image names a registry that is not allowed is refused at create "
    "with 422.",
)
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
    return await add_org(app, "by-name")


@pytest.fixture
async def key(app: FastAPI, org_id: str) -> str:
    return await seed_key(app, org_id, SCOPES)


async def create(
    client: httpx.AsyncClient, key: str, *, status: int, **payload: Any
) -> dict[str, Any]:
    return await send(client, "POST", BASE, key, status=status, json=payload)


async def stored_image(app: FastAPI, org_id: str, sandbox_id: str) -> str:
    async with UnitOfWork(app.state.session_factory) as uow:
        sandbox = await uow.sandboxes.get(org_id, sandbox_id)
    assert sandbox is not None
    return sandbox.image_ref


async def test_create_by_name_equals_create_by_id(
    app: FastAPI, client: httpx.AsyncClient, key: str, org_id: str
) -> None:
    source = (await create(client, key, status=201, isolation="gvisor"))["data"]
    snapshot = await snapshot_of(app, client, key, source["id"])
    assert snapshot["name"] == SNAPSHOT_NAME

    by_id = (await create(client, key, status=201, snapshot=snapshot["id"]))["data"]
    by_name = (await create(client, key, status=201, snapshot=SNAPSHOT_NAME))["data"]

    assert by_name["isolation"] == by_id["isolation"] == "gvisor"  # the tier is inherited
    assert await stored_image(app, org_id, by_name["id"]) == snapshot["image_ref"]
    assert await stored_image(app, org_id, by_id["id"]) == snapshot["image_ref"]
    driver = app.state.driver
    assert isinstance(driver, FakeDriver)
    pinned = await driver.inspect(f"fake-sf-{by_name['id']}")
    assert pinned.image == snapshot["image_ref"]


async def test_an_unknown_name_still_takes_the_image_path(
    app: FastAPI, client: httpx.AsyncClient, key: str, org_id: str
) -> None:
    source = (await create(client, key, status=201))["data"]
    await snapshot_of(app, client, key, source["id"])  # a snapshot exists, under another name

    created = (await create(client, key, status=201, snapshot=UNKNOWN_IMAGE))["data"]

    assert await stored_image(app, org_id, created["id"]) == UNKNOWN_IMAGE


async def test_a_name_of_another_org_is_not_resolved(
    app: FastAPI, client: httpx.AsyncClient, key: str, org_id: str
) -> None:
    other_key = await seed_key(app, await add_org(app, "elsewhere"), SCOPES)
    other_source = (await create(client, other_key, status=201))["data"]
    await snapshot_of(app, client, other_key, other_source["id"])

    created = (await create(client, key, status=201, snapshot=SNAPSHOT_NAME))["data"]

    assert await stored_image(app, org_id, created["id"]) == SNAPSHOT_NAME


async def test_an_out_of_scope_name_looks_like_an_unknown_name(
    app: FastAPI, client: httpx.AsyncClient, org_id: str, key: str
) -> None:
    blue_source = (await create(client, key, status=201, labels=BLUE))["data"]
    blue = await snapshot_of(app, client, key, blue_source["id"])
    red_key = await seed_scoped_key(app, org_id, RED)
    headers = {"Authorization": f"Bearer {red_key}"}

    by_id = await create(client, red_key, status=404, snapshot=blue["id"])
    out_of_scope = await client.post(BASE, headers=headers, json={"snapshot": SNAPSHOT_NAME})
    unknown = await client.post(BASE, headers=headers, json={"snapshot": "no-such-snapshot"})

    assert by_id["error"]["message"] == f"snapshot {blue['id']} not found"
    assert out_of_scope.status_code == unknown.status_code
    assert blue["id"] not in out_of_scope.text
    assert blue["id"] not in unknown.text


async def test_a_scoped_key_reaches_an_in_scope_snapshot_by_name(
    app: FastAPI, client: httpx.AsyncClient, org_id: str, key: str
) -> None:
    red_source = (await create(client, key, status=201, labels=RED))["data"]
    red_snapshot = await snapshot_of(app, client, key, red_source["id"])
    red_key = await seed_scoped_key(app, org_id, RED)

    created = (await create(client, red_key, status=201, snapshot=SNAPSHOT_NAME))["data"]

    assert await stored_image(app, org_id, created["id"]) == red_snapshot["image_ref"]


async def test_a_pending_snapshot_by_name_behaves_as_by_id(
    app: FastAPI, client: httpx.AsyncClient, key: str
) -> None:
    source = (await create(client, key, status=201))["data"]
    pending = (await request_snapshot(client, key, source["id"]))["data"]
    assert pending["state"] == "pending"

    by_id = await create(client, key, status=409, snapshot=pending["id"])
    by_name = await create(client, key, status=409, snapshot=SNAPSHOT_NAME)

    for field in ("code", "message", "details"):  # the request id differs per request
        assert by_name["error"].get(field) == by_id["error"].get(field)
    assert by_id["error"]["message"] == f"snapshot {pending['id']} is pending"
    listing = await send(client, "GET", SNAPSHOTS, key, status=200)
    assert [item["state"] for item in listing["data"]] == ["pending"]


def _snapshot_field_description(document: dict[str, Any]) -> str:
    schema = document["components"]["schemas"]["CreateSandboxRequest"]
    description = schema["properties"]["snapshot"]["description"]
    assert isinstance(description, str)
    return description


@pytest.mark.parametrize("source", ["app", "exported file"])
def test_the_spec_describes_the_image_fallback_of_the_snapshot_field(source: str) -> None:
    document = (
        build_document(build_app())
        if source == "app"
        else json.loads(OPENAPI_PATH.read_text(encoding="utf-8"))
    )

    description = _snapshot_field_description(document)

    for sentence in DESCRIBED_SENTENCES:
        assert sentence in description


async def test_a_deleted_snapshot_name_is_not_refused_and_stays_an_image_reference(
    app: FastAPI, client: httpx.AsyncClient, key: str, org_id: str
) -> None:
    source = (await create(client, key, status=201))["data"]
    snapshot = await snapshot_of(app, client, key, source["id"])
    await send(client, "DELETE", f"{SNAPSHOTS}/{snapshot['id']}", key, status=200)

    created = (await create(client, key, status=201, snapshot=SNAPSHOT_NAME))["data"]

    assert await stored_image(app, org_id, created["id"]) == SNAPSHOT_NAME


@pytest.mark.parametrize("snapshot_id", ["deleted", "mistyped"])
async def test_a_snap_id_that_matches_no_visible_snapshot_is_a_404_at_create(
    app: FastAPI, client: httpx.AsyncClient, key: str, snapshot_id: str
) -> None:
    source = (await create(client, key, status=201))["data"]
    snapshot = await snapshot_of(app, client, key, source["id"])
    await send(client, "DELETE", f"{SNAPSHOTS}/{snapshot['id']}", key, status=200)
    value = snapshot["id"] if snapshot_id == "deleted" else "snap_typo123"

    refused = await create(client, key, status=404, snapshot=value)

    assert refused["error"]["code"] == "NOT_FOUND"


async def test_an_image_id_is_a_422_at_create(client: httpx.AsyncClient, key: str) -> None:
    refused = await create(client, key, status=422, snapshot="abcdef12")

    assert "image IDs are not accepted" in refused["error"]["message"]


async def test_an_unmatched_name_is_a_422_when_the_registry_allowlist_excludes_docker_hub(
    tmp_path: Path,
) -> None:
    async with migrated_app(
        tmp_path, isolation_runtimes=FULL_TIERS, allowed_registries=("ghcr.io",)
    ) as restricted:
        transport = httpx.ASGITransport(app=restricted)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
            org = await add_org(restricted, "restricted")
            restricted_key = await seed_key(restricted, org, SCOPES)

            refused = await create(http, restricted_key, status=422, snapshot="no-such-name")
            allowed = await create(http, restricted_key, status=201, snapshot="ghcr.io/acme/tool:1")

    assert "docker.io" in refused["error"]["message"]
    assert await stored_image(restricted, org, allowed["data"]["id"]) == "ghcr.io/acme/tool:1"

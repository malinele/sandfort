"""B61 step 2, review fixes: the jobs mode refusal and the idempotency hash of the create body.

The refusal must make no job in jobs mode, where a plain create does enqueue one. A default
``snapshot_only`` must not change the idempotency hash, so a create retried with the same
``Idempotency-Key`` across the upgrade is still a replay.
"""

import hashlib
import json
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI

from sandfort.api.schemas.sandboxes import CreateSandboxRequest
from sandfort.services.idempotency import model_body_hash
from test_api_sandboxes import BASE, add_org, migrated_app, seed_key
from test_api_snapshots import FULL_TIERS
from test_snapshot_only_b61 import MISSING_NAME, SCOPES, create, table_counts

OPERATION = "POST /v1/sandboxes"
REPLAYED = "idempotent-replayed"


@pytest.fixture
async def jobs_app(tmp_path: Path) -> AsyncIterator[FastAPI]:
    async with migrated_app(
        tmp_path, isolation_runtimes=FULL_TIERS, sandbox_jobs_enabled=True
    ) as application:
        yield application


@pytest.fixture
async def jobs_client(jobs_app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=jobs_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
        yield http


@pytest.fixture
async def jobs_key(jobs_app: FastAPI) -> str:
    return await seed_key(jobs_app, await add_org(jobs_app, "only"), SCOPES)


async def test_a_plain_create_enqueues_a_job_in_jobs_mode(
    jobs_app: FastAPI, jobs_client: httpx.AsyncClient, jobs_key: str
) -> None:
    before = await table_counts(jobs_app)

    await create(jobs_client, jobs_key, status=201, snapshot=MISSING_NAME)

    assert await table_counts(jobs_app) == (before[0] + 1, before[1] + 1, before[2] + 1)


async def test_the_refusal_makes_no_job_in_jobs_mode(
    jobs_app: FastAPI, jobs_client: httpx.AsyncClient, jobs_key: str
) -> None:
    before = await table_counts(jobs_app)

    await create(jobs_client, jobs_key, status=404, snapshot=MISSING_NAME, snapshot_only=True)

    assert await table_counts(jobs_app) == before


def _digest(document: dict[str, object]) -> str:
    payload = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(payload.encode()).hexdigest()


def test_a_default_flag_leaves_the_create_hash_as_before_the_field() -> None:
    body = CreateSandboxRequest.model_validate({"snapshot": "base", "name": "a"})
    older = {key: value for key, value in body.model_dump(mode="json").items()}
    older.pop("snapshot_only")

    assert model_body_hash(OPERATION, body) == _digest({"operation": OPERATION, "body": older})


def test_an_explicit_false_hashes_like_a_missing_flag() -> None:
    plain = CreateSandboxRequest.model_validate({"snapshot": "base"})
    explicit = CreateSandboxRequest.model_validate({"snapshot": "base", "snapshot_only": False})

    assert model_body_hash(OPERATION, plain) == model_body_hash(OPERATION, explicit)


def test_a_set_flag_changes_the_create_hash() -> None:
    plain = CreateSandboxRequest.model_validate({"snapshot": "base"})
    strict = CreateSandboxRequest.model_validate({"snapshot": "base", "snapshot_only": True})

    assert model_body_hash(OPERATION, plain) != model_body_hash(OPERATION, strict)


async def test_the_same_key_with_the_flag_set_after_a_plain_create_is_a_mismatch(
    jobs_client: httpx.AsyncClient, jobs_key: str
) -> None:
    headers = {"Authorization": f"Bearer {jobs_key}", "Idempotency-Key": "b61-strict"}

    first = await jobs_client.post(BASE, headers=headers, json={"snapshot": MISSING_NAME})
    replay = await jobs_client.post(
        BASE, headers=headers, json={"snapshot": MISSING_NAME, "snapshot_only": False}
    )
    changed = await jobs_client.post(
        BASE, headers=headers, json={"snapshot": MISSING_NAME, "snapshot_only": True}
    )

    assert first.status_code == 201
    assert replay.status_code == 201
    assert replay.headers[REPLAYED] == "true"
    assert changed.status_code == 422

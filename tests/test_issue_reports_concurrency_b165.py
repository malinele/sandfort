"""B165: the issue report limits hold under parallel requests.

The service counts the recent reports and then writes one. On Postgres ``latest_link`` locks the
org row first. On SQLite every transaction begins ``BEGIN IMMEDIATE`` (``db/engine.py``), which
takes the single writer lock before the first read, so two parallel reports queue and the second
counts the first one's row. These tests pin that on a real SQLite file with parallel requests:
10 reports per sandbox and 30 per key in an hour are never exceeded, and parallel identical
reports store one row. No new migration and no extra lock are needed on SQLite.
"""

import asyncio
from collections import Counter
from collections.abc import AsyncIterator

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import event

from sandfort.api.app import create_app
from sandfort.config import Settings
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.issue_report import PER_KEY_HOURLY, PER_SANDBOX_HOURLY
from test_issue_reports_api_b55 import (
    PEPPER,
    add_key,
    add_org,
    app,
    call,
    create_sandbox,
    issue_rows,
    issues_path,
    key_pair,
    org_id,
)
from test_postgres import client, database_url, postgres_url

__all__ = [  # fixtures used by name
    "app",
    "client",
    "database_url",
    "key_pair",
    "org_id",
    "postgres_url",
]
RATE_LIMITED = 429
CREATED = 201
DUPLICATE = 200


@pytest.fixture
async def http(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    """The SQLite app's client (the name ``client`` is the Docker client of ``test_postgres``)."""
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as session:
        yield session


async def post_report(
    client: httpx.AsyncClient, key: str, sandbox_id: str, summary: str
) -> httpx.Response:
    body = {"category": "other", "summary": summary}
    return await call(client, "POST", issues_path(sandbox_id), key, json=body)


async def test_parallel_reports_for_one_sandbox_never_pass_the_sandbox_limit(
    app: FastAPI, http: httpx.AsyncClient, org_id: str, key_pair: tuple[str, str]
) -> None:
    key, _ = key_pair
    sandbox_id = await create_sandbox(http, key)
    count = PER_SANDBOX_HOURLY + 5

    answers = await asyncio.gather(
        *(post_report(http, key, sandbox_id, f"finding {n}") for n in range(count))
    )

    statuses = Counter(answer.status_code for answer in answers)
    assert statuses == {CREATED: PER_SANDBOX_HOURLY, RATE_LIMITED: 5}
    assert len(await issue_rows(app, org_id)) == PER_SANDBOX_HOURLY


async def test_parallel_reports_of_one_key_never_pass_the_key_limit(
    app: FastAPI, http: httpx.AsyncClient, org_id: str, key_pair: tuple[str, str]
) -> None:
    key, _ = key_pair
    sandboxes = [await create_sandbox(http, key) for _ in range(4)]
    per_sandbox = PER_SANDBOX_HOURLY - 1  # under the sandbox limit, so only the key limit bites
    jobs = [
        post_report(http, key, sandbox_id, f"finding {n}")
        for sandbox_id in sandboxes
        for n in range(per_sandbox)
    ]

    answers = await asyncio.gather(*jobs)

    statuses = Counter(answer.status_code for answer in answers)
    assert len(jobs) > PER_KEY_HOURLY
    assert statuses == {CREATED: PER_KEY_HOURLY, RATE_LIMITED: len(jobs) - PER_KEY_HOURLY}
    assert len(await issue_rows(app, org_id)) == PER_KEY_HOURLY


async def test_parallel_identical_reports_store_one_row(
    app: FastAPI, http: httpx.AsyncClient, org_id: str, key_pair: tuple[str, str]
) -> None:
    key, _ = key_pair
    sandbox_id = await create_sandbox(http, key)

    answers = await asyncio.gather(*(post_report(http, key, sandbox_id, "same") for _ in range(8)))

    statuses = Counter(answer.status_code for answer in answers)
    assert statuses == {CREATED: 1, DUPLICATE: 7}
    [row] = await issue_rows(app, org_id)
    assert {answer.json()["data"]["id"] for answer in answers} == {row.id}


async def test_the_limits_hold_per_sandbox_when_two_keys_report_in_parallel(
    app: FastAPI, http: httpx.AsyncClient, org_id: str, key_pair: tuple[str, str]
) -> None:
    first, _ = key_pair
    second, _ = await add_key(app, org_id)
    sandbox_id = await create_sandbox(http, first)
    jobs = [
        post_report(http, key, sandbox_id, f"finding {name} {n}")  # distinct: no duplicates
        for n in range(PER_SANDBOX_HOURLY)
        for name, key in (("a", first), ("b", second))
    ]

    answers = await asyncio.gather(*jobs)

    statuses = Counter(answer.status_code for answer in answers)
    assert statuses == {CREATED: PER_SANDBOX_HOURLY, RATE_LIMITED: PER_SANDBOX_HOURLY}
    assert len(await issue_rows(app, org_id)) == PER_SANDBOX_HOURLY


async def test_a_transaction_takes_the_sqlite_write_lock_before_it_reads(app: FastAPI) -> None:
    """The mechanism the tests above rely on: ``BEGIN IMMEDIATE`` is the first statement."""
    statements: list[str] = []
    sync_engine = app.state.engine.sync_engine

    @event.listens_for(sync_engine, "before_cursor_execute")
    def _record(_conn: object, _cursor: object, statement: str, *_rest: object) -> None:
        statements.append(statement)

    async with UnitOfWork(app.state.session_factory) as uow:
        await uow.audit.list("org_none", limit=1)

    assert statements[0].startswith("BEGIN IMMEDIATE")


@pytest.mark.docker
async def test_eleven_parallel_reports_store_ten_rows_and_refuse_one_on_postgres(
    database_url: str,
) -> None:
    """The row lock of ``latest_link`` serialises the count and the write on Postgres."""
    application = create_app(
        Settings(driver="fake", database_url=database_url, api_key_pepper=PEPPER)
    )
    transport = httpx.ASGITransport(app=application, raise_app_exceptions=False)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
            org = await add_org(application, "pg-issues")
            key, _ = await add_key(application, org)
            sandbox_id = await create_sandbox(http, key)

            answers = await asyncio.gather(
                *(post_report(http, key, sandbox_id, f"finding {n}") for n in range(11))
            )

            statuses = Counter(answer.status_code for answer in answers)
            assert statuses == {CREATED: PER_SANDBOX_HOURLY, RATE_LIMITED: 1}
            assert len(await issue_rows(application, org)) == PER_SANDBOX_HOURLY
    finally:
        await application.state.engine.dispose()

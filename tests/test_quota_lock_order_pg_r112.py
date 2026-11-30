# ruff: noqa: F401, F811  (the fixtures imported from test_postgres are used by name)
"""B111 on Postgres: a quota limit write racing a sandbox create in the same org does not deadlock.

The create side holds the org row ``FOR UPDATE`` (the first half of ``_lock_rows``) while the
writer starts, waits until the writer queues on a row lock, then asks for the quota row ``FOR
UPDATE`` (the second half). A writer that row-locked the quota row before the org row closes a
cycle and Postgres aborts one side with ``deadlock detected``.
"""

import asyncio
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from sandfort import admin_keys_cli
from sandfort.clock import FrozenClock
from sandfort.config import Settings
from sandfort.db.models.orgs import OrgRow
from sandfort.db.models.quotas import QuotaRow
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.org import Org
from sandfort.domain.quota import OrgQuota
from sandfort.ids import new_org_id
from sandfort.services.audit_chain import verify_chain
from sandfort.services.quota import QuotaService
from test_postgres import client, database_url, factory, postgres_url

pytestmark = pytest.mark.docker

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
NEW_LIMITS = OrgQuota(max_vcpus=4)
SEED_LIMITS = OrgQuota(max_vcpus=8)
RACE_TIMEOUT_S = 30
POLL_INTERVAL_S = 0.05

Factory = async_sessionmaker[AsyncSession]


async def seed_org_with_quota(factory: Factory, slug: str) -> str:
    """The quota row must exist: only an UPDATE row-locks it (an INSERT just waits)."""
    org = Org(id=new_org_id(), name=slug.title(), slug=slug, created_at=NOW)
    async with UnitOfWork(factory) as uow:
        await uow.orgs.add(org)
        await uow.quotas.upsert_limits(org.id, SEED_LIMITS, NOW)
        await uow.commit()
    return org.id


async def wait_for_lock_waiter(url: str) -> None:
    engine = create_async_engine(url, poolclass=NullPool)
    query = text(
        "SELECT count(*) FROM pg_stat_activity "
        "WHERE wait_event_type = 'Lock' AND datname = current_database()"
    )
    deadline = time.monotonic() + RACE_TIMEOUT_S
    try:
        while True:
            async with engine.connect() as connection:
                if (await connection.execute(query)).scalar_one() >= 1:
                    return
            if time.monotonic() > deadline:
                pytest.fail("the quota writer never queued on a row lock")
            await asyncio.sleep(POLL_INTERVAL_S)
    finally:
        await engine.dispose()


async def race(
    factory: Factory, url: str, org_id: str, write: Callable[[], Awaitable[object]]
) -> list[str]:
    errors: list[str] = []
    async with factory() as session:
        await session.execute(select(OrgRow.id).where(OrgRow.id == org_id).with_for_update())
        writer = asyncio.ensure_future(write())
        try:
            await wait_for_lock_waiter(url)
            quota = select(QuotaRow.org_id).where(QuotaRow.org_id == org_id).with_for_update()
            await asyncio.wait_for(session.execute(quota), timeout=RACE_TIMEOUT_S)
            await session.commit()
        except DBAPIError as exc:
            errors.append(f"create side: {exc}")
            await session.rollback()
    try:
        await asyncio.wait_for(writer, timeout=RACE_TIMEOUT_S)
    except Exception as exc:
        errors.append(f"quota writer: {type(exc).__name__}: {exc}")
    return errors


async def assert_written_once(factory: Factory, org_id: str) -> None:
    async with UnitOfWork(factory) as uow:
        assert await uow.quotas.get_or_default(org_id) == NEW_LIMITS
        rows = list(await uow.audit.list_chained(org_id, limit=50))
    assert [row.event.action for row in rows] == ["quota.updated"]
    assert list(verify_chain(rows)) == []


async def test_put_quota_racing_a_create_does_not_deadlock_on_postgres(
    factory: Factory, database_url: str
) -> None:
    org_id = await seed_org_with_quota(factory, "pg-quota-race-api")
    service = QuotaService(
        lambda: UnitOfWork(factory), Settings(database_url=database_url), FrozenClock(NOW)
    )
    errors = await race(
        factory, database_url, org_id, lambda: service.set_limits(org_id, None, NEW_LIMITS)
    )
    assert errors == []
    await assert_written_once(factory, org_id)


@pytest.mark.parametrize("by_slug", [True, False], ids=["org-slug", "org-id"])
async def test_set_quota_command_racing_a_create_does_not_deadlock_on_postgres(
    factory: Factory, database_url: str, by_slug: bool
) -> None:
    slug = "pg-quota-race-cli-slug" if by_slug else "pg-quota-race-cli-id"
    org_id = await seed_org_with_quota(factory, slug)
    settings = Settings(database_url=database_url)
    # --org-slug leaves org_id None: the lock must still name the org resolved from the slug.
    errors = await race(
        factory,
        database_url,
        org_id,
        lambda: admin_keys_cli._set_quota_async(
            settings, slug if by_slug else None, None if by_slug else org_id, NEW_LIMITS
        ),
    )
    assert errors == []
    await assert_written_once(factory, org_id)

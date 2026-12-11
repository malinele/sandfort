# ruff: noqa: F401, F811  (the fixtures imported from test_postgres are used by name)
"""B5 phase 3 on Postgres: two closers at once, a report holding the window lock, step 0's
lock timeout. Windows sit in the real past: the closer reads ``clock_timestamp()``."""

import asyncio
import contextlib
import logging
import time
import uuid
from collections.abc import AsyncIterator, Sequence
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import (
    AsyncConnection,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from sandfort.clock import SystemClock
from sandfort.db.repositories.egress_reporters import egress_reporters
from sandfort.db.repositories.egress_summary import BucketAdd, egress_summary
from sandfort.db.repositories.egress_watermarks import EPOCH
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.egress_summary import window_of
from sandfort.services.audit import AuditRecorder
from sandfort.services.audit_chain import verify_chain
from sandfort.workers.egress_summary import ACTION, EgressSummaryCloser
from test_db import make_org
from test_postgres import client, factory, postgres_url, upgrade_to_head, wait_connectable

pytestmark = pytest.mark.docker

Factory = async_sessionmaker[AsyncSession]
WINDOW_S = 3600
WAIT_S = 30
SHORT_TIMEOUT_S = 0.5
LOGGER = "sandfort.workers.egress_summary"
TEMPLATE_DB = "sandfort_b5_template"
TEMPLATE_LOCK = 5_257  # advisory lock key: one clone or template build at a time per server


def _named(url: str, database: str) -> str:
    return make_url(url).set(database=database).render_as_string(hide_password=False)


async def _ensure_template(admin: AsyncConnection, url: str) -> None:
    """Create the migrated template once per server (callers hold the advisory lock)."""
    found = await admin.execute(text("SELECT 1 FROM pg_database WHERE datname = :n"),
                                {"n": TEMPLATE_DB})
    if found.scalar() is not None:
        return
    await admin.execute(text(f'CREATE DATABASE "{TEMPLATE_DB}"'))
    engine = create_async_engine(_named(url, TEMPLATE_DB), poolclass=NullPool)
    try:
        async with engine.connect() as connection:
            await connection.run_sync(upgrade_to_head)
            await connection.commit()
    finally:
        await engine.dispose()


@contextlib.asynccontextmanager
async def private_database(url: str) -> AsyncIterator[str]:
    """B257: a migrated database of one test alone, cloned from a template and dropped after.

    The tests of these modules clear ``egress_summary_buckets`` and ``egress_reporters`` and reset
    the watermarks, so two of them on one database would corrupt each other. A clone per test
    holds whatever runs them in parallel against one server, for a fraction of a migration.
    """
    await wait_connectable(url)
    name = f"sandfort_b5_{uuid.uuid4().hex[:16]}"
    admin_engine = create_async_engine(url, poolclass=NullPool, isolation_level="AUTOCOMMIT")
    try:
        async with admin_engine.connect() as admin:
            await admin.execute(text("SELECT pg_advisory_lock(:k)"), {"k": TEMPLATE_LOCK})
            try:
                await _ensure_template(admin, url)
                await admin.execute(text(f'CREATE DATABASE "{name}" TEMPLATE "{TEMPLATE_DB}"'))
            finally:
                await admin.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": TEMPLATE_LOCK})
            try:
                yield _named(url, name)
            finally:
                await admin.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
    finally:
        await admin_engine.dispose()


@pytest.fixture
async def database_url(postgres_url: str) -> AsyncIterator[str]:
    """Shadows the shared ``test_postgres.database_url`` with a database of this test alone."""
    async with private_database(postgres_url) as url:
        yield url


def past_window(hours_back: int = 3) -> tuple[datetime, datetime]:
    return tuple(window_of(datetime.now(UTC) - timedelta(hours=hours_back), WINDOW_S))  # type: ignore[return-value]


async def fresh_state(made: Factory) -> str:
    """Empty egress tables, both watermarks at the epoch, and a new org."""
    org = make_org(f"pg-close-{uuid.uuid4().hex[:8]}")
    async with UnitOfWork(made) as uow:
        for table in ("egress_summary_buckets", "egress_reporters"):
            await uow.session.execute(text(f"DELETE FROM {table}"))
        await uow.session.execute(text(
            "UPDATE egress_summary_state SET closed_through = 'epoch', written_through = 'epoch'"
        ))
        await uow.orgs.add(org)
        await uow.commit()
    return org.id


async def live(made: Factory) -> None:
    now = datetime.now(UTC)
    async with UnitOfWork(made) as uow:
        repo = egress_reporters(uow)
        await repo.lock_or_create("live", now - timedelta(days=1))
        await repo.update("live", last_seen_at=now, acked_until=now)
        await uow.commit()


def closer(made: Factory, lock_timeout_s: float = WAIT_S) -> EgressSummaryCloser:
    clock = SystemClock()
    return EgressSummaryCloser(lambda: UnitOfWork(made), AuditRecorder(clock), clock,
                               window_s=WINDOW_S, lock_timeout_s=lock_timeout_s)


async def seed(made: Factory, adds: Sequence[BucketAdd]) -> None:
    async with UnitOfWork(made) as uow:
        await egress_summary(uow).change_buckets(adds, [])
        await uow.commit()


async def summary_rows(made: Factory, org: str) -> list[tuple[str | None, dict[str, object]]]:
    async with UnitOfWork(made) as uow:
        events = await uow.audit.list(org, action=ACTION, limit=500)
    return [(event.target_id, event.details) for event in events]


async def waiters(made: Factory) -> int:
    async with made() as session:
        result = await session.execute(text(
            "SELECT count(*) FROM pg_stat_activity "
            "WHERE wait_event_type = 'Lock' AND datname = current_database()"
        ))
        return int(result.scalar_one())


async def wait_for_waiter(made: Factory) -> None:
    deadline = time.monotonic() + WAIT_S
    while await waiters(made) < 1:
        if time.monotonic() > deadline:
            pytest.fail("nothing queued on a lock")
        await asyncio.sleep(0.05)


async def test_two_closers_at_once_write_one_row_per_bucket(factory: Factory) -> None:
    org = await fresh_state(factory)
    await live(factory)
    older, newer = past_window(4), past_window(3)
    await seed(factory, [BucketAdd(f"sbx_{n:03d}", org, *window, allowed=1, instance_id="live")
                         for window in (older, newer) for n in range(70)])

    await asyncio.gather(closer(factory).close_once(), closer(factory).close_once())

    written = await summary_rows(factory, org)
    keys = [(target, details["window_start"]) for target, details in written]
    assert len(keys) == 140 and len(set(keys)) == 140
    async with UnitOfWork(factory) as uow:
        assert list(verify_chain(await uow.audit.list_chained(org))) == []
        assert await egress_summary(uow).lock_buckets(org, older, 100) == []


async def test_a_report_holding_the_window_lock_keeps_the_closer_until_it_commits(
    factory: Factory,
) -> None:
    org = await fresh_state(factory)
    await live(factory)
    window = past_window()
    async with UnitOfWork(factory) as report:
        repo = egress_summary(report)
        closed, _ = await repo.read_watermarks_shared()
        assert closed < window[1]  # the report sees the window open
        await repo.change_buckets([BucketAdd("sbx_r", org, *window, allowed=4,
                                             instance_id="live")], [])
        task = asyncio.ensure_future(closer(factory).close_once())
        await wait_for_waiter(factory)
        assert not task.done()
        await repo.change_buckets([BucketAdd("sbx_r", org, *window, allowed=3,
                                             instance_id="live")], [])
        await report.commit()
    result = await asyncio.wait_for(task, timeout=WAIT_S)

    assert result.moved is True
    ((target, details),) = await summary_rows(factory, org)
    assert target == "sbx_r" and details["allowed"] == 7


async def test_a_lock_timeout_in_step_0_skips_the_move_without_an_error(
    factory: Factory, caplog: pytest.LogCaptureFixture
) -> None:
    org = await fresh_state(factory)
    await live(factory)
    async with UnitOfWork(factory) as report:
        before = await egress_summary(report).read_watermarks_shared()
        with caplog.at_level(logging.WARNING, logger=LOGGER):
            result = await closer(factory, SHORT_TIMEOUT_S).close_once()
        await report.commit()

    assert result.moved is False
    assert any("not moved" in r.getMessage() for r in caplog.records)
    async with UnitOfWork(factory) as uow:
        assert await egress_summary(uow).read_watermarks_shared() == before
    assert await summary_rows(factory, org) == []


async def test_read_watermarks_returns_while_another_transaction_holds_the_exclusive_lock(
    factory: Factory,
) -> None:
    await fresh_state(factory)
    async with UnitOfWork(factory) as holder:  # never committed: the move is rolled back
        assert await egress_summary(holder).advance_watermarks(datetime.now(UTC), WAIT_S)
        async with UnitOfWork(factory) as uow:
            read = await asyncio.wait_for(egress_summary(uow).read_watermarks(), timeout=5)
    assert read == (EPOCH, EPOCH)

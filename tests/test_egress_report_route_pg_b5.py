# ruff: noqa: F401, F811  (the fixtures imported from test_postgres are used by name)
"""B5 phase 2b on Postgres: concurrent applies, the carried path and the 2 s lock timeout."""

import asyncio
import time
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import pytest
from fastapi import FastAPI
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from sandfort.api.app import create_app
from sandfort.config import Settings
from sandfort.db.repositories.egress_summary import egress_summary
from sandfort.db.repositories.egress_watermarks import WINDOW_LOCK_KEY
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.egress_summary import window_of
from sandfort.egress.report_wire import encode_report
from sandfort.services.egress_reports import ReportApplier
from test_egress_report_apply_b5 import WINDOW_S, World, buckets, entry, report, reporter, seed
from test_egress_report_route_b5 import SECRET, assert_unsigned, call, sign
from test_egress_summary_store_pg_b5 import wait_for_waiter
from test_postgres import client, database_url, factory, postgres_url, upgrade_to_head

pytestmark = pytest.mark.docker

Factory = async_sessionmaker[AsyncSession]
LOCK_TIMEOUT_S = 2


async def fresh_world(made: Factory) -> World:
    return await seed(made, f"pg-r-{uuid.uuid4().hex[:8]}")


def instance() -> str:
    return f"inst-{uuid.uuid4().hex[:12]}"


@pytest.fixture
async def pg_app(database_url: str) -> AsyncIterator[FastAPI]:
    settings = Settings(
        driver="fake",
        database_url=database_url,
        api_key_pepper="test-pepper",
        autostop_enabled=False,
        egress_secret=SECRET,
        egress_report_route_enabled=True,
    )
    app = create_app(settings)
    try:
        yield app
    finally:
        await app.state.engine.dispose()


async def test_two_overlapping_applies_of_one_body_apply_once(factory: Factory) -> None:
    world = await fresh_world(factory)
    name = instance()
    gate = asyncio.Event()

    class HeldUnitOfWork(UnitOfWork):
        async def commit(self) -> None:
            await gate.wait()
            await super().commit()

    held = ReportApplier(lambda: HeldUnitOfWork(factory), WINDOW_S)
    plain = ReportApplier(lambda: UnitOfWork(factory), WINDOW_S)
    body = report(1, [entry(world.live, allowed=7)], instance=name)
    now = datetime.now(UTC)

    first = asyncio.ensure_future(held.apply(body, now))
    await asyncio.sleep(0.3)  # the first holds its reporter row and waits at commit
    second = asyncio.ensure_future(plain.apply(body, now + timedelta(seconds=1)))
    await wait_for_waiter_or(second)
    gate.set()
    results = await asyncio.gather(first, second)

    assert [(r.applied, r.conflict) for r in results] == [(True, False), (False, False)]
    rows = await buckets(factory)
    assert sum(row["allowed"] for (sandbox, _), row in rows.items() if sandbox == world.live) == 7


async def wait_for_waiter_or(task: "asyncio.Future[object]") -> None:
    deadline = time.monotonic() + 1.5
    while not task.done() and time.monotonic() < deadline:
        await asyncio.sleep(0.05)
    assert not task.done(), "the second apply did not wait for the first"


async def test_two_proxies_reporting_the_same_sandboxes_never_deadlock(factory: Factory) -> None:
    world = await fresh_world(factory)
    other = await fresh_world(factory)
    ids = [world.live, other.live, world.gone_recently]
    applier = ReportApplier(lambda: UnitOfWork(factory), WINDOW_S)
    names = (instance(), instance())
    now = datetime.now(UTC)

    for seq in range(1, 6):
        await asyncio.gather(
            applier.apply(report(seq, [entry(i, allowed=1) for i in ids], instance=names[0]), now),
            applier.apply(
                report(seq, [entry(i, allowed=1) for i in reversed(ids)], instance=names[1]), now
            ),
        )

    rows = await buckets(factory)
    assert sum(row["allowed"] for (sandbox, _), row in rows.items() if sandbox == world.live) == 10


async def test_a_report_after_the_watermark_moved_is_carried(factory: Factory) -> None:
    world = await fresh_world(factory)
    now = datetime.now(UTC)
    target = window_of(now - timedelta(hours=2), WINDOW_S)
    async with UnitOfWork(factory) as uow:
        assert await egress_summary(uow).advance_watermarks(target.end, 5)
        await uow.commit()
    applier = ReportApplier(lambda: UnitOfWork(factory), WINDOW_S)

    await applier.apply(report(1, [entry(world.live, allowed=4)], instance=instance(),
                               age_s=7200), now)

    mine = {start: row for (sandbox, start), row in (await buckets(factory)).items()
            if sandbox == world.live}
    assert target.start not in mine
    (row,) = mine.values()
    assert (row["allowed"], row["carried"], row["lossy"]) == (0, 4, True)
    assert row["carried_from"] == target.start


async def test_a_report_behind_a_held_exclusive_window_lock_is_an_unsigned_503(
    pg_app: FastAPI, factory: Factory
) -> None:
    world = await fresh_world(factory)
    body = encode_report(report(1, [entry(world.live, allowed=1)], instance=instance()))
    async with factory() as holder:
        await holder.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": WINDOW_LOCK_KEY})
        started = time.monotonic()
        wire = await asyncio.wait_for(call(pg_app, body, sign(body)), 15)
        waited = time.monotonic() - started
        await holder.rollback()

    assert_unsigned(wire, 503, reads=None)
    assert LOCK_TIMEOUT_S - 0.5 <= waited < LOCK_TIMEOUT_S + 3


async def test_a_held_reporter_row_past_2_s_is_an_unsigned_503(
    pg_app: FastAPI, factory: Factory
) -> None:
    world = await fresh_world(factory)
    name = instance()
    first = encode_report(report(1, [entry(world.live, allowed=1)], instance=name))
    assert (await call(pg_app, first, sign(first))).status == 200
    second = encode_report(report(2, [entry(world.live, allowed=1)], instance=name))
    async with factory() as holder:
        await holder.execute(
            text("SELECT 1 FROM egress_reporters WHERE instance_id = :i FOR UPDATE"), {"i": name}
        )
        started = time.monotonic()
        wire = await asyncio.wait_for(call(pg_app, second, sign(second)), 15)
        waited = time.monotonic() - started
        await holder.rollback()

    assert_unsigned(wire, 503, reads=None)
    assert LOCK_TIMEOUT_S - 0.5 <= waited < LOCK_TIMEOUT_S + 3
    stored = await reporter(factory, name)
    assert stored is not None and stored.last_seq == 1

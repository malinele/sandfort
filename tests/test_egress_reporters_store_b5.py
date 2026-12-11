# ruff: noqa: F401, F811  (the fixture imported from test_db is used by name)
"""B5 phase 2b: egress reporter rows on SQLite (lock, update, loss interval, successor, prune)."""

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import event
from sqlalchemy.dialects import postgresql
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from sandfort.db.repositories.egress_reporters import (
    MAX_STORED_COUNT,
    Reporter,
    egress_reporters,
)
from sandfort.db.unit_of_work import UnitOfWork
from test_db import factory

Factory = async_sessionmaker[AsyncSession]
T0 = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
DAY = timedelta(days=1)
LOOKBACK_S = 24 * 3600
OVERLAP_WAIT_S = 0.3


async def _create(factory: Factory, instance: str, now: datetime = T0, **values: Any) -> None:
    seen = values.pop("last_seen_at", now)
    async with UnitOfWork(factory) as uow:
        repo = egress_reporters(uow)
        await repo.lock_or_create(instance, now)
        await repo.update(instance, last_seen_at=seen, **values)
        await uow.commit()


async def _get(factory: Factory, instance: str) -> Reporter:
    async with UnitOfWork(factory) as uow:
        return (await egress_reporters(uow).get_many([instance]))[instance]


async def _store(factory: Factory, instance: str, since: datetime, until: datetime,
                 written: datetime, unattributed: int = 0, events: int = 0) -> None:
    async with UnitOfWork(factory) as uow:
        repo = egress_reporters(uow)
        await repo.store_loss(instance, since, until, unattributed, events, written)
        await uow.commit()


# --- lock_or_create ---------------------------------------------------------------------


async def test_lock_or_create_creates_once_and_reports_it(factory: Factory) -> None:
    async with UnitOfWork(factory) as uow:
        repo = egress_reporters(uow)
        first, created = await repo.lock_or_create("inst-a", T0)
        again, created_again = await repo.lock_or_create("inst-a", T0 + DAY)
        await uow.commit()

    assert created and not created_again
    assert first.first_seen_at == T0 == again.first_seen_at
    assert first.last_seq == 0 and first.ended_at is None and first.loss_intervals == ()
    async with UnitOfWork(factory) as uow:
        assert await egress_reporters(uow).count() == 1


async def test_lock_or_create_seeds_first_seen_at_apart_from_acked_until(factory: Factory) -> None:
    async with UnitOfWork(factory) as uow:
        made, created = await egress_reporters(uow).lock_or_create(
            "inst-split", T0, first_seen_at=T0 + DAY / 24
        )
        await uow.commit()

    assert created
    assert (made.acked_until, made.first_seen_at) == (T0, T0 + DAY / 24)
    stored = await _get(factory, "inst-split")
    assert (stored.acked_until, stored.first_seen_at) == (T0, T0 + DAY / 24)


async def test_lock_or_create_without_first_seen_at_seeds_both_from_now(factory: Factory) -> None:
    async with UnitOfWork(factory) as uow:
        made, _ = await egress_reporters(uow).lock_or_create("inst-plain", T0, first_seen_at=None)
        await uow.commit()

    assert made.acked_until == made.first_seen_at == made.last_seen_at == T0


async def test_an_existing_row_keeps_its_first_seen_at(factory: Factory) -> None:
    await _create(factory, "inst-old", T0)
    async with UnitOfWork(factory) as uow:
        again, created = await egress_reporters(uow).lock_or_create(
            "inst-old", T0 + DAY, first_seen_at=T0 + 2 * DAY
        )
        await uow.commit()

    assert not created
    assert (again.first_seen_at, again.acked_until) == (T0, T0)
    assert (await _get(factory, "inst-old")).first_seen_at == T0


async def test_overlapping_lock_or_create_run_one_after_the_other_and_make_one_row(
    factory: Factory,
) -> None:
    async with UnitOfWork(factory) as holder:
        _, created = await egress_reporters(holder).lock_or_create("inst-b", T0)
        assert created

        async def second() -> bool:
            async with UnitOfWork(factory) as uow:
                _, made = await egress_reporters(uow).lock_or_create("inst-b", T0 + DAY)
                await uow.commit()
                return made

        task = asyncio.ensure_future(second())
        await asyncio.sleep(OVERLAP_WAIT_S)
        assert not task.done()
        await holder.commit()
    assert await asyncio.wait_for(task, timeout=10) is False
    async with UnitOfWork(factory) as uow:
        assert await egress_reporters(uow).count() == 1


async def test_lock_existing_creates_nothing_for_an_unknown_instance(factory: Factory) -> None:
    async with UnitOfWork(factory) as uow:
        assert await egress_reporters(uow).lock_existing("nobody") is None
        await uow.commit()
    async with UnitOfWork(factory) as uow:
        assert await egress_reporters(uow).count() == 0


# --- update -----------------------------------------------------------------------------


async def test_update_never_moves_acked_until_back_and_keeps_ended_at(factory: Factory) -> None:
    await _create(factory, "inst-c", last_seq=4, last_digest="d" * 64, acked_until=T0 + DAY)
    async with UnitOfWork(factory) as uow:
        repo = egress_reporters(uow)
        await repo.update("inst-c", last_seen_at=T0 + DAY, acked_until=T0, ended_at=T0 + DAY)
        await repo.update("inst-c", last_seen_at=T0 + 2 * DAY)
        await uow.commit()

    stored = await _get(factory, "inst-c")
    assert stored.acked_until == T0 + DAY
    assert stored.ended_at == T0 + DAY
    assert stored.last_seen_at == T0 + 2 * DAY
    assert (stored.last_seq, stored.last_digest) == (4, "d" * 64)


async def test_update_reports_whether_a_row_was_written(factory: Factory) -> None:
    await _create(factory, "inst-known")
    async with UnitOfWork(factory) as uow:
        repo = egress_reporters(uow)
        assert await repo.update("inst-known", last_seen_at=T0 + DAY) is True
        assert await repo.update("inst-missing", last_seen_at=T0 + DAY) is False
        assert await repo.count() == 1


# --- store_loss and clear_losses --------------------------------------------------------


async def test_store_loss_merges_overlapping_intervals_into_one(factory: Factory) -> None:
    await _create(factory, "inst-d")
    await _store(factory, "inst-d", T0, T0 + timedelta(hours=1), written=T0 - DAY)
    await _store(factory, "inst-d", T0 + timedelta(minutes=5), T0 + timedelta(minutes=30),
                 written=T0 - DAY)
    await _store(factory, "inst-d", T0 - timedelta(hours=1), T0 + timedelta(hours=2),
                 written=T0 - DAY)

    stored = await _get(factory, "inst-d")
    assert stored.loss_intervals == ((T0 - timedelta(hours=1), T0 + timedelta(hours=2)),)


async def test_store_loss_drops_only_an_interval_that_ends_before_written_through(
    factory: Factory,
) -> None:
    for name in ("inst-before", "inst-equal", "inst-after"):
        await _create(factory, name)
        await _store(factory, name, T0, T0 + timedelta(hours=1), written=T0 - DAY)
    end = T0 + timedelta(hours=1)
    new_since, new_until = T0 + timedelta(hours=5), T0 + timedelta(hours=6)

    await _store(factory, "inst-before", new_since, new_until, written=end + timedelta(seconds=1))
    await _store(factory, "inst-equal", new_since, new_until, written=end)
    await _store(factory, "inst-after", new_since, new_until, written=end - timedelta(seconds=1))

    replaced = await _get(factory, "inst-before")
    assert replaced.loss_intervals == ((new_since, new_until),)
    for name in ("inst-equal", "inst-after"):  # kept, and the new loss stays apart from it (B210)
        kept = await _get(factory, name)
        assert kept.loss_intervals == ((T0, end), (new_since, new_until))


async def test_loss_counts_saturate_and_never_raise_at_the_integer_limit(factory: Factory) -> None:
    await _create(factory, "inst-e")
    await _store(factory, "inst-e", T0, T0, written=T0 - DAY,
                 unattributed=MAX_STORED_COUNT - 1, events=MAX_STORED_COUNT)
    await _store(factory, "inst-e", T0, T0, written=T0 - DAY, unattributed=5, events=2**63)
    await _store(factory, "inst-e", T0, T0, written=T0 - DAY, unattributed=2**70, events=1)

    stored = await _get(factory, "inst-e")
    assert stored.loss_unattributed == MAX_STORED_COUNT
    assert stored.loss_events == MAX_STORED_COUNT


async def test_loss_counts_add_below_the_limit(factory: Factory) -> None:
    await _create(factory, "inst-f")
    await _store(factory, "inst-f", T0, T0, written=T0 - DAY, unattributed=3, events=1)
    await _store(factory, "inst-f", T0, T0, written=T0 - DAY, unattributed=4, events=2)

    stored = await _get(factory, "inst-f")
    assert (stored.loss_unattributed, stored.loss_events) == (7, 3)


async def test_clear_losses_clears_only_intervals_strictly_before_written_through(
    factory: Factory,
) -> None:
    end = T0 + timedelta(hours=1)
    for name, until in (("c-before", end - timedelta(seconds=1)), ("c-equal", end),
                        ("c-after", end + timedelta(seconds=1))):
        await _create(factory, name)
        await _store(factory, name, T0, until, written=T0 - DAY)
    await _create(factory, "c-none")

    async with UnitOfWork(factory) as uow:
        cleared = await egress_reporters(uow).clear_losses(end)
        await uow.commit()

    assert cleared == 1
    assert (await _get(factory, "c-before")).loss_intervals == ()
    assert (await _get(factory, "c-equal")).loss_intervals == ((T0, end),)
    after = (T0, end + timedelta(seconds=1))
    assert (await _get(factory, "c-after")).loss_intervals == (after,)


# --- successor_floor --------------------------------------------------------------------


async def test_successor_floor_counts_only_a_live_recent_reporter_behind_first_seen(
    factory: Factory,
) -> None:
    first_seen = T0
    behind = T0 - timedelta(hours=2)
    await _create(factory, "y", now=first_seen, acked_until=first_seen + timedelta(hours=1))
    await _create(factory, "ended", now=T0 - DAY, acked_until=behind - timedelta(hours=5),
                  last_seen_at=T0 - timedelta(hours=3), ended_at=T0 - timedelta(hours=3))
    await _create(factory, "stale", now=T0 - 3 * DAY, acked_until=behind - timedelta(hours=9),
                  last_seen_at=first_seen - timedelta(seconds=LOOKBACK_S + 1))
    await _create(factory, "at-first-seen", now=T0 - DAY, acked_until=first_seen,
                  last_seen_at=T0 - timedelta(hours=1))
    async with UnitOfWork(factory) as uow:
        assert await egress_reporters(uow).successor_floor("y", first_seen, LOOKBACK_S) is None

    await _create(factory, "x1", now=T0 - DAY, acked_until=behind,
                  last_seen_at=first_seen - timedelta(seconds=LOOKBACK_S))
    await _create(factory, "x2", now=T0 - DAY, acked_until=behind + timedelta(minutes=30),
                  last_seen_at=T0 - timedelta(hours=1))
    async with UnitOfWork(factory) as uow:
        floor = await egress_reporters(uow).successor_floor("y", first_seen, LOOKBACK_S)
    assert floor == behind


async def test_successor_floor_never_counts_the_instance_itself(factory: Factory) -> None:
    await _create(factory, "self", now=T0 - DAY, acked_until=T0 - timedelta(hours=2),
                  last_seen_at=T0 - timedelta(hours=1))
    async with UnitOfWork(factory) as uow:
        assert await egress_reporters(uow).successor_floor("self", T0, LOOKBACK_S) is None


# --- prune and count --------------------------------------------------------------------


async def test_prune_deletes_by_age_only_and_never_by_count(factory: Factory) -> None:
    week = 7 * DAY
    await _create(factory, "old", now=T0 - 9 * DAY, last_seen_at=T0 - week - timedelta(seconds=1))
    await _create(factory, "edge", now=T0 - 9 * DAY, last_seen_at=T0 - week)
    async with UnitOfWork(factory) as uow:
        repo = egress_reporters(uow)
        for number in range(5000):
            await repo.lock_or_create(f"recent-{number}", T0 - DAY)
        await uow.commit()

    async with UnitOfWork(factory) as uow:
        deleted = await egress_reporters(uow).prune(T0 - week)
        await uow.commit()

    assert deleted == 1
    async with UnitOfWork(factory) as uow:
        repo = egress_reporters(uow)
        assert await repo.count() == 5001
        assert set(await repo.get_many(["old", "edge", "recent-0"])) == {"edge", "recent-0"}


async def test_clear_losses_and_prune_lock_rows_ordered_by_instance_id_in_the_database(
    factory: Factory,
) -> None:
    await _create(factory, "o-b", now=T0 - 9 * DAY, last_seen_at=T0 - 8 * DAY)
    await _store(factory, "o-b", T0 - 9 * DAY, T0 - 9 * DAY, written=T0 - 10 * DAY)
    await _create(factory, "o-a", now=T0 - 9 * DAY, last_seen_at=T0 - 8 * DAY)
    seen: list[str] = []

    def capture(_conn: object, statement: Any, *_rest: object) -> None:
        rendered = str(statement.compile(dialect=postgresql.dialect()))
        if "egress_reporters" in rendered and "FOR UPDATE" in rendered:
            seen.append(" ".join(rendered[rendered.index("ORDER BY"):].split()))

    engine = factory.kw["bind"].sync_engine
    event.listen(engine, "before_execute", capture)
    try:
        async with UnitOfWork(factory) as uow:
            assert await egress_reporters(uow).clear_losses(T0) == 1
            assert await egress_reporters(uow).prune(T0 - 7 * DAY) == 2
            await uow.commit()
    finally:
        event.remove(engine, "before_execute", capture)

    assert seen == ["ORDER BY egress_reporters.instance_id FOR UPDATE"] * 2

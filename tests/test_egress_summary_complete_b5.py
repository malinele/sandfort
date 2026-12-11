# ruff: noqa: F401, F811  (the fixture imported from test_db is used by name)
"""B5 phase 3: ``complete`` and ``carried_from`` of the closer's rows, rules a to e, end to end
on SQLite, the window a row is written for (605 s deadline, stored ``window_end``, rows per
hour), and the loss intervals the closer clears (only behind ``written_through``)."""

import asyncio
import logging
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

import sandfort.db.engine as engine_module
from sandfort.clock import FrozenClock
from sandfort.config import Settings
from sandfort.db.engine import create_engine, create_session_factory
from sandfort.db.repositories.egress_reporters import egress_reporters
from sandfort.db.repositories.egress_summary import (
    BucketAdd,
    BucketMark,
    SqlEgressSummaryRepository,
    egress_summary,
)
from sandfort.db.repositories.egress_watermarks import EPOCH, EgressLockTimeout
from sandfort.db.unit_of_work import UnitOfWork
from test_db import alembic_config, factory
from test_egress_summary_worker_b5 import (
    DEADLINE,
    HOUR,
    LOGGER,
    T0,
    W0,
    Span,
    add,
    at,
    closer,
    live,
    orgs,
    reporter,
    rows,
    seed,
)

Factory = async_sessionmaker[AsyncSession]
MINUTE = timedelta(minutes=1)
SECOND = timedelta(seconds=1)
BUSY_MS = 200


async def close_one(made: Factory, org: str, *adds: BucketAdd,
                    marks: tuple[BucketMark, ...] = ()) -> dict[str, Any]:
    """Seed ``adds`` (and ``marks``), run one pass at W0's deadline, return the one row."""
    await seed(made, list(adds))
    if marks:
        await seed(made, [], marks)
    await closer(made, at(W0)).close_once()
    (row,) = await rows(made, org)
    return row.details


def outcome(details: dict[str, Any]) -> tuple[bool, str | None]:
    return details["complete"], details["carried_from"]


@pytest.fixture
async def org(factory: Factory) -> str:
    (made,) = await orgs(factory, "complete")
    await live(factory, at(W0).now())
    return made


# --- incomplete: one test per cause -------------------------------------------------------


async def test_a_carried_body_marks_the_row_and_reaches_back(factory: Factory, org: str) -> None:
    got = await close_one(factory, org, add(org, "sbx", W0, carried=3, lossy=True,
                                            carried_from=T0 - HOUR))
    assert outcome(got) == (False, (T0 - HOUR).isoformat())


async def test_a_per_sandbox_mark_makes_the_row_incomplete(factory: Factory, org: str) -> None:
    mark = BucketMark("sbx", T0 + 10 * MINUTE, T0)
    got = await close_one(factory, org, add(org, "sbx", W0, allowed=1), marks=(mark,))
    assert outcome(got) == (False, None)


async def test_carried_counts_alone_make_the_row_incomplete(factory: Factory, org: str) -> None:
    assert outcome(await close_one(factory, org, add(org, "sbx", W0, carried=2)))[0] is False


async def test_lost_alone_makes_the_row_incomplete(factory: Factory, org: str) -> None:
    assert outcome(await close_one(factory, org, add(org, "sbx", W0, lost=1)))[0] is False


async def test_an_instance_without_a_reporter_row(factory: Factory, org: str) -> None:
    got = await close_one(factory, org, add(org, "sbx", W0, allowed=1, instance_id="ghost"))
    assert got["complete"] is False


async def test_a_loss_interval_of_a_listed_instance_that_touches_the_window(
    factory: Factory, org: str
) -> None:
    await reporter(factory, "lossy", first_seen=T0 - HOUR, acked_until=at(W0).now(),
                   loss=(T0 + 10 * MINUTE, T0 + 20 * MINUTE))
    got = await close_one(factory, org, add(org, "sbx", W0, allowed=1, instance_id="lossy"))
    assert outcome(got) == (False, None)


async def test_a_loss_interval_from_an_earlier_window_sets_carried_from(
    factory: Factory, org: str
) -> None:
    await reporter(factory, "lossy", first_seen=T0 - 2 * HOUR, acked_until=at(W0).now(),
                   loss=(T0 - 30 * MINUTE, T0 + 5 * MINUTE))
    got = await close_one(factory, org, add(org, "sbx", W0, allowed=1, instance_id="lossy"))
    assert outcome(got) == (False, (T0 - HOUR).isoformat())


async def test_a_silent_instance_without_final(factory: Factory, org: str) -> None:
    await reporter(factory, "quiet", first_seen=T0 - HOUR, acked_until=W0[1] - SECOND)
    got = await close_one(factory, org, add(org, "sbx", W0, allowed=1, instance_id="quiet"))
    assert got["complete"] is False


@pytest.mark.parametrize(("after_end_s", "complete"), [(60, False), (64, False), (65, True)])
async def test_the_silence_rule_allows_65_s(
    factory: Factory, org: str, after_end_s: int, complete: bool
) -> None:
    await reporter(factory, "edge", first_seen=T0 - HOUR,
                   acked_until=W0[1] + timedelta(seconds=after_end_s))
    got = await close_one(factory, org, add(org, "sbx", W0, allowed=1, instance_id="edge"))
    assert got["complete"] is complete


async def test_a_new_instance_after_an_unclean_stop_is_marked(factory: Factory, org: str) -> None:
    await reporter(factory, "gone", first_seen=T0 - 5 * HOUR, acked_until=T0 - 2 * HOUR)
    await reporter(factory, "fresh", first_seen=T0 + 5 * MINUTE, acked_until=at(W0).now())
    got = await close_one(factory, org, add(org, "sbx", W0, allowed=1, instance_id="fresh"))
    assert outcome(got) == (False, (T0 - 2 * HOUR).isoformat())


async def test_rule_e_holds_for_an_instance_first_seen_exactly_at_the_window_start(
    factory: Factory, org: str
) -> None:
    await reporter(factory, "gone", first_seen=T0 - 5 * HOUR, acked_until=T0 - 2 * HOUR)
    await reporter(factory, "fresh", first_seen=T0, acked_until=at(W0).now())
    got = await close_one(factory, org, add(org, "sbx", W0, allowed=1, instance_id="fresh"))
    assert got["complete"] is False


async def test_rule_e_asks_from_the_first_sight_not_from_the_window_start(
    factory: Factory, org: str
) -> None:
    await reporter(factory, "gone", first_seen=T0 - 5 * HOUR, acked_until=T0 + 10 * MINUTE)
    await reporter(factory, "fresh", first_seen=T0 + 20 * MINUTE, acked_until=at(W0).now())
    got = await close_one(factory, org, add(org, "sbx", W0, allowed=1, instance_id="fresh"))
    assert got["complete"] is False


# --- complete: what must not mark a row ----------------------------------------------------


async def test_a_loss_of_an_instance_the_bucket_does_not_list(factory: Factory, org: str) -> None:
    await reporter(factory, "other", first_seen=T0 - HOUR, acked_until=at(W0).now(),
                   loss=(T0 + 10 * MINUTE, T0 + 20 * MINUTE))
    assert outcome(await close_one(factory, org, add(org, "sbx", W0, allowed=1))) == (True, None)


async def test_a_loss_that_ended_before_the_window_start(factory: Factory, org: str) -> None:
    await reporter(factory, "earlier", first_seen=T0 - 3 * HOUR, acked_until=at(W0).now(),
                   loss=(T0 - 2 * HOUR, T0 - SECOND))
    got = await close_one(factory, org, add(org, "sbx", W0, allowed=1, instance_id="earlier"))
    assert outcome(got) == (True, None)


async def test_per_entry_dropped_alone(factory: Factory, org: str) -> None:
    got = await close_one(factory, org, add(org, "sbx", W0, dropped=5))
    assert outcome(got) == (True, None) and got["dropped"] == 5


async def test_an_instance_that_ended_with_final(factory: Factory, org: str) -> None:
    end = T0 + 10 * MINUTE
    await reporter(factory, "done", first_seen=T0 - HOUR, acked_until=end, ended=end)
    got = await close_one(factory, org, add(org, "sbx", W0, allowed=1, instance_id="done"))
    assert outcome(got) == (True, None)


async def test_rule_e_ignores_a_predecessor_that_sent_final(factory: Factory, org: str) -> None:
    gone = T0 - 2 * HOUR
    await reporter(factory, "gone", first_seen=T0 - 5 * HOUR, acked_until=gone, ended=gone)
    await reporter(factory, "fresh", first_seen=T0 + 5 * MINUTE, acked_until=at(W0).now())
    got = await close_one(factory, org, add(org, "sbx", W0, allowed=1, instance_id="fresh"))
    assert outcome(got) == (True, None)


async def test_rule_e_is_strict_when_the_floor_equals_the_first_sight(
    factory: Factory, org: str
) -> None:
    first = T0 + 5 * MINUTE
    await reporter(factory, "gone", first_seen=T0 - 5 * HOUR, acked_until=first)
    await reporter(factory, "fresh", first_seen=first, acked_until=at(W0).now())
    got = await close_one(factory, org, add(org, "sbx", W0, allowed=1, instance_id="fresh"))
    assert outcome(got) == (True, None)


# --- which window a row is written for -------------------------------------------------


async def test_a_window_closes_only_once_its_end_plus_605_s_passed(factory: Factory) -> None:
    (org,) = await orgs(factory, "deadline")
    clock = FrozenClock(W0[1] + DEADLINE - timedelta(seconds=1))
    await live(factory, clock.now() + HOUR)
    await seed(factory, [add(org, "sbx_a", W0, allowed=1)])

    await closer(factory, clock).close_once()
    assert await rows(factory, org) == []

    clock.advance(timedelta(seconds=1))
    await closer(factory, clock).close_once()
    assert len(await rows(factory, org)) == 1


async def test_at_w_900_one_hour_gives_at_most_four_rows_per_sandbox(factory: Factory) -> None:
    (org,) = await orgs(factory, "quarters")
    quarter = timedelta(seconds=900)
    windows = [(T0 + n * quarter, T0 + (n + 1) * quarter) for n in range(4)]
    clock = at(windows[-1])
    await live(factory, clock.now())
    for window in windows:
        await seed(factory, [add(org, "sbx_q", window, allowed=1)] * 3)

    await closer(factory, clock, window_s=900).close_once()

    assert len(await rows(factory, org)) == 4


async def test_the_stored_window_end_is_used_never_the_configured_size(factory: Factory) -> None:
    (org,) = await orgs(factory, "resized")
    small = (T0, T0 + timedelta(seconds=900))
    clock = at(W0)
    await live(factory, clock.now())
    await seed(factory, [add(org, "sbx_r", small, allowed=1)])

    await closer(factory, clock, window_s=3600).close_once()

    (row,) = await rows(factory, org)
    assert row.details["window_end"] == small[1].isoformat()



# --- loss intervals: cleared only behind written_through -----------------------------------


async def loss_of(made: Factory, instance: str) -> tuple[tuple[datetime, datetime], ...]:
    async with UnitOfWork(made) as uow:
        found = (await egress_reporters(uow).get_many([instance]))[instance]
    return found.loss_intervals


async def test_a_kept_bucket_keeps_its_loss_and_a_later_loss_still_marks_its_row(
    factory: Factory, org: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = at(W0)
    await reporter(factory, "r", first_seen=T0 - HOUR, acked_until=clock.now() + HOUR,
                   loss=(T0 + 10 * MINUTE, T0 + 20 * MINUTE))
    await seed(factory, [add(org, "sbx", W0, allowed=1, instance_id="r")])
    original = SqlEgressSummaryRepository.lock_buckets

    async def failing(self: SqlEgressSummaryRepository, *args: Any) -> Any:
        raise RuntimeError("batch failed")

    monkeypatch.setattr(SqlEgressSummaryRepository, "lock_buckets", failing)
    await closer(factory, clock).close_once()  # step 0 moved, the W0 bucket is kept
    async with UnitOfWork(factory) as uow:  # a report in W1 stores a new loss
        _, written = await egress_summary(uow).read_watermarks_shared()
        await egress_reporters(uow).store_loss("r", T0 + HOUR + 10 * MINUTE,
                                               T0 + HOUR + 20 * MINUTE, 0, 1, written)
        await uow.commit()
    monkeypatch.setattr(SqlEgressSummaryRepository, "lock_buckets", original)
    await closer(factory, clock).close_once()

    (row,) = await rows(factory, org)
    assert row.details["complete"] is False
    assert (await loss_of(factory, "r"))[0][0] == T0 + 10 * MINUTE


async def test_after_a_change_of_w_an_open_old_bucket_keeps_its_loss(
    factory: Factory, org: str
) -> None:
    await reporter(factory, "r", first_seen=T0 - HOUR, acked_until=W0[1] + HOUR,
                   loss=(T0 + 20 * MINUTE, T0 + 30 * MINUTE))
    await seed(factory, [add(org, "sbx", W0, allowed=1, instance_id="r")])  # a 3600 s bucket

    early = FrozenClock(T0 + 45 * MINUTE + DEADLINE)  # 10:45 is closed at W 900, 11:00 is not
    await closer(factory, early, window_s=900).close_once()
    assert await rows(factory, org) == []
    assert await loss_of(factory, "r") == ((T0 + 20 * MINUTE, T0 + 30 * MINUTE),)

    await closer(factory, at(W0), window_s=900).close_once()
    (row,) = await rows(factory, org)
    assert row.details["complete"] is False


@pytest.mark.parametrize(("loss_until", "cleared"), [(W0[1], False), (W0[1] - SECOND, True)])
async def test_a_loss_is_cleared_only_strictly_behind_written_through(
    factory: Factory, org: str, loss_until: datetime, cleared: bool
) -> None:
    clock = at(W0)
    await closer(factory, clock).close_once()  # no bucket: written_through = closed = W0 end
    await reporter(factory, "r", first_seen=T0 - HOUR, acked_until=clock.now(),
                   loss=(T0, loss_until))

    result = await closer(factory, clock).close_once()

    assert result.cleared == (1 if cleared else 0)
    assert (await loss_of(factory, "r") == ()) is cleared


# --- the watermarks the closer reads (read_watermarks, a busy database) -------------------


@pytest.fixture
async def busy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Factory]:
    """A migrated database whose writers give up after ``BUSY_MS`` instead of 5 s."""
    pytest.importorskip("aiosqlite")
    pragmas = tuple(p for p in engine_module.SQLITE_PRAGMAS if "busy_timeout" not in p)
    monkeypatch.setattr(engine_module, "SQLITE_PRAGMAS",
                        (*pragmas, f"PRAGMA busy_timeout={BUSY_MS}"))
    path = tmp_path / "busy.db"
    command.upgrade(alembic_config(path), "head")
    engine = create_engine(Settings(database_url=f"sqlite+aiosqlite:///{path}"))
    yield create_session_factory(engine)
    await engine.dispose()


async def test_read_watermarks_returns_the_stored_values_as_aware_utc(factory: Factory) -> None:
    result = await closer(factory, at(W0)).close_once()
    async with UnitOfWork(factory) as uow:
        closed, written = await egress_summary(uow).read_watermarks()
    assert (closed, written) == (W0[1], W0[1]) == (result.closed_through, result.written_through)
    assert closed.tzinfo == UTC and written.tzinfo == UTC


async def test_read_watermarks_gives_the_epoch_without_a_state_row(factory: Factory) -> None:
    async with UnitOfWork(factory) as uow:
        await uow.session.execute(text("DELETE FROM egress_summary_state"))
        await uow.commit()
    async with UnitOfWork(factory) as uow:
        assert await egress_summary(uow).read_watermarks() == (EPOCH, EPOCH)


async def test_read_watermarks_on_a_busy_database_raises_the_named_error(busy: Factory) -> None:
    async with UnitOfWork(busy) as holder:
        await egress_summary(holder).read_watermarks_shared()  # BEGIN IMMEDIATE: holds the lock
        async with UnitOfWork(busy) as uow:
            with pytest.raises(EgressLockTimeout):
                await asyncio.wait_for(egress_summary(uow).read_watermarks(), timeout=10)


async def test_a_busy_database_after_a_skipped_step_0_warns_and_ends_the_pass(
    busy: Factory, caplog: pytest.LogCaptureFixture
) -> None:
    (org,) = await orgs(busy, "busy")
    clock = at(W0)
    await live(busy, clock.now())
    await seed(busy, [add(org, "sbx", W0, allowed=1)])
    async with UnitOfWork(busy) as holder:
        await egress_summary(holder).read_watermarks_shared()
        with caplog.at_level(logging.WARNING, logger=LOGGER):
            result = await asyncio.wait_for(closer(busy, clock).close_once(), timeout=10)

    assert result.moved is False and result.closed_through is None and result.rows == 0
    lines = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert any("not moved" in line and "unknown" in line for line in lines), lines
    await closer(busy, clock).close_once()  # the next pass recovers
    assert len(await rows(busy, org)) == 1

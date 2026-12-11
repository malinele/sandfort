# ruff: noqa: F401, F811  (the fixture imported from test_db is used by name)
"""B5 phase 3: the egress summary closer on SQLite (rows, batches, watermarks, prune, logs)."""

import asyncio
import json
import logging
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import event, insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from sandfort.clock import FrozenClock
from sandfort.db.models.egress_summary import EgressReporterRow
from sandfort.db.repositories.egress_reporters import (
    SqlEgressReporterRepository,
    egress_reporters,
)
from sandfort.db.repositories.egress_summary import (
    BucketAdd,
    BucketMark,
    SqlEgressSummaryRepository,
    egress_summary,
)
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.egress_summary import REPORTER_WARN_COUNT
from sandfort.domain.events import ActorType, AuditEvent
from sandfort.services.audit import AuditRecorder
from sandfort.services.audit_chain import verify_chain
from sandfort.workers.egress_summary import ACTION, EgressSummaryCloser
from test_db import factory, make_org

Factory = async_sessionmaker[AsyncSession]
Span = tuple[datetime, datetime]
HOUR = timedelta(hours=1)
DEADLINE = timedelta(seconds=605)
T0 = datetime(2026, 12, 7, 10, 0, tzinfo=UTC)
W0: Span = (T0, T0 + HOUR)
W1: Span = (T0 + HOUR, T0 + 2 * HOUR)
LOGGER = "sandfort.workers.egress_summary"
DETAIL_KEYS = {
    "window_start", "window_end", "allowed", "denied", "unknown", "dropped", "cap_hits",
    "carried", "carried_from", "lost", "complete",
}


async def orgs(made: Factory, *slugs: str) -> list[str]:
    made_orgs = [make_org(slug) for slug in slugs]
    async with UnitOfWork(made) as uow:
        for org in made_orgs:
            await uow.orgs.add(org)
        await uow.commit()
    return [org.id for org in made_orgs]


def add(org: str, sandbox: str, window: Span, **counts: Any) -> BucketAdd:
    counts.setdefault("instance_id", "live")
    return BucketAdd(sandbox, org, window[0], window[1], **counts)


async def seed(made: Factory, adds: Sequence[BucketAdd], marks: Sequence[BucketMark] = ()) -> None:
    async with UnitOfWork(made) as uow:
        await egress_summary(uow).change_buckets(adds, marks)
        await uow.commit()


async def reporter(made: Factory, instance: str, *, first_seen: datetime, acked_until: datetime,
                   ended: datetime | None = None, loss: Span | None = None) -> None:
    """A reporter row last seen at ``acked_until``; ``loss`` is stored over an empty interval."""
    async with UnitOfWork(made) as uow:
        repo = egress_reporters(uow)
        await repo.lock_or_create(instance, first_seen)
        await repo.update(instance, last_seen_at=acked_until, acked_until=acked_until,
                          ended_at=ended)
        if loss is not None:
            await repo.store_loss(instance, loss[0], loss[1], 0, 1, first_seen)
        await uow.commit()


async def live(made: Factory, now: datetime, instance: str = "live") -> None:
    """A proxy that has been running since before W0 and acknowledged up to ``now``."""
    await reporter(made, instance, first_seen=T0 - HOUR, acked_until=now)


def closer(made: Factory, clock: FrozenClock, *, window_s: int = 3600,
           uow_factory: Callable[[], UnitOfWork] | None = None) -> EgressSummaryCloser:
    return EgressSummaryCloser(uow_factory or (lambda: UnitOfWork(made)), AuditRecorder(clock),
                               clock, window_s=window_s)


async def rows(made: Factory, org: str) -> list[AuditEvent]:
    async with UnitOfWork(made) as uow:
        return list(await uow.audit.list(org, action=ACTION, limit=500))


async def bucket_count(made: Factory, org: str, window: Span) -> int:
    async with UnitOfWork(made) as uow:
        return len(await egress_summary(uow).lock_buckets(org, window, 1000))


def at(window: Span) -> FrozenClock:
    """A clock at the first moment ``window`` may be closed."""
    return FrozenClock(window[1] + DEADLINE)


async def ready(made: Factory, slug: str, *sandboxes: str) -> tuple[str, FrozenClock]:
    """One org with an ``allowed=1`` bucket per sandbox in W0, a live proxy and a closing clock."""
    (org,) = await orgs(made, slug)
    clock = at(W0)
    await live(made, clock.now())
    await seed(made, [add(org, sandbox, W0, allowed=1) for sandbox in sandboxes])
    return org, clock


def fail_lock_buckets(monkeypatch: pytest.MonkeyPatch, fails: Callable[[str, Span], bool]) -> None:
    original = SqlEgressSummaryRepository.lock_buckets

    async def failing(self: SqlEgressSummaryRepository, org_id: str, window: Span,
                      limit: int) -> Any:
        if fails(org_id, window):
            raise RuntimeError("batch failed")
        return await original(self, org_id, window, limit)

    monkeypatch.setattr(SqlEgressSummaryRepository, "lock_buckets", failing)


async def test_one_row_per_bucket_with_the_documented_details_and_nothing_else(
    factory: Factory,
) -> None:
    (org,) = await orgs(factory, "rows")
    clock = at(W0)
    await live(factory, clock.now())
    await seed(factory, [add(org, "sbx_a", W0, allowed=2, denied={"cap_sandbox": 1})])
    await seed(factory, [add(org, "sbx_a", W0, allowed=3, dropped=1, denied={"port": 2})])

    await closer(factory, clock).close_once()
    await closer(factory, clock).close_once()

    (row,) = await rows(factory, org)
    assert (row.actor_type, row.actor_id, row.target_type, row.target_id) == (
        ActorType.SYSTEM, None, "sandbox", "sbx_a")
    assert set(row.details) == DETAIL_KEYS
    assert row.details["allowed"] == 5 and row.details["dropped"] == 1
    assert row.details["denied"] == {"cap_sandbox": 1, "port": 2} and row.details["cap_hits"] == 1
    assert row.details["complete"] is True and row.details["carried_from"] is None
    assert row.details["window_end"] == W0[1].isoformat()
    assert "live" not in json.dumps(row.details)
    assert await bucket_count(factory, org, W0) == 0


async def test_rows_for_lost_only_and_allowed_only_buckets_and_none_for_an_empty_one(
    factory: Factory,
) -> None:
    (org,) = await orgs(factory, "kinds")
    clock = at(W0)
    await live(factory, clock.now())  # heartbeats only move the reporter row
    await seed(factory, [add(org, "sbx_lost", W0, lost=4), add(org, "sbx_ok", W0, allowed=1),
                         add(org, "sbx_empty", W0)])  # an entry with zero counts

    await closer(factory, clock).close_once()

    got = {row.target_id: row.details for row in await rows(factory, org)}
    assert set(got) == {"sbx_lost", "sbx_ok"}
    assert got["sbx_lost"]["lost"] == 4 and got["sbx_lost"]["complete"] is False
    assert got["sbx_ok"]["allowed"] == 1 and got["sbx_ok"]["complete"] is True
    assert await bucket_count(factory, org, W0) == 0


async def test_rows_land_in_their_own_orgs_chain_and_both_chains_verify(factory: Factory) -> None:
    first, second = await orgs(factory, "first", "second")
    clock = at(W0)
    await live(factory, clock.now())
    await seed(factory, [add(first, "sbx_1", W0, allowed=1), add(second, "sbx_2", W0, allowed=2),
                         add(first, "sbx_3", W0, allowed=3)])

    await closer(factory, clock).close_once()

    assert {row.target_id for row in await rows(factory, first)} == {"sbx_1", "sbx_3"}
    assert {row.target_id for row in await rows(factory, second)} == {"sbx_2"}
    async with UnitOfWork(factory) as uow:
        for org in (first, second):
            assert list(verify_chain(await uow.audit.list_chained(org))) == []


async def test_at_most_fifty_buckets_are_written_in_one_unit_of_work(
    factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    org, clock = await ready(factory, "batches", *(f"sbx_{n:03d}" for n in range(120)))
    sizes: list[int] = []
    original = SqlEgressSummaryRepository.delete_buckets

    async def counted(self: SqlEgressSummaryRepository, keys: Any) -> int:
        keys = list(keys)
        sizes.append(len(keys))
        return await original(self, keys)

    monkeypatch.setattr(SqlEgressSummaryRepository, "delete_buckets", counted)
    await closer(factory, clock).close_once()

    assert max(sizes) <= 50 and sum(sizes) == 120
    assert len(await rows(factory, org)) == 120


async def test_a_failed_commit_keeps_the_buckets_and_the_next_pass_writes_each_row_once(
    factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    org, clock = await ready(factory, "flaky", "sbx_a", "sbx_b")
    left = [1]
    original = SqlEgressSummaryRepository.delete_buckets

    async def marked(self: SqlEgressSummaryRepository, keys: Any) -> int:
        self._session.info["closing"] = True
        return await original(self, keys)

    class FlakyCommit(UnitOfWork):
        async def commit(self) -> None:
            if self.session.info.get("closing") and left[0] > 0:
                left[0] -= 1
                raise RuntimeError("commit failed")
            await super().commit()

    monkeypatch.setattr(SqlEgressSummaryRepository, "delete_buckets", marked)
    flaky = closer(factory, clock, uow_factory=lambda: FlakyCommit(factory))
    await flaky.close_once()
    assert await rows(factory, org) == [] and await bucket_count(factory, org, W0) == 2

    await flaky.close_once()
    await flaky.close_once()
    assert sorted(row.target_id or "" for row in await rows(factory, org)) == ["sbx_a", "sbx_b"]


async def test_a_failing_batch_stops_neither_another_org_nor_a_later_window(
    factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    bad, good = await orgs(factory, "bad", "good")
    clock = at(W1)
    await live(factory, clock.now())
    await seed(factory, [add(bad, "sbx_b0", W0, allowed=1), add(good, "sbx_g0", W0, allowed=1),
                         add(bad, "sbx_b1", W1, allowed=1), add(good, "sbx_g1", W1, allowed=1)])
    fail_lock_buckets(monkeypatch, lambda org_id, window: org_id == bad and window == W0)
    await closer(factory, clock).close_once()

    assert {row.target_id for row in await rows(factory, good)} == {"sbx_g0", "sbx_g1"}
    assert {row.target_id for row in await rows(factory, bad)} == {"sbx_b1"}
    monkeypatch.undo()
    assert await bucket_count(factory, bad, W0) == 1


async def test_reporters_are_read_by_id_and_the_floor_is_asked_once_per_window_and_instance(
    factory: Factory,
) -> None:
    first, second = await orgs(factory, "floor-a", "floor-b")
    clock = at(W0)
    await live(factory, clock.now(), "old")
    await reporter(factory, "new", first_seen=W0[0] + timedelta(minutes=5),
                   acked_until=clock.now())
    adds = [add(org, f"sbx_{org[-6:]}_{n}", W0, allowed=1, instance_id=instance)
            for org in (first, second) for n in range(3) for instance in ("old", "new")]
    await seed(factory, adds)
    statements: list[str] = []

    def capture(_conn: Any, _cursor: Any, statement: str, *_rest: Any) -> None:
        statements.append(" ".join(statement.split()))

    engine = factory.kw["bind"].sync_engine
    event.listen(engine, "before_cursor_execute", capture)
    try:
        await closer(factory, clock).close_once()
    finally:
        event.remove(engine, "before_cursor_execute", capture)

    reads = [s for s in statements if s.startswith("SELECT") and "FROM egress_reporters" in s]
    floors = [s for s in reads if "min(egress_reporters.acked_until)" in s]
    assert len(floors) == 1
    for statement in reads:
        if "ended_at IS NULL" in statement:
            assert "min(" in statement, statement
    assert len(await rows(factory, first)) == 3 and len(await rows(factory, second)) == 3


async def test_the_per_instance_line_names_the_window_and_the_rows_written(
    factory: Factory, caplog: pytest.LogCaptureFixture
) -> None:
    (org,) = await orgs(factory, "logline")
    clock = at(W0)
    await live(factory, clock.now(), "inst-one")
    await seed(factory, [add(org, f"sbx_{n}", W0, allowed=1, instance_id="inst-one")
                         for n in range(3)])

    with caplog.at_level(logging.INFO, logger=LOGGER):
        await closer(factory, clock).close_once()

    lines = [r.getMessage() for r in caplog.records if "inst-one" in r.getMessage()]
    assert len(lines) == 1
    assert W0[0].isoformat() in lines[0] and "rows=3" in lines[0]


async def test_reporters_older_than_seven_days_go_none_by_count_and_the_warning_is_above_4096(
    factory: Factory, caplog: pytest.LogCaptureFixture
) -> None:
    week, second = timedelta(days=7), timedelta(seconds=1)

    def row(name: str, last_seen: datetime = T0 - week + second) -> dict[str, Any]:
        return {"instance_id": name, "last_seq": 1, "acked_until": T0, "first_seen_at": T0,
                "last_seen_at": last_seen}

    async def pass_after(*made: dict[str, Any]) -> tuple[int, int, bool]:
        async with UnitOfWork(factory) as uow:
            await uow.session.execute(insert(EgressReporterRow), list(made))
            await uow.commit()
        caplog.clear()
        with caplog.at_level(logging.WARNING, logger=LOGGER):
            result = await closer(factory, FrozenClock(T0)).close_once()
        warned = any("reporter rows" in r.getMessage() for r in caplog.records)
        return result.pruned, result.reporters, warned

    stale = row("stale", T0 - week - second)
    assert await pass_after(*(row(f"r{n:05d}") for n in range(REPORTER_WARN_COUNT)), stale) == (
        1, REPORTER_WARN_COUNT, False)
    assert await pass_after(row("one-more", T0)) == (0, REPORTER_WARN_COUNT + 1, True)


@pytest.mark.parametrize("method", ["lock_buckets", "clear_losses", "prune"])
async def test_a_cancel_inside_a_batch_or_steps_2_and_3_leaves_close_once(
    factory: Factory, monkeypatch: pytest.MonkeyPatch, method: str
) -> None:
    _org, clock = await ready(factory, "cancel", "sbx")
    owner = SqlEgressSummaryRepository if method == "lock_buckets" else SqlEgressReporterRepository
    monkeypatch.setattr(owner, method, AsyncMock(side_effect=asyncio.CancelledError))
    with pytest.raises(asyncio.CancelledError):
        await closer(factory, clock).close_once()


async def test_a_delete_that_misses_locked_buckets_fails_the_batch_before_its_commit(
    factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    org, clock = await ready(factory, "delete", "sbx_a", "sbx_b")
    calls = [0]

    async def deletes_nothing(self: SqlEgressSummaryRepository, keys: Any) -> int:
        calls[0] += 1
        if calls[0] > 2:  # without the check the group comes back: stop it here, not hang
            raise RuntimeError("listed again")
        return 0

    monkeypatch.setattr(SqlEgressSummaryRepository, "delete_buckets", deletes_nothing)
    result = await closer(factory, clock).close_once()

    assert (result.rows, len(result.failed), calls[0], await rows(factory, org)) == (0, 1, 1, [])


async def test_a_skipped_step_0_warns_and_steps_1_to_3_run_with_the_stored_values(
    factory: Factory, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    (org,) = await orgs(factory, "skipped")
    clock = at(W0)
    await live(factory, clock.now())
    await closer(factory, clock).close_once()  # stores closed_through = W0 end
    await seed(factory, [add(org, "sbx_a", W0, allowed=1)])
    await reporter(factory, "old", first_seen=T0 - HOUR, acked_until=T0 - HOUR,
                   loss=(T0 - 2 * HOUR, T0 - HOUR))

    async def busy(self: SqlEgressSummaryRepository, closed_value: datetime,
                   lock_timeout_s: float) -> bool:
        return False

    monkeypatch.setattr(SqlEgressSummaryRepository, "advance_watermarks", busy)
    clock.advance(HOUR)
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        result = await closer(factory, clock).close_once()

    assert result.moved is False
    warnings = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert any("not moved" in line and "3600" in line for line in warnings), warnings
    assert len(await rows(factory, org)) == 1 and result.cleared == 1


async def test_the_lag_warning_names_the_org_of_the_oldest_bucket(
    factory: Factory, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    stuck, fine = await orgs(factory, "stuck", "fine")
    clock = at(W1)
    await live(factory, clock.now() + 4 * HOUR)
    await seed(factory, [add(stuck, "sbx_s", W0, allowed=1), add(fine, "sbx_f", W1, allowed=1)])
    fail_lock_buckets(monkeypatch, lambda org_id, _window: org_id == stuck)
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        await closer(factory, clock).close_once()  # written_through two windows behind: no line
    assert not [r for r in caplog.records if "lags" in r.getMessage()]
    assert {row.target_id for row in await rows(factory, fine)} == {"sbx_f"}

    clock.advance(HOUR)
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        await closer(factory, clock).close_once()
    lags = [r.getMessage() for r in caplog.records if "lags" in r.getMessage()]
    assert lags and stuck in lags[-1]

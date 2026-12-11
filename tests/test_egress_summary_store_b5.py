"""B5 phase 2b: egress summary buckets, marks, watermarks and the state row on SQLite."""

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from alembic import command
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

import sandfort.db.engine as engine_module
from sandfort.config import Settings
from sandfort.db.base import Base
from sandfort.db.engine import create_engine, create_session_factory
from sandfort.db.models.egress_summary import EgressSummaryStateRow
from sandfort.db.repositories.egress_reporters import egress_reporters
from sandfort.db.repositories.egress_summary import (
    BucketAdd,
    BucketKey,
    BucketMark,
    egress_summary,
)
from sandfort.db.repositories.egress_watermarks import EPOCH, EgressLockTimeout
from sandfort.db.unit_of_work import UnitOfWork
from test_db import alembic_config, make_org

Factory = async_sessionmaker[AsyncSession]
MAX = 2**53 - 1
HOUR = timedelta(hours=1)
T0 = datetime(2026, 12, 7, 10, 0, tzinfo=UTC)
W0, W1, W2 = (T0, T0 + HOUR), (T0 + HOUR, T0 + 2 * HOUR), (T0 + 2 * HOUR, T0 + 3 * HOUR)
SHORT_BUSY_MS = 200


async def _factory_at(path: Path, *, migrate: bool = True) -> tuple[Factory, str]:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{path}"
    if migrate:
        command.upgrade(alembic_config(path), "head")
    engine = create_engine(Settings(database_url=url))
    if not migrate:
        import sandfort.db.models  # noqa: F401

        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
    made = create_session_factory(engine)
    org = make_org("egress")
    async with UnitOfWork(made) as uow:
        await uow.orgs.add(org)
        await uow.commit()
    return made, org.id


@pytest.fixture
async def world(tmp_path: Path) -> AsyncIterator[tuple[Factory, str]]:
    made, org_id = await _factory_at(tmp_path / "b5.db")
    yield made, org_id
    await made.kw["bind"].dispose()


def add(org: str, sandbox: str, window: tuple[datetime, datetime], **counts: object) -> BucketAdd:
    return BucketAdd(sandbox, org, window[0], window[1], **counts)  # type: ignore[arg-type]


async def change(made: Factory, adds: list[BucketAdd], marks: Sequence[BucketMark] = ()) -> None:
    async with UnitOfWork(made) as uow:
        await egress_summary(uow).change_buckets(adds, marks)
        await uow.commit()


async def buckets(made: Factory, org: str, window: tuple[datetime, datetime]) -> dict[str, object]:
    async with UnitOfWork(made) as uow:
        rows = await egress_summary(uow).lock_buckets(org, window, 100)
    return {row.sandbox_id: row for row in rows}


# --- adds -------------------------------------------------------------------------------


async def test_adds_create_then_sum_counts_classes_and_instances(
    world: tuple[Factory, str],
) -> None:
    made, org = world
    await change(made, [add(org, "sbx_a", W0, allowed=2, denied={"not_allowed": 1},
                            instance_id="i1")])
    await change(made, [add(org, "sbx_a", W0, allowed=3, dropped=1, unknown=4, lost=5,
                            denied={"not_allowed": 2, "cap_sandbox": 1}, instance_id="i1")])

    row = (await buckets(made, org, W0))["sbx_a"]
    assert (row.allowed, row.dropped, row.unknown, row.lost, row.carried) == (5, 1, 4, 5, 0)
    assert dict(row.denied) == {"not_allowed": 3, "cap_sandbox": 1}
    assert list(row.instances) == ["i1"] and row.lossy is False and row.carried_from is None


async def test_every_count_saturates_and_never_raises(world: tuple[Factory, str]) -> None:
    made, org = world
    await change(made, [add(org, "sbx_s", W0, allowed=MAX - 1, carried=MAX,
                            denied={"not_allowed": MAX})])
    await change(made, [add(org, "sbx_s", W0, allowed=5, carried=2**70, lost=2**63,
                            denied={"not_allowed": 2**64})])

    row = (await buckets(made, org, W0))["sbx_s"]
    assert (row.allowed, row.carried, row.lost) == (MAX, MAX, MAX)
    assert dict(row.denied) == {"not_allowed": MAX}


async def test_a_ninth_instance_sets_lossy_instead_of_growing_the_list(
    world: tuple[Factory, str],
) -> None:
    made, org = world
    await change(made, [add(org, "sbx_i", W0, instance_id=f"i{n}") for n in range(8)])
    await change(made, [add(org, "sbx_i", W0, instance_id="i0")])
    assert (await buckets(made, org, W0))["sbx_i"].lossy is False

    await change(made, [add(org, "sbx_i", W0, instance_id="i8")])

    row = (await buckets(made, org, W0))["sbx_i"]
    assert row.lossy is True
    assert list(row.instances) == [f"i{n}" for n in range(8)]


async def test_two_window_ends_never_share_one_row(world: tuple[Factory, str]) -> None:
    made, org = world
    await change(made, [add(org, "sbx_w", (T0, T0 + HOUR), allowed=1),
                        add(org, "sbx_w", (T0, T0 + timedelta(minutes=15)), allowed=2)])

    assert (await buckets(made, org, (T0, T0 + HOUR)))["sbx_w"].allowed == 1
    assert (await buckets(made, org, (T0, T0 + timedelta(minutes=15))))["sbx_w"].allowed == 2


async def test_carried_adds_keep_the_earliest_carried_from_and_set_lossy(
    world: tuple[Factory, str],
) -> None:
    made, org = world
    await change(made, [add(org, "sbx_c", W2, carried=3, carried_from=W1[0], lossy=True)])
    await change(made, [add(org, "sbx_c", W2, carried=1, carried_from=W0[0], lossy=True)])
    await change(made, [add(org, "sbx_c", W2, carried=1, carried_from=W1[0])])

    row = (await buckets(made, org, W2))["sbx_c"]
    assert (row.carried, row.carried_from, row.lossy) == (5, W0[0], True)


# --- marks ------------------------------------------------------------------------------


async def test_a_mark_names_only_this_sandboxes_buckets_ending_after_the_origin(
    world: tuple[Factory, str],
) -> None:
    made, org = world
    await change(made, [add(org, "sbx_m", w, allowed=1) for w in (W0, W1, W2)]
                 + [add(org, "sbx_other", W1, allowed=1)])

    # The same call adds to the bucket ending at the origin and to the other sandbox: both are
    # locked as add targets, and the mark must still leave them alone.
    await change(made, [add(org, "sbx_m", W0, allowed=1), add(org, "sbx_other", W1, allowed=1)],
                 [BucketMark("sbx_m", origin=W0[1], origin_window_start=W1[0])])

    assert (await buckets(made, org, W0))["sbx_m"].lossy is False
    assert (await buckets(made, org, W0))["sbx_m"].carried_from is None
    for window in (W1, W2):
        row = (await buckets(made, org, window))["sbx_m"]
        assert (row.lossy, row.carried_from) == (True, W1[0])
    other = (await buckets(made, org, W1))["sbx_other"]
    assert (other.lossy, other.carried_from) == (False, None)


async def test_a_mark_never_raises_carried_from(world: tuple[Factory, str]) -> None:
    made, org = world
    await change(made, [add(org, "sbx_r", W2, carried=1, carried_from=W0[0])])

    await change(made, [], [BucketMark("sbx_r", origin=W1[0], origin_window_start=W1[0])])

    assert (await buckets(made, org, W2))["sbx_r"].carried_from == W0[0]


async def test_adds_and_marks_apply_in_one_call(world: tuple[Factory, str]) -> None:
    made, org = world
    await change(made, [add(org, "sbx_t", W0, allowed=1)])

    await change(made, [add(org, "sbx_t", W1, lost=2, instance_id="i9")],
                 [BucketMark("sbx_t", origin=W0[0], origin_window_start=W0[0])])

    first, second = (await buckets(made, org, W0))["sbx_t"], (await buckets(made, org, W1))["sbx_t"]
    assert (first.lossy, first.carried_from) == (True, W0[0])
    assert (second.lost, second.lossy, list(second.instances)) == (2, True, ["i9"])


# --- closer reads -----------------------------------------------------------------------


async def test_closed_windows_lock_order_delete_and_oldest(world: tuple[Factory, str]) -> None:
    made, org = world
    ids = ["sbx_c", "sbx_a", "sbx_b"]
    await change(made, [add(org, s, W1, allowed=1) for s in ids] + [add(org, "sbx_z", W0)])
    async with UnitOfWork(made) as uow:
        repo = egress_summary(uow)
        oldest = await repo.oldest_bucket()
        closed = await repo.closed_windows(W1[1], 10)
        early = await repo.closed_windows(W1[0], 10)
        locked = await repo.lock_buckets(org, W1, 2)
        deleted = await repo.delete_buckets([BucketKey(r.sandbox_id, *W1) for r in locked])
        await uow.commit()

    assert oldest is not None and (oldest.org_id, oldest.window_start) == (org, W0[0])
    assert [(c.org_id, c.window_start, c.window_end) for c in closed] == [(org, *W0), (org, *W1)]
    assert [(c.window_start, c.window_end) for c in early] == [W0]
    assert [r.sandbox_id for r in locked] == ["sbx_a", "sbx_b"] and deleted == 2
    assert list(await buckets(made, org, W1)) == ["sbx_c"]


# --- watermarks and the state row -------------------------------------------------------


async def watermarks(made: Factory) -> tuple[datetime, datetime]:
    async with UnitOfWork(made) as uow:
        return await egress_summary(uow).read_watermarks_shared()


async def advance(made: Factory, closed: datetime) -> bool:
    async with UnitOfWork(made) as uow:
        moved = await egress_summary(uow).advance_watermarks(closed, 5)
        await uow.commit()
        return moved


async def test_the_migrated_state_starts_at_the_epoch(world: tuple[Factory, str]) -> None:
    assert await watermarks(world[0]) == (EPOCH, EPOCH)


async def test_a_database_without_the_seed_gets_exactly_one_state_row(tmp_path: Path) -> None:
    made, _ = await _factory_at(tmp_path / "create-all.db", migrate=False)
    try:
        assert await watermarks(made) == (EPOCH, EPOCH)
        assert await watermarks(made) == (EPOCH, EPOCH)
        assert await advance(made, W0[1])
        async with made() as session:
            assert (await session.execute(select(func.count(EgressSummaryStateRow.id)))
                    ).scalar_one() == 1
    finally:
        await made.kw["bind"].dispose()


async def test_watermarks_never_move_back(world: tuple[Factory, str]) -> None:
    made = world[0]
    assert await advance(made, W1[1])
    assert await advance(made, W0[1])
    assert await watermarks(made) == (W1[1], W1[1])


async def test_written_through_stops_at_the_smallest_bucket_start(
    world: tuple[Factory, str],
) -> None:
    made, org = world
    await change(made, [add(org, "sbx_k", W1, allowed=1), add(org, "sbx_l", W2, allowed=1)])

    assert await advance(made, W2[1])
    assert await watermarks(made) == (W2[1], W1[0])

    async with UnitOfWork(made) as uow:
        await egress_summary(uow).delete_buckets([BucketKey("sbx_k", *W1)])
        await uow.commit()
    assert await advance(made, W2[1])
    assert await watermarks(made) == (W2[1], W2[0])

    async with UnitOfWork(made) as uow:
        await egress_summary(uow).delete_buckets([BucketKey("sbx_l", *W2)])
        await uow.commit()
    assert await advance(made, W2[1])
    assert await watermarks(made) == (W2[1], W2[1])


async def test_written_through_does_not_move_back_for_an_older_bucket(
    world: tuple[Factory, str],
) -> None:
    made, org = world
    assert await advance(made, W1[1])
    await change(made, [add(org, "sbx_late", W0, carried=1)])

    assert await advance(made, W1[1])

    assert await watermarks(made) == (W1[1], W1[1])


@pytest.fixture
async def busy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Factory]:
    """A database whose writers give up after ``SHORT_BUSY_MS`` instead of 5 s."""
    pragmas = tuple(p for p in engine_module.SQLITE_PRAGMAS if "busy_timeout" not in p)
    monkeypatch.setattr(
        engine_module, "SQLITE_PRAGMAS", (*pragmas, f"PRAGMA busy_timeout={SHORT_BUSY_MS}")
    )
    made, _ = await _factory_at(tmp_path / "busy.db")
    yield made
    await made.kw["bind"].dispose()


async def test_advance_returns_false_on_a_busy_database_and_keeps_both_values(
    busy: Factory,
) -> None:
    async with UnitOfWork(busy) as holder:
        await egress_summary(holder).read_watermarks_shared()
        assert await asyncio.wait_for(advance(busy, W1[1]), timeout=10) is False
    assert await watermarks(busy) == (EPOCH, EPOCH)


REPORT_CALLS: dict[str, Callable[[UnitOfWork], Awaitable[object]]] = {
    "lock_or_create": lambda uow: egress_reporters(uow).lock_or_create("busy", T0),
    "lock_existing": lambda uow: egress_reporters(uow).lock_existing("busy"),
    "read_watermarks_shared": lambda uow: egress_summary(uow).read_watermarks_shared(),
    "change_buckets": lambda uow: egress_summary(uow).change_buckets(
        [add("org_busy", "sbx_busy", W0, allowed=1)], ()
    ),
}


@pytest.mark.parametrize("call", list(REPORT_CALLS))
async def test_a_busy_database_ends_a_report_call_with_the_named_error(
    busy: Factory, call: str
) -> None:
    async with UnitOfWork(busy) as holder:
        await egress_summary(holder).read_watermarks_shared()
        async with UnitOfWork(busy) as uow:
            with pytest.raises(EgressLockTimeout):
                await asyncio.wait_for(REPORT_CALLS[call](uow), timeout=10)


async def test_database_now_and_lock_timeout_on_sqlite(world: tuple[Factory, str]) -> None:
    async with UnitOfWork(world[0]) as uow:
        repo = egress_summary(uow)
        await repo.set_lock_timeout(2)
        assert await repo.database_now(T0) == T0

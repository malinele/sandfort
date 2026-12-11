# ruff: noqa: F401, F811  (the fixtures imported from test_db and test_postgres are used by name)
"""B210: a reporter keeps a bounded list of merged loss intervals, not one widened pair.

Two losses an hour apart must leave the window between them complete. Overlapping or touching
intervals merge, more than ``BOUND`` disjoint intervals collapse by merging the two closest (the
covered time only grows), and ``clear_losses`` drops each interval that ends strictly before
``written_through`` and keeps the others.
"""

import asyncio
import random
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from sandfort.db.repositories.egress_reporters import Reporter, egress_reporters
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain import loss_intervals as li
from test_db import factory
from test_egress_summary_store_pg_b5 import wait_for_waiter
from test_egress_summary_worker_b5 import HOUR, T0, W0, W1, add, at, closer, live, orgs, rows, seed
from test_postgres import client, database_url, postgres_url
from test_postgres import factory as pg

Factory = async_sessionmaker[AsyncSession]
Pair = tuple[datetime, datetime]
MINUTE = timedelta(minutes=1)
SECOND = timedelta(seconds=1)
PG_WAIT_S = 30
PG_FREE_S = 5.0
W2 = (T0 + 2 * HOUR, T0 + 3 * HOUR)
LONG_AGO = T0 - 24 * HOUR
BOUND = 8  # the requirement of B210: at most 8 intervals per reporter


async def _reporter(made: Factory, instance: str, *losses: Pair,
                    written: datetime = LONG_AGO) -> None:
    async with UnitOfWork(made) as uow:
        repo = egress_reporters(uow)
        await repo.lock_or_create(instance, T0 - HOUR)
        await repo.update(instance, last_seen_at=T0 + 5 * HOUR, acked_until=T0 + 5 * HOUR)
        for since, until in losses:
            assert await repo.store_loss(instance, since, until, 0, 1, written) is True
        await uow.commit()


async def _get(made: Factory, instance: str) -> Reporter:
    async with UnitOfWork(made) as uow:
        return (await egress_reporters(uow).get_many([instance]))[instance]


def _covered(outer: tuple[Pair, ...], inner: Pair) -> bool:
    return any(since <= inner[0] and inner[1] <= until for since, until in outer)


# --- (a) the window between two losses stays complete ------------------------------------


async def test_a_window_between_two_losses_an_hour_apart_stays_complete(factory: Factory) -> None:
    (org,) = await orgs(factory, "gaps")
    clock = at(W2)
    await live(factory, clock.now())
    first = (T0 - 30 * MINUTE, T0 + 10 * MINUTE)  # starts in the window before W0
    second = (W2[0] + 10 * MINUTE, W2[0] + 20 * MINUTE)  # inside W2
    await _reporter(factory, "r", first, second)
    await seed(factory, [add(org, "sbx", w, allowed=1, instance_id="r") for w in (W0, W1, W2)])

    await closer(factory, clock).close_once()

    got = {row.details["window_start"]: row.details for row in await rows(factory, org)}
    outcome = {start: (d["complete"], d["carried_from"]) for start, d in got.items()}
    assert outcome == {
        W0[0].isoformat(): (False, (T0 - HOUR).isoformat()),
        W1[0].isoformat(): (True, None),
        W2[0].isoformat(): (False, None),
    }


# --- (b) overlapping or touching intervals merge, disjoint ones stay apart ----------------


async def test_overlapping_intervals_merge_into_one(factory: Factory) -> None:
    await _reporter(factory, "o", (T0, T0 + 10 * MINUTE), (T0 + 5 * MINUTE, T0 + 30 * MINUTE))
    assert (await _get(factory, "o")).loss_intervals == ((T0, T0 + 30 * MINUTE),)


async def test_touching_intervals_merge_into_one(factory: Factory) -> None:
    await _reporter(factory, "t", (T0 + 10 * MINUTE, T0 + 20 * MINUTE), (T0, T0 + 10 * MINUTE))
    assert (await _get(factory, "t")).loss_intervals == ((T0, T0 + 20 * MINUTE),)


async def test_disjoint_intervals_are_kept_apart_and_sorted(factory: Factory) -> None:
    late, early = (T0 + HOUR, T0 + HOUR + MINUTE), (T0, T0 + MINUTE)
    await _reporter(factory, "d", late, early)
    assert (await _get(factory, "d")).loss_intervals == (early, late)


async def test_an_interval_inside_another_changes_nothing(factory: Factory) -> None:
    await _reporter(factory, "i", (T0, T0 + HOUR), (T0 + MINUTE, T0 + 2 * MINUTE))
    assert (await _get(factory, "i")).loss_intervals == ((T0, T0 + HOUR),)


async def test_a_new_reporter_has_no_interval(factory: Factory) -> None:
    await _reporter(factory, "n")
    assert (await _get(factory, "n")).loss_intervals == ()


# --- (c) the bound -----------------------------------------------------------------------


def _disjoint(count: int, closest: int) -> list[Pair]:
    """``count`` one-minute intervals 10 minutes apart, 2 minutes after index ``closest``."""
    out: list[Pair] = []
    start = T0
    for index in range(count):
        out.append((start, start + MINUTE))
        start += MINUTE + (2 * MINUTE if index == closest else 10 * MINUTE)
    return out


async def test_eight_disjoint_intervals_are_all_kept(factory: Factory) -> None:
    given = _disjoint(BOUND, closest=3)
    await _reporter(factory, "eight", *given)
    assert (await _get(factory, "eight")).loss_intervals == tuple(given)


async def test_one_interval_past_the_bound_merges_the_two_closest(factory: Factory) -> None:
    given = _disjoint(BOUND + 1, closest=4)
    await _reporter(factory, "nine", *reversed(given))

    stored = (await _get(factory, "nine")).loss_intervals

    joined = (given[4][0], given[5][1])
    assert stored == (*given[:4], joined, *given[6:])
    assert all(_covered(stored, pair) for pair in given)  # the covered time only grows


async def test_many_losses_never_exceed_the_bound_and_never_uncover_a_loss(
    factory: Factory,
) -> None:
    chooser = random.Random(210)
    given: list[Pair] = []
    for _ in range(40):
        since = T0 + timedelta(seconds=chooser.randrange(0, 6 * 3600))
        given.append((since, since + timedelta(seconds=chooser.randrange(0, 600))))
    await _reporter(factory, "many", *given)

    stored = (await _get(factory, "many")).loss_intervals

    assert 1 <= len(stored) <= BOUND
    assert all(a[1] < b[0] for a, b in zip(stored, stored[1:], strict=False))  # sorted, apart
    assert all(_covered(stored, pair) for pair in given)


async def test_store_loss_drops_only_the_intervals_behind_written_through(
    factory: Factory,
) -> None:
    old, kept = (T0 - 2 * HOUR, T0 - HOUR), (T0 + HOUR, T0 + 2 * HOUR)
    new = (T0 + 3 * HOUR, T0 + 4 * HOUR)
    await _reporter(factory, "w", old, kept)

    async with UnitOfWork(factory) as uow:
        await egress_reporters(uow).store_loss("w", *new, 0, 1, T0)
        await uow.commit()

    assert (await _get(factory, "w")).loss_intervals == (kept, new)


async def test_store_loss_answers_false_for_an_unknown_reporter(factory: Factory) -> None:
    async with UnitOfWork(factory) as uow:
        assert await egress_reporters(uow).store_loss("ghost", T0, T0, 0, 1, T0) is False


# --- (d) clear_losses works per interval ----------------------------------------------------


async def test_clear_losses_drops_each_interval_behind_written_through_and_keeps_the_rest(
    factory: Factory,
) -> None:
    written = T0 + HOUR + 10 * MINUTE
    before = (T0, T0 + 10 * MINUTE)
    equal = (T0 + HOUR, written)
    after = (T0 + 2 * HOUR, T0 + 2 * HOUR + MINUTE)
    await _reporter(factory, "mixed", before, equal, after)
    await _reporter(factory, "all-old", before)
    await _reporter(factory, "all-new", after)
    await _reporter(factory, "none")

    async with UnitOfWork(factory) as uow:
        cleared = await egress_reporters(uow).clear_losses(written)
        await uow.commit()

    assert cleared == 2  # the rows that lost at least one interval
    assert (await _get(factory, "mixed")).loss_intervals == (equal, after)
    assert (await _get(factory, "all-old")).loss_intervals == ()
    assert (await _get(factory, "all-new")).loss_intervals == (after,)
    assert (await _get(factory, "none")).loss_intervals == ()


# --- the pure merge and bound (sandfort.domain.loss_intervals) ----------------------------


def test_the_bound_is_eight() -> None:
    assert li.MAX_LOSS_INTERVALS == BOUND


def test_a_tie_between_gaps_merges_the_earlier_pair() -> None:
    a, b = (T0, T0 + MINUTE), (T0 + 2 * MINUTE, T0 + 3 * MINUTE)
    c = (T0 + 4 * MINUTE, T0 + 5 * MINUTE)
    got = li.bounded([li.LossInterval(*p) for p in (a, b, c)], limit=2)
    assert got == ((a[0], b[1]), c)


def test_a_merge_keeps_the_later_end_of_a_contained_interval() -> None:
    inner = li.LossInterval(T0 + MINUTE, T0 + 2 * MINUTE)
    assert li.merged([li.LossInterval(T0, T0 + HOUR), inner]) == ((T0, T0 + HOUR),)


def test_a_bound_below_one_is_refused() -> None:
    with pytest.raises(ValueError):
        li.bounded([], limit=0)


def test_a_reversed_pair_is_turned_around() -> None:
    assert li.interval(T0 + MINUTE, T0) == (T0, T0 + MINUTE)


def test_touching_matches_rule_c_at_both_edges() -> None:
    start, end = W1
    stored = (
        li.LossInterval(start - HOUR, start - timedelta(seconds=1)),  # ends before: no
        li.LossInterval(start - MINUTE, start),  # ends at the start: yes
        li.LossInterval(start + MINUTE, start + 2 * MINUTE),  # inside: yes
        li.LossInterval(end, end + MINUTE),  # starts at the end: no
    )
    assert li.touching(stored, start, end) == [start - MINUTE, start + MINUTE]


def test_json_round_trip_is_utc_and_sorted() -> None:
    later = li.LossInterval(T0 + HOUR, T0 + 2 * HOUR)
    earlier = li.LossInterval(T0, T0 + MINUTE)
    raw = li.to_json([later, earlier])
    assert raw[0] == [(T0 + HOUR).isoformat(), (T0 + 2 * HOUR).isoformat()]
    assert li.from_json(raw) == (earlier, later)
    assert li.from_json(None) == () and li.from_json([]) == ()


@pytest.mark.parametrize("raw", ["[]", [["x"]], [[1, 2]], {"a": 1}, [["2026-12-07", "nope"]]])
def test_a_malformed_stored_value_raises(raw: object) -> None:
    with pytest.raises(ValueError):
        li.from_json(raw)


# --- a corrupt stored list is a covering read (B251) ----------------------------------


async def test_a_malformed_stored_list_is_read_as_a_loss_over_every_window(
    factory: Factory,
) -> None:
    # B251 replaced the B210 InternalError: a stored list that does not parse is a covering read,
    # so every window that names the reporter closes incomplete instead of the pass failing.
    await _reporter(factory, "bad", (T0, T0 + MINUTE))
    async with factory() as session:
        await session.execute(
            text("UPDATE egress_reporters SET loss_intervals = :v WHERE instance_id = 'bad'"),
            {"v": '[["x"]]'},
        )
        await session.commit()

    async with UnitOfWork(factory) as uow:
        repo = egress_reporters(uow)
        locked = await repo.lock_existing("bad")
        many = await repo.get_many(["bad"])
    assert locked is not None
    assert locked.loss_intervals == li.UNREADABLE
    assert locked.loss_unreadable
    assert many["bad"].loss_intervals == li.UNREADABLE

    async with UnitOfWork(factory) as uow:
        repo = egress_reporters(uow)
        assert await repo.store_loss("bad", T0, T0, 0, 1, LONG_AGO) is True
        assert await repo.clear_losses(T0) == 0
        await uow.commit()
    async with factory() as session:
        query = text("SELECT loss_intervals FROM egress_reporters WHERE instance_id = 'bad'")
        stored = (await session.execute(query)).scalar_one()
    assert str(stored).replace(" ", "") == '[["x"]]'  # never repaired, so coverage never shrinks


# --- Postgres: the locked read-modify-write of store_loss and clear_losses ----------------


async def _pg_reporter(made: Factory, instance: str, *losses: Pair) -> None:
    await _reporter(made, instance, *losses)


async def _pg_clear(made: Factory, written: datetime) -> int:
    async with UnitOfWork(made) as uow:
        cleared = await egress_reporters(uow).clear_losses(written)
        await uow.commit()
    return cleared


@pytest.mark.docker
async def test_pg_store_loss_merges_and_clear_losses_drops_only_stale_intervals(
    pg: Factory,
) -> None:
    await _pg_clear(pg, T0 + 100 * HOUR)  # the module database: start from empty lists
    stale, current = (T0, T0 + MINUTE), (T0 + 2 * HOUR, T0 + 2 * HOUR + MINUTE)
    overlap = (T0 + 2 * HOUR + 30 * SECOND, T0 + 2 * HOUR + 5 * MINUTE)
    await _pg_reporter(pg, "pg-a", stale, current, overlap)
    await _pg_reporter(pg, "pg-b", current)

    assert (await _get(pg, "pg-a")).loss_intervals == (stale, (current[0], overlap[1]))
    assert await _pg_clear(pg, T0 + HOUR) == 1
    assert (await _get(pg, "pg-a")).loss_intervals == ((current[0], overlap[1]),)
    assert (await _get(pg, "pg-b")).loss_intervals == (current,)


@pytest.mark.docker
async def test_pg_concurrent_store_loss_calls_keep_every_interval(pg: Factory) -> None:
    given = _disjoint(5, closest=0)
    await _pg_reporter(pg, "pg-many")

    async def store(pair: Pair) -> None:
        async with UnitOfWork(pg) as uow:
            assert await egress_reporters(uow).store_loss("pg-many", *pair, 0, 1, LONG_AGO)
            await asyncio.sleep(0.05)  # hold the row lock while the others queue
            await uow.commit()

    await asyncio.wait_for(asyncio.gather(*(store(p) for p in given)), timeout=PG_WAIT_S)
    assert (await _get(pg, "pg-many")).loss_intervals == tuple(given)


@pytest.mark.docker
async def test_pg_clear_losses_behind_a_report_keeps_the_new_interval(
    pg: Factory, database_url: str
) -> None:
    stale, new = (T0, T0 + MINUTE), (T0 + 3 * HOUR, T0 + 3 * HOUR + MINUTE)
    await _pg_reporter(pg, "pg-race", stale)
    async with UnitOfWork(pg) as report:
        repo = egress_reporters(report)
        assert await repo.lock_existing("pg-race") is not None
        await repo.store_loss("pg-race", *new, 0, 1, LONG_AGO)
        task = asyncio.ensure_future(_pg_clear(pg, T0 + HOUR))
        await wait_for_waiter(database_url)
        assert not task.done()
        await report.commit()
    assert await asyncio.wait_for(task, timeout=PG_WAIT_S) >= 1
    assert (await _get(pg, "pg-race")).loss_intervals == (new,)


@pytest.mark.docker
async def test_pg_clear_losses_does_not_wait_on_a_row_with_only_current_intervals(
    pg: Factory,
) -> None:
    current = (T0 + 4 * HOUR, T0 + 4 * HOUR + MINUTE)
    await _pg_reporter(pg, "pg-held", current)
    await _pg_reporter(pg, "pg-stale", (T0, T0 + MINUTE))  # so the closer has a row to change
    async with UnitOfWork(pg) as report:
        assert await egress_reporters(report).lock_existing("pg-held") is not None
        task = asyncio.ensure_future(_pg_clear(pg, T0 + HOUR))
        try:
            done, _ = await asyncio.wait({task}, timeout=PG_FREE_S)
            assert task in done, "clear_losses waited on a row it does not change"
        finally:
            await report.commit()
            await asyncio.wait_for(task, timeout=PG_WAIT_S)
    assert (await _get(pg, "pg-stale")).loss_intervals == ()
    assert (await _get(pg, "pg-held")).loss_intervals == (current,)

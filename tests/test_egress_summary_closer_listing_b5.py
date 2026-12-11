# ruff: noqa: F401, F811  (the fixture imported from test_db is used by name)
"""B217: the closer lists its (org, window) groups once per group, not once per batch."""

from typing import Any

import pytest

from sandfort.db.repositories.egress_summary import SqlEgressSummaryRepository, egress_summary
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.egress_summary import CLOSE_BATCH
from sandfort.workers.egress_summary import ACTION
from test_db import factory
from test_egress_summary_worker_b5 import (
    W0,
    W1,
    Factory,
    add,
    at,
    bucket_count,
    closer,
    fail_lock_buckets,
    live,
    orgs,
    rows,
    seed,
)

BIG = 2 * CLOSE_BATCH + 20  # three batches of at most CLOSE_BATCH buckets (50, 50, 20)
SMALL = 7
LISTING_CAP = 10  # far above groups + 1, so a walk that does not advance fails here, not by hanging


class ListingWalkRunsAway(AssertionError):
    """The closer listed more often than any correct walk of these tests can."""


def count_listings(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """Every call of ``closed_windows``, positional and keyword arguments kept."""
    calls: list[dict[str, Any]] = []
    original = SqlEgressSummaryRepository.closed_windows

    async def counting(self: SqlEgressSummaryRepository, *args: Any, **kwargs: Any) -> Any:
        calls.append({"args": args, "kwargs": kwargs})
        if len(calls) > LISTING_CAP:
            raise ListingWalkRunsAway(f"closed_windows called {len(calls)} times")
        return await original(self, *args, **kwargs)

    monkeypatch.setattr(SqlEgressSummaryRepository, "closed_windows", counting)
    return calls


async def test_a_pass_lists_the_groups_at_most_groups_plus_one_times_and_writes_every_row(
    factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    big, small = await orgs(factory, "big", "small")
    clock = at(W0)
    await live(factory, clock.now())
    await seed(factory, [add(big, f"sbx_b{n:03d}", W0, allowed=1) for n in range(BIG)]
               + [add(small, f"sbx_s{n:03d}", W0, allowed=1) for n in range(SMALL)])
    calls = count_listings(monkeypatch)

    result = await closer(factory, clock).close_once()

    groups = 2
    assert len(calls) <= groups + 1, calls
    assert result.rows == BIG + SMALL and result.buckets == BIG + SMALL and not result.failed
    assert len(await rows(factory, big)) == BIG and len(await rows(factory, small)) == SMALL
    assert await bucket_count(factory, big, W0) == 0
    assert await bucket_count(factory, small, W0) == 0
    assert {row.action for row in await rows(factory, big)} == {ACTION}


async def test_the_groups_are_written_oldest_window_first_across_batches(
    factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    (org,) = await orgs(factory, "ordered")
    clock = at(W1)
    await live(factory, clock.now())
    await seed(factory, [add(org, f"sbx_o{n:03d}", W1, allowed=1) for n in range(BIG)]
               + [add(org, f"sbx_p{n:03d}", W0, allowed=1) for n in range(SMALL)])
    calls = count_listings(monkeypatch)

    result = await closer(factory, clock).close_once()

    assert len(calls) <= 2 + 1, calls
    assert result.rows == BIG + SMALL
    written = [row.details["window_start"] for row in await rows(factory, org)]
    assert len(written) == BIG + SMALL
    assert written.count(W0[0].isoformat()) == SMALL and written.count(W1[0].isoformat()) == BIG


async def test_a_failing_group_with_several_batches_does_not_hide_a_later_group(
    factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    bad, good = await orgs(factory, "bad", "good")
    clock = at(W1)
    await live(factory, clock.now())
    await seed(factory, [add(bad, f"sbx_x{n:03d}", W0, allowed=1) for n in range(BIG)]
               + [add(good, f"sbx_y{n:03d}", W0, allowed=1) for n in range(SMALL)]
               + [add(good, f"sbx_z{n:03d}", W1, allowed=1) for n in range(SMALL)])
    fail_lock_buckets(monkeypatch, lambda org_id, window: org_id == bad and window == W0)
    calls = count_listings(monkeypatch)

    result = await closer(factory, clock).close_once()

    groups = 3
    assert len(calls) <= groups + 1, calls
    assert [(group.org_id, group.window_start) for group in result.failed] == [(bad, W0[0])]
    assert len(await rows(factory, good)) == 2 * SMALL
    assert await rows(factory, bad) == []
    monkeypatch.undo()
    assert await bucket_count(factory, bad, W0) == BIG
    await closer(factory, clock).close_once()
    assert len(await rows(factory, bad)) == BIG and await bucket_count(factory, bad, W0) == 0


async def test_closed_windows_after_lists_only_groups_that_sort_after_the_key(
    factory: Factory,
) -> None:
    first, second = sorted(await orgs(factory, "k-a", "k-b"))
    await seed(factory, [add(first, "sbx_1", W0, allowed=1), add(second, "sbx_2", W0, allowed=1),
                         add(first, "sbx_3", W1, allowed=1)])
    async with UnitOfWork(factory) as uow:
        repo = egress_summary(uow)
        every = await repo.closed_windows(W1[1], 10)
        tail = await repo.closed_windows(W1[1], 10, after=every[0])
        one = await repo.closed_windows(W1[1], 1, after=every[1])
        none = await repo.closed_windows(W1[1], 10, after=every[2])
    assert [(g.org_id, g.window_start) for g in every] == [
        (first, W0[0]), (second, W0[0]), (first, W1[0])]
    assert tail == every[1:] and one == [every[2]] and none == []


async def test_a_listing_that_does_not_advance_ends_the_pass_instead_of_looping(
    factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    (org,) = await orgs(factory, "stuck")
    clock = at(W0)
    await live(factory, clock.now())
    await seed(factory, [add(org, "sbx_1", W0, allowed=1)])
    fail_lock_buckets(monkeypatch, lambda org_id, window: True)
    original = SqlEgressSummaryRepository.closed_windows

    async def ignores_after(self: SqlEgressSummaryRepository, *args: Any, **kwargs: Any) -> Any:
        return await original(self, *args)  # a keyset that never moves past the group

    monkeypatch.setattr(SqlEgressSummaryRepository, "closed_windows", ignores_after)
    calls = count_listings(monkeypatch)

    result = await closer(factory, clock).close_once()

    assert len(calls) <= 2, calls
    assert [(group.org_id, group.window_start) for group in result.failed] == [(org, W0[0])]

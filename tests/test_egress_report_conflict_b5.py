# ruff: noqa: F401, F811  (the fixtures imported by name are used by name)
"""B5 phase 2b: the sequence rules of the apply service (design note 4.4) on SQLite."""

from datetime import timedelta

from test_db import factory
from test_egress_report_apply_b5 import (
    AT,
    INSTANCE,
    T0,
    World,
    apply,
    buckets,
    entry,
    report,
    reporter,
    world,
)

MINUTE = timedelta(minutes=1)


async def test_the_final_body_sent_twice_adds_once_and_is_a_resend(world: World) -> None:
    body = report(1, [entry(world.live, allowed=4)], final=True)
    await apply(world.factory, body)

    again = await apply(world.factory, body, AT + timedelta(seconds=20))

    assert (again.seq, again.applied, again.conflict) == (1, False, False)
    assert (await buckets(world.factory))[(world.live, T0)]["allowed"] == 4


async def test_the_same_seq_with_other_content_is_a_conflict(world: World) -> None:
    await apply(world.factory, report(1, [entry(world.live, allowed=4)]))

    other = await apply(world.factory, report(1, [entry(world.live, allowed=5)]), AT + MINUTE)

    assert (other.applied, other.conflict) == (False, True)
    assert (await buckets(world.factory))[(world.live, T0)]["allowed"] == 4
    stored = await reporter(world.factory)
    assert stored is not None  # a conflict stores a loss
    assert stored.loss_intervals[-1][1] == AT + MINUTE


async def test_the_same_content_with_a_tally_end_5_minutes_away_is_a_conflict(
    world: World,
) -> None:
    body = report(1, [entry(world.live, allowed=4)])
    await apply(world.factory, body)

    moved = await apply(world.factory, body, AT + 5 * MINUTE)  # same age_s, 5 min later

    assert (moved.applied, moved.conflict) == (False, True)
    assert (await buckets(world.factory))[(world.live, T0)]["allowed"] == 4


async def test_the_same_content_45_s_late_is_a_resend(world: World) -> None:
    body = report(1, [entry(world.live, allowed=4)])
    await apply(world.factory, body)

    late = await apply(world.factory, body, AT + timedelta(seconds=45))

    assert (late.applied, late.conflict) == (False, False)
    stored = await reporter(world.factory)
    assert stored is not None and stored.loss_intervals == ()


async def test_a_lower_seq_is_a_conflict_that_writes_no_loss(world: World) -> None:
    for seq in (1, 2, 3):
        await apply(world.factory, report(seq, [entry(world.live, allowed=1)]), AT + seq * MINUTE)

    lower = await apply(world.factory, report(2, [entry(world.live, allowed=9)], unattributed=3),
                        AT + 5 * MINUTE)

    assert (lower.applied, lower.conflict) == (False, True)
    assert (await buckets(world.factory))[(world.live, T0)]["allowed"] == 3
    stored = await reporter(world.factory)
    assert stored is not None and stored.loss_intervals == () and stored.last_seq == 3


async def test_a_seq_above_the_next_one_is_a_conflict(world: World) -> None:
    await apply(world.factory, report(1, [entry(world.live, allowed=1)]))

    gap = await apply(world.factory, report(3, [entry(world.live, allowed=7)]), AT + MINUTE)

    assert (gap.applied, gap.conflict) == (False, True)
    assert (await buckets(world.factory))[(world.live, T0)]["allowed"] == 1
    stored = await reporter(world.factory)
    assert stored is not None and stored.last_seq == 1


async def test_a_new_body_after_final_is_a_conflict(world: World) -> None:
    await apply(world.factory, report(1, [entry(world.live, allowed=1)], final=True))

    after = await apply(world.factory, report(2, [entry(world.live, allowed=7)]), AT + MINUTE)

    assert (after.applied, after.conflict) == (False, True)
    assert (await buckets(world.factory))[(world.live, T0)]["allowed"] == 1


async def test_an_unknown_instance_with_seq_3_is_lost_only(world: World) -> None:
    body = report(3, [entry(world.live, allowed=2, dropped=1, denied={"port": 4}, lost=5)])

    result = await apply(world.factory, body)

    assert (result.applied, result.conflict) == (True, False)
    bucket = (await buckets(world.factory))[(world.live, T0)]
    assert (bucket["allowed"], bucket["dropped"], bucket["denied"], bucket["lost"]) == (
        0, 0, {}, 12
    )
    stored = await reporter(world.factory)
    assert stored is not None and stored.loss_intervals[-1][1] == AT  # lost-only stores a loss


async def test_a_forgotten_reporters_body_sent_again_is_a_resend(world: World) -> None:
    body = report(3, [entry(world.live, allowed=2)])
    await apply(world.factory, body)

    again = await apply(world.factory, body, AT + timedelta(seconds=20))

    assert (again.applied, again.conflict) == (False, False)
    assert (await buckets(world.factory))[(world.live, T0)]["lost"] == 2
    stored = await reporter(world.factory)
    assert stored is not None and stored.last_seq == 3 and stored.last_digest is not None


async def test_a_body_7_days_old_adds_to_no_decision_count(world: World) -> None:
    body = report(1, [entry(world.live, allowed=6)], age_s=7 * 86400)

    await apply(world.factory, body)

    rows = await buckets(world.factory)
    assert sum(row["allowed"] for row in rows.values()) == 0
    assert sum(row["lost"] for row in rows.values()) == 6

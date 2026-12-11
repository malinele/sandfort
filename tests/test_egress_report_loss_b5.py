# ruff: noqa: F401, F811  (the fixtures imported by name are used by name)
"""B5 phase 2b: losses in the apply service (design note 4.3 steps 6b and 7) on SQLite."""

from datetime import datetime, timedelta

from sandfort.db.repositories.egress_reporters import egress_reporters
from sandfort.db.repositories.egress_summary import egress_summary
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.egress_summary import Window
from sandfort.domain.egress_summary_rules import is_complete
from test_db import factory
from test_egress_report_apply_b5 import (
    AT,
    HOUR,
    INSTANCE,
    T0,
    Factory,
    World,
    apply,
    buckets,
    entry,
    report,
    reporter,
    world,
)

TOLERANCE = timedelta(seconds=65)


async def row_complete(made: Factory, org: str, start: datetime) -> bool:
    """What the closer would write as ``complete`` for the org's buckets of [start, start + 1 h)."""
    async with UnitOfWork(made) as uow:
        found = await egress_summary(uow).lock_buckets(org, (start, start + HOUR), 50)
        assert found, "no bucket in that window"
        ids = {instance for bucket in found for instance in bucket.instances}
        reporters = await egress_reporters(uow).get_many(ids)
        floors = {
            instance: await egress_reporters(uow).successor_floor(
                instance, reporters[instance].first_seen_at, 86400
            )
            for instance in reporters
        }
    window = Window(start, start + HOUR)
    return all(is_complete(bucket, window, reporters, floors) for bucket in found)


async def test_unattributed_lost_extends_the_interval_from_lost_age_s(world: World) -> None:
    await apply(world.factory, report(1, unattributed=4, lost_age_s=300))

    stored = await reporter(world.factory)
    assert stored is not None
    assert stored.loss_intervals == ((AT - timedelta(seconds=300) - TOLERANCE, AT),)
    assert (stored.loss_unattributed, stored.loss_events) == (4, 1)


async def test_a_per_entry_lost_lands_in_the_bucket_and_extends_the_interval(
    world: World,
) -> None:
    await apply(world.factory, report(1, [entry(world.live, allowed=1, lost=6)], lost_age_s=100))

    bucket = (await buckets(world.factory))[(world.live, T0)]
    assert (bucket["allowed"], bucket["lost"]) == (1, 6)
    stored = await reporter(world.factory)
    assert stored is not None
    assert stored.loss_intervals == ((AT - timedelta(seconds=100) - TOLERANCE, AT),)


async def test_a_resend_that_reports_a_loss_writes_no_interval(world: World) -> None:
    body = report(1, [entry(world.live, lost=2)], lost_age_s=100)
    await apply(world.factory, body)
    first = await reporter(world.factory)

    await apply(world.factory, body, AT + timedelta(seconds=30))

    again = await reporter(world.factory)
    assert first is not None and again is not None
    assert (again.loss_intervals, again.loss_events) == (first.loss_intervals, first.loss_events)
    assert (await buckets(world.factory))[(world.live, T0)]["lost"] == 2


async def test_a_lost_under_a_new_instance_marks_the_earlier_unwritten_bucket(
    world: World,
) -> None:
    await apply(world.factory, report(1, [entry(world.live, allowed=3)]))  # W0 bucket, inst-a
    later = AT + HOUR  # in W1
    body = report(1, [entry(world.live, lost=3)], instance="inst-b", lost_age_s=3600)

    await apply(world.factory, body, later)

    rows = await buckets(world.factory)
    assert rows[(world.live, T0)]["lossy"] is True
    assert rows[(world.live, T0)]["carried_from"] == T0  # the start of the origin's window
    assert rows[(world.live, T0 + HOUR)]["lost"] == 3
    assert await row_complete(world.factory, world.org, T0) is False


async def test_a_loss_held_30_s_on_the_path_still_marks_the_window_it_came_from(
    world: World,
) -> None:
    edge = T0 + HOUR  # W0 ends here
    first = report(1, [entry(world.live, allowed=1)])
    await apply(world.factory, first, edge - timedelta(seconds=40))
    # a body sent 10 s before the edge whose loss started 17 s before the send, held 30 s
    body = report(2, [entry(world.live, allowed=1)], unattributed=2, lost_age_s=17)
    await apply(world.factory, body, edge + timedelta(seconds=20))

    await apply(world.factory, report(3, final=True), T0 + 2 * HOUR)  # rule d is not what marks

    assert await row_complete(world.factory, world.org, T0) is False


async def test_a_count_body_without_loss_keeps_the_row_complete(world: World) -> None:
    await apply(world.factory, report(1, [entry(world.live, allowed=1)]), T0 + HOUR / 60)
    await apply(world.factory, report(2, final=True), T0 + 2 * HOUR)

    assert await row_complete(world.factory, world.org, T0) is True


async def test_the_result_names_the_stored_loss_for_the_log(world: World) -> None:
    result = await apply(world.factory, report(1, [entry(world.live, lost=2)], unattributed=5))

    assert result.stored_loss is not None
    assert (result.stored_loss.instance, result.stored_loss.lost) == (INSTANCE, 2)
    assert result.stored_loss.unattributed == 5
    assert result.stored_loss.until == AT
    quiet = await apply(world.factory, report(2, [entry(world.live, allowed=1)]), AT + HOUR / 60)
    assert quiet.stored_loss is None


async def test_a_delayed_first_body_still_meets_rule_e_for_a_silent_predecessor(
    world: World,
) -> None:
    """W2-E review MEDIUM-1. W = 3600, window [10:00, 11:00). X reports until acked_until 10:30
    and never sends final. Y's first tally ends 10:01, but its first body is received at 10:50.
    Y's first_seen_at is the received time, so X.acked_until (10:30) < Y.first_seen_at and rule
    e marks the S row of that window, while acked_until still starts at Y's tally end."""
    ten = T0 - 2 * HOUR  # 10:00, a window start
    minute = timedelta(minutes=1)
    await apply(world.factory, report(1, instance="inst-x"), ten + 5 * minute)
    await apply(world.factory, report(2, instance="inst-x"), ten + 30 * minute)
    received = ten + 50 * minute
    first = report(1, [entry(world.live, allowed=3)], instance="inst-y", age_s=49 * 60)
    await apply(world.factory, first, received)

    y = await reporter(world.factory, "inst-y")
    assert y is not None
    assert (y.first_seen_at, y.acked_until) == (received, ten + minute)  # rule 3 and d still
    resend = await apply(world.factory, first, received + timedelta(seconds=30))
    assert (resend.applied, resend.conflict) == (False, False)  # rule 3 against the tally end
    await apply(world.factory, report(2, instance="inst-y", final=True), ten + 80 * minute)

    assert await row_complete(world.factory, world.org, ten) is False

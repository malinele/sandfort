# ruff: noqa: F401, F811  (the fixtures imported by name are used by name)
"""B5 round 3 sequences (design note section 6, lane W2-E) through the apply service on SQLite.

Each sequence ends with the domain rule saying incomplete for the W0 bucket, where W0 is the
window [T0, T0 + 1 h) and W1 the one after it.
"""

from datetime import timedelta

from sandfort.db.repositories.egress_summary import egress_summary
from sandfort.db.unit_of_work import UnitOfWork
from test_db import factory
from test_egress_report_apply_b5 import (
    HOUR,
    T0,
    World,
    advance,
    apply,
    buckets,
    entry,
    report,
    reporter,
    world,
)
from test_egress_report_loss_b5 import row_complete

MINUTE = timedelta(minutes=1)


async def test_a_loss_in_w1_after_both_watermarks_moved_keeps_the_w0_loss(world: World) -> None:
    made = world.factory
    await apply(made, report(1, [entry(world.live, allowed=2)]), T0 + 10 * MINUTE)
    await apply(made, report(2, unattributed=3, lost_age_s=60), T0 + 30 * MINUTE)  # loss in W0
    await advance(made, T0 + HOUR)  # W0 is closed, its bucket is still in the table
    async with UnitOfWork(made) as uow:
        closed, written = await egress_summary(uow).read_watermarks_shared()
    assert (closed, written) == (T0 + HOUR, T0)
    assert (world.live, T0) in await buckets(made)

    await apply(made, report(3, unattributed=1, lost_age_s=10), T0 + HOUR + 20 * MINUTE)
    await apply(made, report(4, final=True), T0 + 3 * HOUR)  # no silence mark on W0

    stored = await reporter(made)
    assert stored is not None and stored.loss_intervals[0][0] < T0 + HOUR
    assert await row_complete(made, world.org, T0) is False


async def test_a_second_sender_first_makes_the_victims_body_a_conflict_back_to_its_acked(
    world: World,
) -> None:
    made = world.factory
    await apply(made, report(1, [entry(world.live, allowed=2)]), T0 + 10 * MINUTE)  # acked_old
    # another sender uses the instance id: seq 2 with age_s 0 in W1
    await apply(made, report(2, nonce="b3RoZXI"), T0 + HOUR + 30 * MINUTE)
    # the victim's own seq 2 covers [acked_old, E] with E in W1
    victim = report(2, [entry(world.live, allowed=5)], span_s=3600 + 20 * 60, age_s=0)

    answer = await apply(made, victim, T0 + HOUR + 31 * MINUTE)

    assert (answer.applied, answer.conflict) == (False, True)
    stored = await reporter(made)
    assert stored is not None and stored.loss_intervals[0][0] <= T0 + 10 * MINUTE
    await apply(made, report(3, final=True), T0 + 3 * HOUR)
    assert await row_complete(made, world.org, T0) is False


async def test_a_lower_seq_victim_reports_its_decisions_as_lost_under_a_new_instance(
    world: World,
) -> None:
    made = world.factory
    await apply(made, report(1, [entry(world.live, allowed=2)]), T0 + 10 * MINUTE)
    await apply(made, report(2, nonce="eDI"), T0 + HOUR + 5 * MINUTE)
    await apply(made, report(3, nonce="eDM"), T0 + HOUR + 6 * MINUTE)
    lower = await apply(made, report(2, [entry(world.live, allowed=5)]), T0 + HOUR + 7 * MINUTE)
    assert (lower.applied, lower.conflict) == (False, True)
    stored = await reporter(made)
    assert stored is not None and stored.loss_intervals == ()  # a lower seq stores no loss
    await apply(made, report(4, final=True), T0 + 3 * HOUR)

    # the victim switched instance and sends the decisions as lost, reaching back into W0
    switched = report(1, [entry(world.live, lost=5)], instance="inst-c", lost_age_s=3600)
    await apply(made, switched, T0 + HOUR + 8 * MINUTE)

    assert (await buckets(made))[(world.live, T0)]["lossy"] is True
    assert await row_complete(made, world.org, T0) is False

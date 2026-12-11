# ruff: noqa: F401, F811  (the fixture imported from test_db is used by name)
"""B5 phase 2b: the report apply service (design note 4.3), counting and placement on SQLite.

The helpers here are shared by the other ``test_egress_report_*_b5`` files.
"""

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from sandfort.db.models.egress_summary import EgressSummaryBucketRow
from sandfort.db.repositories.egress_reporters import Reporter, egress_reporters
from sandfort.db.repositories.egress_summary import egress_summary
from sandfort.db.repositories.egress_watermarks import EgressLockTimeout
from sandfort.db.support import as_utc, opt_utc
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.egress_summary import Outcome, Placement, Window
from sandfort.egress.report_wire import Report, ReportEntry
from sandfort.services import egress_reports
from sandfort.services.egress_reports import ReportApplier, ReportApplyBusy, bucket_changes
from test_db import factory, make_org, make_sandbox

Factory = async_sessionmaker[AsyncSession]
WINDOW_S = 3600
HOUR = timedelta(hours=1)
T0 = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)  # a window start
AT = T0 + timedelta(minutes=20)  # received_at of most bodies
INSTANCE = "inst-a"
RULES = ("api.example.com",)


def entry(
    sandbox_id: str,
    allowed: int = 0,
    dropped: int = 0,
    denied: Mapping[str, int] | None = None,
    lost: int = 0,
) -> ReportEntry:
    return ReportEntry(sandbox_id, allowed, dropped, dict(denied or {}), lost)


def report(
    seq: int = 1,
    entries: Iterable[ReportEntry] = (),
    *,
    instance: str = INSTANCE,
    age_s: int = 0,
    span_s: int = 60,
    final: bool = False,
    unattributed: int = 0,
    lost_age_s: int = 0,
    nonce: str = "bm9uY2U",
) -> Report:
    return Report(
        nonce=nonce,
        instance=instance,
        seq=seq,
        final=final,
        span_s=span_s,
        age_s=age_s,
        unattributed_lost=unattributed,
        lost_age_s=lost_age_s,
        sandboxes=tuple(entries),
    )


@dataclass(frozen=True)
class World:
    factory: Factory
    org: str
    live: str  # has an allowlist
    open_net: str  # no allowlist
    gone_recently: str  # deleted 23 h before AT
    gone_long_ago: str  # deleted 25 h before AT


async def seed(made: Factory, org_slug: str = "acme") -> World:
    org = make_org(org_slug)
    sandboxes = {
        "live": make_sandbox(org.id, "live").model_copy(update={"egress_allowlist": RULES}),
        "open_net": make_sandbox(org.id, "open"),
        "gone_recently": make_sandbox(org.id, "recent").model_copy(
            update={"egress_allowlist": RULES, "deleted_at": AT - timedelta(hours=23)}
        ),
        "gone_long_ago": make_sandbox(org.id, "old").model_copy(
            update={"egress_allowlist": RULES, "deleted_at": AT - timedelta(hours=25)}
        ),
    }
    async with UnitOfWork(made) as uow:
        await uow.orgs.add(org)
        for sandbox in sandboxes.values():
            await uow.sandboxes.add(sandbox)
        await uow.commit()
    return World(made, org.id, **{name: box.id for name, box in sandboxes.items()})


@pytest.fixture
async def world(factory: Factory) -> World:
    return await seed(factory)


def applier_for(made: Factory) -> ReportApplier:
    return ReportApplier(lambda: UnitOfWork(made), WINDOW_S)


async def apply(made: Factory, body: Report, at: datetime = AT) -> egress_reports.ApplyResult:
    return await applier_for(made).apply(body, at)


async def buckets(made: Factory) -> dict[tuple[str, datetime], dict[str, Any]]:
    """Every open bucket, keyed by (sandbox id, window start)."""
    async with made() as session:
        rows = (await session.execute(select(EgressSummaryBucketRow))).scalars().all()
        return {
            (row.sandbox_id, as_utc(row.window_start)): {
                "window_end": as_utc(row.window_end),
                "allowed": row.allowed,
                "dropped": row.dropped,
                "unknown": row.unknown,
                "carried": row.carried,
                "lost": row.lost,
                "denied": dict(row.denied),
                "instances": list(row.instances),
                "carried_from": opt_utc(row.carried_from),
                "lossy": row.lossy,
            }
            for row in rows
        }


async def reporter(made: Factory, instance: str = INSTANCE) -> Reporter | None:
    async with UnitOfWork(made) as uow:
        return (await egress_reporters(uow).get_many([instance])).get(instance)


async def advance(made: Factory, closed: datetime) -> None:
    async with UnitOfWork(made) as uow:
        assert await egress_summary(uow).advance_watermarks(closed, 5)
        await uow.commit()


# --- counting ------------------------------------------------------------------------


async def test_seq_1_counts_by_class_into_the_window_of_the_tally_end(world: World) -> None:
    denied = {"allowlist": 2, "port": 1, "made_up_class": 4}
    body = report(1, [entry(world.live, allowed=5, dropped=3, denied=denied)], age_s=120)

    result = await apply(world.factory, body)

    assert (result.seq, result.applied, result.conflict) == (1, True, False)
    bucket = (await buckets(world.factory))[(world.live, T0)]
    assert bucket["window_end"] == T0 + HOUR
    assert (bucket["allowed"], bucket["dropped"], bucket["unknown"]) == (5, 3, 4)
    assert bucket["denied"] == {"allowlist": 2, "port": 1}  # the unknown name is not stored
    assert bucket["instances"] == [INSTANCE]
    assert (bucket["carried"], bucket["lost"], bucket["lossy"]) == (0, 0, False)
    stored = await reporter(world.factory)
    assert stored is not None
    assert (stored.last_seq, stored.acked_until) == (1, AT - timedelta(seconds=120))
    assert stored.ended_at is None
    assert stored.loss_intervals == ()


async def test_the_next_seq_adds_and_a_final_body_ends_the_reporter(world: World) -> None:
    await apply(world.factory, report(1, [entry(world.live, allowed=1)]))
    result = await apply(world.factory, report(2, [entry(world.live, allowed=2)], final=True),
                         AT + timedelta(minutes=1))

    assert (result.applied, result.conflict) == (True, False)
    assert (await buckets(world.factory))[(world.live, T0)]["allowed"] == 3
    stored = await reporter(world.factory)
    assert stored is not None and stored.ended_at == AT + timedelta(minutes=1)


async def test_unknown_deleted_long_ago_and_open_network_ids_make_no_bucket(world: World) -> None:
    ids = ["sbx_doesnotexist", world.gone_long_ago, world.open_net, world.gone_recently]
    body = report(1, [entry(sandbox_id, allowed=1, lost=1) for sandbox_id in ids])

    result = await apply(world.factory, body)

    assert set(await buckets(world.factory)) == {(world.gone_recently, T0)}
    assert sorted(result.ignored) == sorted(ids[:3])


async def test_acked_until_never_moves_back(world: World) -> None:
    await apply(world.factory, report(1, age_s=0))
    await apply(world.factory, report(2, age_s=600), AT + timedelta(seconds=10))

    stored = await reporter(world.factory)
    assert stored is not None and stored.acked_until == AT


async def test_a_closed_target_window_is_carried_into_the_open_window(world: World) -> None:
    await advance(world.factory, T0)  # every window ending at or before T0 is closed
    late = report(1, [entry(world.live, allowed=2, denied={"port": 1}, lost=4)], age_s=3600)

    await apply(world.factory, late)  # tally end AT - 1 h lies in the closed window before T0

    bucket = (await buckets(world.factory))[(world.live, T0)]
    assert (bucket["allowed"], bucket["denied"], bucket["carried"], bucket["lost"]) == (0, {}, 3, 4)
    assert bucket["carried_from"] == T0 - HOUR
    assert bucket["lossy"] is True


async def test_carried_from_reaches_back_at_most_7_days(world: World) -> None:
    await advance(world.factory, T0)
    ancient = report(1, [entry(world.live, allowed=2)], age_s=10**9)  # the age rule: lost-only

    result = await apply(world.factory, ancient)

    assert result.applied is True
    bucket = (await buckets(world.factory))[(world.live, T0)]
    assert (bucket["lost"], bucket["lossy"]) == (2, True)
    assert bucket["carried_from"] == T0 - timedelta(days=7)  # window of AT - 7 days, not 1995


LOST_ONLY_ENTRY = {"allowed": 2, "dropped": 1, "denied": {"port": 1}, "lost": 3}  # lost 2+1+1+3


async def test_a_lost_only_body_for_a_closed_window_is_carried_into_the_open_one(
    world: World,
) -> None:
    """Decision 10 for a lost-only body (rule 2: no reporter row and seq above 1) whose window
    T = [T0 - 1 h, T0) is closed: everything goes to ``lost`` of the bucket of the window of
    the database clock, ``carried_from`` is the start of T, ``lossy`` is set."""
    await advance(world.factory, T0)
    body = report(2, [entry(world.live, **LOST_ONLY_ENTRY)], instance="inst-forgot", age_s=3600)

    result = await apply(world.factory, body)

    assert (result.applied, result.conflict) == (True, False)
    bucket = (await buckets(world.factory))[(world.live, T0)]
    assert (bucket["allowed"], bucket["dropped"], bucket["carried"], bucket["lost"]) == (0, 0, 0, 7)
    assert (bucket["carried_from"], bucket["lossy"], bucket["instances"]) == (T0 - HOUR, True, [])


@pytest.mark.parametrize("carried", [True, False])
def test_the_lost_only_add_itself_carries_carried_from_and_lossy_only_when_carried(
    carried: bool,
) -> None:
    """Step 6 alone, before the 6b mark: on a stored row the mark of the same entry also sets
    lossy and a carried_from at or before T's start, so only the add shows its own fields."""
    target = Window(T0 - HOUR, T0)
    placement = Placement(Window(T0, T0 + HOUR) if carried else target, carried, target.start)
    body = report(2, [entry("sbx_s", **LOST_ONLY_ENTRY)], instance="inst-forgot")

    adds, marks = bucket_changes(body, Outcome.LOST_ONLY, placement, {"sbx_s": "org_x"}, None,
                                 WINDOW_S)

    assert marks == [] and len(adds) == 1
    assert (adds[0].lost, adds[0].window_start) == (7, placement.window.start)
    expected = (target.start, True) if carried else (None, False)
    assert (adds[0].carried_from, adds[0].lossy) == expected


async def test_a_carried_body_without_loss_still_marks_the_open_bucket_lossy(world: World) -> None:
    await advance(world.factory, T0)

    await apply(world.factory, report(1, [entry(world.live, allowed=2)], age_s=3600))

    bucket = (await buckets(world.factory))[(world.live, T0)]
    assert (bucket["carried"], bucket["lost"], bucket["instances"]) == (2, 0, [])
    assert (bucket["carried_from"], bucket["lossy"]) == (T0 - HOUR, True)
    stored = await reporter(world.factory)
    assert stored is not None and stored.loss_intervals == ()  # no loss reported, none stored


# --- order and errors ----------------------------------------------------------------


async def test_the_lock_timeout_is_set_before_any_other_repository_call(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    for owner, name in [
        (egress_summary(UnitOfWork(world.factory)).__class__, "set_lock_timeout"),
        (egress_summary(UnitOfWork(world.factory)).__class__, "read_watermarks_shared"),
        (egress_reporters(UnitOfWork(world.factory)).__class__, "lock_or_create"),
        (egress_reporters(UnitOfWork(world.factory)).__class__, "lock_existing"),
    ]:
        original = getattr(owner, name)

        def spy(
            *args: Any, _name: str = name, _original: Callable[..., Any] = original, **kw: Any
        ) -> Any:
            calls.append(_name)
            return _original(*args, **kw)

        monkeypatch.setattr(owner, name, spy)

    await apply(world.factory, report(1, [entry(world.live, allowed=1)]))
    outer = [name for name in calls if name != "lock_existing"]  # lock_or_create calls it
    assert outer[:3] == ["set_lock_timeout", "lock_or_create", "read_watermarks_shared"]
    calls.clear()
    await applier_for(world.factory).record_refused(INSTANCE, AT + timedelta(seconds=5))
    assert calls[:3] == ["set_lock_timeout", "lock_existing", "read_watermarks_shared"]


@pytest.mark.parametrize("path", ["apply", "record_refused"])
async def test_a_window_lock_timeout_is_one_named_error(
    world: World, monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    await apply(world.factory, report(1))

    async def timed_out(*_: Any) -> Any:
        raise EgressLockTimeout("held")

    owner = egress_summary(UnitOfWork(world.factory)).__class__
    monkeypatch.setattr(owner, "read_watermarks_shared", timed_out)
    with pytest.raises(ReportApplyBusy):
        if path == "apply":
            await apply(world.factory, report(2))
        else:
            await applier_for(world.factory).record_refused(INSTANCE, AT)
    stored = await reporter(world.factory)
    assert stored is not None and stored.last_seq == 1  # nothing of the failed unit was kept


async def test_record_refused_extends_a_known_reporter_from_its_acked_until(world: World) -> None:
    await apply(world.factory, report(1, age_s=30))
    later = AT + timedelta(minutes=5)

    assert await applier_for(world.factory).record_refused(INSTANCE, later) is True

    stored = await reporter(world.factory)
    assert stored is not None
    # the origin is the stored acked_until, taken RESEND_TALLY_TOLERANCE_S (65 s) earlier
    assert stored.loss_intervals == ((AT - timedelta(seconds=95), later),)


async def test_record_refused_makes_no_row_for_an_unknown_instance(world: World) -> None:
    assert await applier_for(world.factory).record_refused("inst-new", AT) is False
    assert await reporter(world.factory, "inst-new") is None

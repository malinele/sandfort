# ruff: noqa: F401, F811  (the fixtures imported from test_postgres are used by name)
"""B223: scenario one of the egress summary flow end to end on Postgres.

The same flow as ``test_the_row_of_a_window_holds_exactly_what_the_tally_decided`` (tally, report
client, the real app over ``httpx.ASGITransport``, closer, audit row) with the app on the
``test_postgres`` database. Postgres reads its own clock (``clock_timestamp()``) for the closer's
step 0, so the windows sit hours in the real past, as ``past_window`` in
``test_egress_summary_worker_pg_b5.py`` does. The fake wall clock of the rig starts there too.
"""

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy import text

from sandfort.api.app import create_app
from sandfort.api.deps import UOW_FACTORY_ATTR
from sandfort.api.egress_wiring import build_egress_summary_closer
from sandfort.api.routes import egress_report
from sandfort.config import Settings
from sandfort.db.repositories.egress_summary import BucketAdd, egress_summary
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.events import ActorType, AuditOutcome
from sandfort.egress.metrics import EgressMetrics
from sandfort.egress.report_client import ReportClient
from sandfort.egress.summary import EgressTally
from test_db import make_org
from test_egress_report_apply_b5 import buckets, seed
from test_egress_report_route_b5 import SECRET
from test_egress_summary_e2e_b5 import ALLOWLIST, Clocks, Gate, Rig, add_sandbox, details
from test_egress_summary_worker_b5 import fail_lock_buckets
from test_egress_summary_worker_pg_b5 import (
    Factory,
    closer,
    database_url,
    fresh_state,
    live,
    past_window,
    summary_rows,
)
from test_egress_summary_worker_pg_b5 import seed as seed_buckets
from test_postgres import client, factory, postgres_url, upgrade_to_head

pytestmark = pytest.mark.docker

WINDOW_S = 900
MINUTE = timedelta(minutes=1)
HOURS_BACK = 3


def past_origin() -> datetime:
    """The start of a 15 minute window about three hours before the database's now."""
    moment = datetime.now(UTC) - timedelta(hours=HOURS_BACK)
    into_window = timedelta(
        seconds=int(moment.timestamp()) % WINDOW_S, microseconds=moment.microsecond
    )
    return moment - into_window


@pytest.fixture
async def pg_rig(
    database_url: str, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[tuple[Rig, datetime]]:
    origin = past_origin()
    settings = Settings(
        driver="fake", database_url=database_url, api_key_pepper="test-pepper",
        autostop_enabled=False, egress_secret=SECRET, egress_report_route_enabled=True,
        egress_summary_window_s=WINDOW_S,
    )  # fmt: skip
    app = create_app(settings)
    clocks = Clocks(origin + 20 * MINUTE)
    monkeypatch.setattr(egress_report, "wall_seconds", lambda: clocks.wall)
    async with UnitOfWork(app.state.session_factory) as uow:
        for table in ("egress_summary_buckets", "egress_reporters"):
            await uow.session.execute(text(f"DELETE FROM {table}"))
        await uow.session.execute(text(
            "UPDATE egress_summary_state SET closed_through = 'epoch', written_through = 'epoch'"
        ))
        await uow.commit()
    world = await seed(app.state.session_factory, f"pg-e2e-{uuid.uuid4().hex[:8]}")
    gate = Gate(httpx.ASGITransport(app=app))
    tally = EgressTally(EgressMetrics(), clock=lambda: clocks.mono)
    report_client = ReportClient(
        tally, base_url="http://api.test", secret=SECRET, interval_s=60, timeout_s=10,
        transport=gate, clock=lambda: clocks.mono, now=lambda: clocks.wall,
    )  # fmt: skip
    closer = build_egress_summary_closer(getattr(app.state, UOW_FACTORY_ATTR), clocks, settings)
    try:
        yield Rig(app, clocks, gate, tally, report_client, world, closer), origin
    finally:
        await report_client.aclose()
        await app.state.engine.dispose()


async def test_the_row_of_a_window_holds_exactly_what_the_tally_decided_on_postgres(
    pg_rig: tuple[Rig, datetime],
) -> None:
    rig, origin = pg_rig
    window = (origin + 15 * MINUTE, origin + 30 * MINUTE)
    live_past_window = origin + 31 * MINUTE + timedelta(seconds=10)
    closes = origin + 40 * MINUTE + timedelta(seconds=10)
    live, second = rig.world.live, await add_sandbox(rig.factory, rig.world.org, "second")
    rig.decide(live, "allowed", 3)
    rig.decide(live, "allowlist", 2)
    rig.decide(live, "cap")
    rig.decide(live, "hung")
    rig.decide(live, "other")
    rig.decide(second, "allowed", 5)
    sealed = rig.tally.snapshot().sandboxes
    assert (sealed[live].allowed, sealed[live].dropped, sealed[second].allowed) == (3, 1, 5)

    await rig.tick()
    await rig.heartbeats_until(live_past_window)
    closed = await rig.close(closes)

    assert (closed.rows, closed.buckets, closed.failed) == (2, 2, ())
    rows = await rig.rows()
    assert set(rows) == {live, second}
    first = details(rows[live])
    assert first["allowed"] == 3 and first["dropped"] == 1
    assert first["denied"] == {"allowlist": 2, "cap_sandbox": 1, "other": 1}
    assert first["cap_hits"] == 1 and first["unknown"] == 0
    assert (first["carried"], first["carried_from"], first["lost"]) == (0, None, 0)
    assert first["complete"] is True
    fixed = rows[live]
    actor = (fixed.actor_type, fixed.actor_id, fixed.target_type)
    assert actor == (ActorType.SYSTEM, None, "sandbox")
    assert fixed.outcome == AuditOutcome.SUCCESS
    assert (first["window_start"], first["window_end"]) == (
        window[0].isoformat(), window[1].isoformat()
    )
    other = details(rows[second])
    assert (other["allowed"], other["denied"], other["complete"]) == (5, {}, True)
    assert await buckets(rig.factory) == {}
    assert await rig.chain_findings() == []
    assert (await rig.close(closes)).rows == 0  # a second pass writes nothing more
    rig.assert_every_answer_signed({200})


async def test_the_keyset_walk_on_postgres_skips_a_failing_group_and_lists_each_group_once(
    factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """B217 on Postgres: tuple comparison of timestamptz and varchar, with a group that stays."""
    first = await fresh_state(factory)
    second = make_org(f"pg-keyset-{uuid.uuid4().hex[:8]}")
    async with UnitOfWork(factory) as uow:
        await uow.orgs.add(second)
        await uow.commit()
    bad, good = sorted([first, second.id])
    await live(factory)
    older, newer = past_window(4), past_window(3)
    await seed_buckets(factory, [
        BucketAdd(f"sbx_{org[-4:]}_{n}", org, *window, allowed=1, instance_id="live")
        for org, window in ((bad, older), (good, older), (bad, newer), (good, newer))
        for n in range(3)
    ])  # fmt: skip
    async with UnitOfWork(factory) as uow:
        every = await egress_summary(uow).closed_windows(newer[1], 10)
        tail = await egress_summary(uow).closed_windows(newer[1], 10, after=every[1])
    assert [(g.org_id, g.window_start) for g in every] == [
        (bad, older[0]), (good, older[0]), (bad, newer[0]), (good, newer[0])]
    assert tail == every[2:]
    fail_lock_buckets(monkeypatch, lambda org_id, window: org_id == bad and window == older)

    result = await closer(factory).close_once()

    assert [(g.org_id, g.window_start) for g in result.failed] == [(bad, older[0])]
    assert len(await summary_rows(factory, good)) == 6
    assert len(await summary_rows(factory, bad)) == 3  # only the newer window of the failing org
    monkeypatch.undo()
    await closer(factory).close_once()
    assert len(await summary_rows(factory, bad)) == 6

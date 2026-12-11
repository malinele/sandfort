"""B5 phases 2b to 4 end to end (R120-W3-H): proxy tally, report client, api, closer, audit row.

Everything goes through ``create_app()`` with the full middleware stack on SQLite. The report
client talks to the real app over ``httpx.ASGITransport`` (no listener, no proxy process). Three
clocks are moved together by ``Clocks``: the client's signed ``t`` (``now``), the route's
``wall_seconds`` (``received_at`` and the freshness check, also the database now of the report
path on SQLite) and the closer's ``Clock``. The proxy's monotonic clock moves with them. A
window closes at ``window_end + 605 s``. Windows are 900 s, so the tests use the window
[T0 + 15 min, T0 + 30 min) as ``W1``.
"""

from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from sandfort.api.app import create_app
from sandfort.api.deps import UOW_FACTORY_ATTR
from sandfort.api.egress_wiring import build_egress_summary_closer
from sandfort.api.routes import egress_report
from sandfort.config import Settings
from sandfort.db.repositories.egress_reporters import Reporter, egress_reporters
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.events import ActorType, AuditEvent, AuditOutcome
from sandfort.egress import report_client
from sandfort.egress.admission import Seen
from sandfort.egress.metrics import EgressMetrics
from sandfort.egress.relay import Deny
from sandfort.egress.report_client import ReportClient
from sandfort.egress.report_wire import REPORT_PATH, SIGNATURE_HEADER, encode_report
from sandfort.egress.summary import EgressTally
from sandfort.services.audit_chain import verify_chain
from sandfort.workers.egress_summary import ACTION, ClosePass, EgressSummaryCloser
from test_db import make_sandbox
from test_egress_report_apply_b5 import RULES, World, buckets, entry, report, seed
from test_egress_report_route_b5 import AUTH, SECRET, sign

ROOT = Path(__file__).resolve().parents[1]
Factory = async_sessionmaker[AsyncSession]
MINUTE = timedelta(minutes=1)
T0 = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
W1 = (T0 + 15 * MINUTE, T0 + 30 * MINUTE)
CLOSES_W1 = T0 + 40 * MINUTE + timedelta(seconds=10)  # past W1 end + 605 s
LIVE_PAST_W1 = T0 + 31 * MINUTE + timedelta(seconds=10)  # acked_until - 65 s is past W1 end
ALLOWLIST = Deny(403, "Forbidden", "host is not in the allowlist")
CAP_SANDBOX = Deny(429, "Too Many Requests", "too many concurrent connections for sandbox")
HUNG_UP = Deny(400, "Bad Request", "connection closed before the request was complete")
OTHER_CLASS = Deny(418, "Teapot", "no such reason")  # reason class "other"
CONTENT_KEYS = {
    "window_start", "window_end", "allowed", "denied", "unknown", "dropped", "cap_hits",
    "carried", "carried_from", "lost", "complete",
}  # fmt: skip


class Clocks:
    """One wall clock in whole seconds and the proxy's monotonic clock, advanced together."""

    def __init__(self, wall: datetime) -> None:
        self.wall = int(wall.timestamp())
        self.mono = 1000.0

    def advance(self, seconds: int) -> None:
        self.wall += seconds
        self.mono += seconds

    def to(self, moment: datetime) -> None:
        self.advance(int(moment.timestamp()) - self.wall)

    def now(self) -> datetime:  # the closer's Clock
        return datetime.fromtimestamp(self.wall, UTC)


class Gate(httpx.AsyncBaseTransport):
    """The ASGI transport of the app, which can be made unreachable and logs every answer."""

    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self.inner = inner
        self.up = True
        self.answers: list[tuple[int, bool]] = []  # (status, carries a signature)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if not self.up:
            raise httpx.ConnectError("the api is unreachable")
        response = await self.inner.handle_async_request(request)
        self.answers.append((response.status_code, SIGNATURE_HEADER in response.headers))
        return response


@dataclass
class Rig:
    app: FastAPI
    clocks: Clocks
    gate: Gate
    tally: EgressTally
    client: ReportClient
    world: World
    closer: EgressSummaryCloser
    corrupt_next: bool = False
    sandboxes: dict[str, str] = field(default_factory=dict)

    @property
    def factory(self) -> Factory:
        return self.world.factory

    def decide(self, sandbox: str, kind: str = "allowed", times: int = 1) -> None:
        for _ in range(times):
            seen = Seen(sandbox_id=sandbox)
            if kind == "allowed":
                self.tally.allowed(seen)
            else:
                self.tally.denied({"allowlist": ALLOWLIST, "cap": CAP_SANDBOX, "hung": HUNG_UP,
                                   "other": OTHER_CLASS}[kind], seen)  # fmt: skip

    async def tick(self, seconds: int = 60) -> None:
        self.clocks.advance(seconds)
        await self.client.tick()

    async def heartbeats_until(self, moment: datetime) -> None:
        while self.clocks.now() < moment:
            await self.tick()

    async def close(self, moment: datetime = CLOSES_W1) -> ClosePass:
        self.clocks.to(moment)
        return await self.closer.close_once()

    async def reporter(self, instance: str) -> Reporter:
        async with UnitOfWork(self.factory) as uow:
            return (await egress_reporters(uow).get_many([instance]))[instance]

    async def rows(self) -> dict[str, AuditEvent]:
        async with UnitOfWork(self.factory) as uow:
            events = await uow.audit.list(self.world.org, action=ACTION, limit=500)
        return {event.target_id or "": event for event in events}

    async def chain_findings(self) -> list[object]:
        async with UnitOfWork(self.factory) as uow:
            return list(verify_chain(await uow.audit.list_chained(self.world.org)))

    def assert_every_answer_signed(self, statuses: set[int]) -> None:
        """No middleware refusal (an unsigned 413 or 415) and no unsigned retry in the flow."""
        assert {status for status, _ in self.gate.answers} <= statuses, self.gate.answers
        assert all(signed for _, signed in self.gate.answers), self.gate.answers


@pytest.fixture
async def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Rig]:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'summary-e2e.db'}"
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    settings = Settings(
        driver="fake", database_url=url, api_key_pepper="test-pepper", autostop_enabled=False,
        egress_secret=SECRET, egress_report_route_enabled=True, egress_summary_window_s=900,
    )  # fmt: skip
    app = create_app(settings)
    clocks = Clocks(T0 + 20 * MINUTE)
    monkeypatch.setattr(egress_report, "wall_seconds", lambda: clocks.wall)
    world = await seed(app.state.session_factory)
    gate = Gate(httpx.ASGITransport(app=app))
    tally = EgressTally(EgressMetrics(), clock=lambda: clocks.mono)
    client = ReportClient(
        tally, base_url="http://api.test", secret=SECRET, interval_s=60, timeout_s=10,
        transport=gate, clock=lambda: clocks.mono, now=lambda: clocks.wall,
    )  # fmt: skip
    closer = build_egress_summary_closer(
        getattr(app.state, UOW_FACTORY_ATTR), clocks, settings
    )
    made = Rig(app, clocks, gate, tally, client, world, closer)
    original = report_client.encode_report

    def maybe_corrupt(report_: Any) -> bytes:
        raw = original(report_)
        if made.corrupt_next:  # a body outside the wire shape that the MAC still covers
            made.corrupt_next = False
            return raw.replace(b'"v":1', b'"v":2')
        return raw

    monkeypatch.setattr(report_client, "encode_report", maybe_corrupt)
    yield made
    await client.aclose()
    await app.state.engine.dispose()


async def add_sandbox(made: Factory, org_id: str, name: str) -> str:
    box = make_sandbox(org_id, name).model_copy(update={"egress_allowlist": RULES})
    async with UnitOfWork(made) as uow:
        await uow.sandboxes.add(box)
        await uow.commit()
    return box.id


def details(row: AuditEvent) -> dict[str, Any]:
    assert set(row.details) == CONTENT_KEYS
    return dict(row.details)


# --- scenario 1: the row counts are the tally ---------------------------------------------------


async def test_the_row_of_a_window_holds_exactly_what_the_tally_decided(rig: Rig) -> None:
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
    await rig.heartbeats_until(LIVE_PAST_W1)
    closed = await rig.close()

    assert (closed.rows, closed.buckets, closed.failed) == (2, 2, ())
    rows = await rig.rows()
    assert set(rows) == {live, second}
    first = details(rows[live])
    assert first["allowed"] == sealed[live].allowed == 3
    assert first["dropped"] == sealed[live].dropped == 1
    assert first["denied"] == {"allowlist": 2, "cap_sandbox": 1, "other": 1}
    assert first["cap_hits"] == 1 and first["unknown"] == 0  # "other" is a per-sandbox class
    assert (first["carried"], first["carried_from"], first["lost"]) == (0, None, 0)
    assert first["complete"] is True
    fixed = rows[live]  # decision 22: a system actor, no actor id, the sandbox as target
    actor = (fixed.actor_type, fixed.actor_id, fixed.target_type)
    assert actor == (ActorType.SYSTEM, None, "sandbox")
    assert fixed.outcome == AuditOutcome.SUCCESS
    assert (first["window_start"], first["window_end"]) == (W1[0].isoformat(), W1[1].isoformat())
    other = details(rows[second])
    assert (other["allowed"], other["denied"], other["complete"]) == (5, {}, True)
    assert await buckets(rig.factory) == {}
    assert await rig.chain_findings() == []
    assert (await rig.close()).rows == 0  # a second pass writes nothing more
    rig.assert_every_answer_signed({200})


# --- scenario 2: a refused body ---------------------------------------------------------------


async def test_a_body_the_api_refuses_with_a_signed_reject_makes_the_row_incomplete(
    rig: Rig,
) -> None:
    live = rig.world.live
    rig.decide(live, "allowed", 3)
    await rig.tick()  # one acknowledged body: the api knows this proxy process (decision 1)
    instance = rig.client.instance
    rig.decide(live, "allowed", 4)
    rig.corrupt_next = True

    await rig.tick()

    assert rig.gate.answers[-1] == (422, True)  # a signed reject, decided by its body
    assert rig.client.queue.ledger.unattributed == 4  # the whole body, never per sandbox
    assert rig.client.queue.ledger.counts == {}
    refused = await rig.reporter(instance)
    assert refused.loss_events == 1 and refused.loss_unattributed == 0  # the api's own mark
    assert any(since < W1[1] and until >= W1[0] for since, until in refused.loss_intervals)

    await rig.heartbeats_until(LIVE_PAST_W1)  # the ledger body goes first, then heartbeats
    stored = await rig.reporter(instance)
    assert stored.loss_unattributed == 4 and stored.ended_at is None
    assert stored.acked_until - timedelta(seconds=65) >= W1[1]  # not silent: rule d is out
    await rig.close()

    row = details((await rig.rows())[live])
    assert row["allowed"] == 3  # the refused body counted nothing
    assert row["lost"] == 0  # its decisions are unattributed, not per sandbox
    assert row["complete"] is False  # rule c: a stored loss interval touches the window
    assert await rig.chain_findings() == []
    rig.assert_every_answer_signed({200, 422})


# --- scenario 3: a second sender under the client's instance id -------------------------------


async def test_a_conflict_moves_the_body_to_lost_and_no_decision_is_counted_twice(
    rig: Rig,
) -> None:
    live = rig.world.live
    rig.decide(live, "allowed", 3)
    await rig.tick()
    old_instance = rig.client.instance
    rig.clocks.advance(60)
    other_sender = encode_report(report(2, [entry(live, allowed=7)], instance=old_instance))
    async with httpx.AsyncClient(transport=rig.gate, base_url="http://api.test") as sender:
        answer = await sender.post(
            REPORT_PATH, content=other_sender,
            headers={AUTH: sign(other_sender, rig.clocks.wall), "Content-Type": "application/json"},
        )  # fmt: skip
    assert answer.status_code == 200  # seq 2 of the old instance: counted for the other sender
    rig.decide(live, "allowed", 4)  # the client's own seq 2 body, which is now a conflict

    await rig.tick()

    assert rig.client.instance != old_instance  # a new instance at seq 1
    assert rig.client.queue.ledger.empty  # the ledger body already went out under it
    await rig.heartbeats_until(LIVE_PAST_W1)
    await rig.close()

    row = details((await rig.rows())[live])
    assert row["allowed"] == 3 + 7  # the conflicted body's 4 are in no decision count
    assert row["lost"] == 4  # they arrive as lost, under the new instance
    assert row["complete"] is False
    assert await rig.chain_findings() == []
    rig.assert_every_answer_signed({200})


# --- scenario 4: the queue overflows while the api is unreachable -------------------------------


async def test_a_discarded_body_of_an_unreachable_api_makes_its_window_row_incomplete(
    rig: Rig,
) -> None:
    live = rig.world.live
    pad = await add_sandbox(rig.factory, rig.world.org, "pad")
    later = await add_sandbox(rig.factory, rig.world.org, "later")
    rig.gate.up = False
    rig.decide(pad, "allowed", 2)
    await rig.tick()  # this body is in flight from now on: it is never discarded
    rig.decide(live, "allowed", 3)  # the first entry of the body that will be discarded
    for n in range(32800):
        rig.decide(f"f{n:05d}")
    await rig.tick()
    for n in range(32800):
        rig.decide(f"g{n:05d}")
    await rig.tick()  # 65601 waiting entries: past the real MAX_WAITING_ENTRIES
    assert rig.client.queue.ledger.counts[live] == 3  # its body went into the ledger
    rig.clocks.to(T0 + 32 * MINUTE)  # the next window
    rig.decide(later, "allowed")
    await rig.tick(0)
    assert rig.gate.answers == []  # nothing reached the api

    rig.gate.up = True
    await rig.tick(9 * 60)  # contact returns at 41 min: the queue drains in this one tick
    assert rig.client.queue.empty
    stored = await rig.reporter(rig.client.instance)  # the ledger body's own loss interval
    assert any(  # touches the earlier window
        since < W1[1] and until >= W1[0] for since, until in stored.loss_intervals
    )
    closed = await rig.close(rig.clocks.now())  # between the drain and the client's next seal
    await rig.tick()

    rows = await rig.rows()
    assert set(rows) == {pad, live}  # "later" is in the next window, still open
    discarded = details(rows[live])
    assert (discarded["allowed"], discarded["lost"]) == (0, 3)
    assert discarded["complete"] is False
    assert details(rows[pad])["allowed"] == 2
    assert closed.rows == 2 and await rig.chain_findings() == []
    rig.assert_every_answer_signed({200})

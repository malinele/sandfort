# ruff: noqa: F401, F811  (the fixtures imported by name are used by name)
"""B5 phase 2b: body caps, timeouts, places and 503s of the report route (design note 4.3)."""

import asyncio
import time
from typing import Any

import pytest
from fastapi import FastAPI
from sqlalchemy.exc import OperationalError

from sandfort.api.egress_report_guard import report_guard
from sandfort.api.routes import egress_report
from sandfort.db.repositories.egress_summary import SqlEgressSummaryRepository
from sandfort.db.repositories.egress_watermarks import EgressLockTimeout
from sandfort.egress.policy_wire import request_key, sign_request
from sandfort.egress.report_wire import MAX_BODY_BYTES, encode_report
from sandfort.services.egress_reports import ReportApplier, ReportApplyBusy
from test_egress_report_apply_b5 import World, entry, report, reporter
from test_egress_report_route_b5 import (
    SECRET,
    AppFactory,
    assert_unsigned,
    call,
    make_app,
    ready,
    sign,
)

CHUNK = 64 * 1024
WAIT_S = 5
POLICY_PATH = "/internal/egress/v1/policies"


async def until(condition: Any, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > deadline:
            pytest.fail("condition not reached")
        await asyncio.sleep(0.005)


# --- the body read --------------------------------------------------------------------------


async def test_a_declared_length_over_the_cap_is_413_before_any_read(
    ready: tuple[FastAPI, World],
) -> None:
    app, _ = ready
    body = b"x" * (MAX_BODY_BYTES + 1)

    assert_unsigned(await call(app, body, sign(body)), 413)
    assert report_guard(app).body_reads.in_use == 0


async def test_a_2_mib_body_without_a_length_is_cut_after_256_kib(
    ready: tuple[FastAPI, World],
) -> None:
    app, _ = ready
    body = b"x" * (2 * 1024 * 1024)
    chunks = [body[i : i + CHUNK] for i in range(0, len(body), CHUNK)]

    wire = await call(app, body, sign(body), chunks=chunks, length=False)

    assert_unsigned(wire, 413, reads=None)
    assert wire.bytes <= MAX_BODY_BYTES + CHUNK
    assert report_guard(app).body_reads.in_use == 0


async def test_a_streamed_body_of_exactly_the_cap_is_read_whole_and_one_byte_more_is_413(
    ready: tuple[FastAPI, World],
) -> None:
    app, _ = ready
    exact = b"x" * MAX_BODY_BYTES  # not a report: read whole, it fails the parse, not the size
    over = exact + b"x"

    whole = await call(app, exact, sign(exact), chunks=split(exact), length=False)
    cut = await call(app, over, sign(over), chunks=split(over), length=False)

    assert whole.status == 422 and whole.bytes == MAX_BODY_BYTES
    assert_unsigned(cut, 413, reads=None)


def split(body: bytes) -> list[bytes]:
    return [body[i : i + CHUNK] for i in range(0, len(body), CHUNK)]


def test_the_body_read_limit_is_10_s() -> None:
    assert egress_report.BODY_READ_TIMEOUT_S == 10


async def test_a_stalled_body_read_ends_with_408(
    ready: tuple[FastAPI, World], monkeypatch: pytest.MonkeyPatch
) -> None:
    app, _ = ready
    monkeypatch.setattr(egress_report, "BODY_READ_TIMEOUT_S", 0.2)
    body = encode_report(report(1))
    started = time.monotonic()

    wire = await asyncio.wait_for(call(app, body, sign(body), chunks=[body[:10]], stall=True), 5)

    assert_unsigned(wire, 408, reads=None)
    assert time.monotonic() - started < 2
    assert report_guard(app).body_reads.in_use == 0


async def test_the_seventeenth_body_read_gets_503_and_reads_nothing(
    ready: tuple[FastAPI, World],
) -> None:
    app, _ = ready
    guard = report_guard(app)
    stalled = []
    for n in range(16):
        body = encode_report(report(1, nonce=f"bm9uY2U{n}"))
        stalled.append(asyncio.ensure_future(call(app, body, sign(body), stall=True)))
    await until(lambda: guard.body_reads.in_use == 16)

    body = encode_report(report(1, nonce="c2V2ZW50ZWVu"))
    assert_unsigned(await call(app, body, sign(body)), 503)

    for task in stalled:
        task.cancel()
    await asyncio.gather(*stalled, return_exceptions=True)
    assert guard.body_reads.in_use == 0


async def test_a_header_fresh_at_the_start_and_stale_after_the_read_is_401(
    ready: tuple[FastAPI, World], monkeypatch: pytest.MonkeyPatch
) -> None:
    app, _ = ready
    now = int(time.time())
    clock = iter([now, now + 31])
    monkeypatch.setattr(egress_report, "wall_seconds", lambda: next(clock, now + 31))
    body = encode_report(report(1))

    wire = await call(app, body, sign(body, now))

    assert_unsigned(wire, 401, reads=None)
    assert await reporter(app.state.session_factory) is None
    assert report_guard(app).body_reads.in_use == 0


# --- applies -------------------------------------------------------------------------------


async def test_the_fifth_apply_gets_503_and_every_place_comes_back(
    ready: tuple[FastAPI, World], monkeypatch: pytest.MonkeyPatch
) -> None:
    app, _ = ready
    guard = report_guard(app)
    release = asyncio.Event()
    original = ReportApplier.apply

    async def held(self: ReportApplier, body: Any, at: Any) -> Any:
        await release.wait()
        return await original(self, body, at)

    monkeypatch.setattr(ReportApplier, "apply", held)
    running = []
    for n in range(4):
        body = encode_report(report(1, instance=f"inst-{n}"))
        running.append(asyncio.ensure_future(call(app, body, sign(body))))
    await until(lambda: guard.applies.in_use == 4)

    fifth = encode_report(report(1, instance="inst-5"))
    try:  # a regressed limit holds the fifth too: fail after WAIT_S instead of hanging
        assert_unsigned(await asyncio.wait_for(call(app, fifth, sign(fifth)), WAIT_S), 503,
                        reads=None)
        assert guard.body_reads.in_use == 0  # the fifth gave its body read place back
    finally:
        release.set()
    wires = await asyncio.wait_for(asyncio.gather(*running), WAIT_S)
    assert [wire.status for wire in wires] == [200] * 4
    assert guard.applies.in_use == 0


@pytest.mark.parametrize(
    "error",
    [
        EgressLockTimeout("held"),
        OperationalError("SELECT 1", {}, Exception("database is down")),
        ReportApplyBusy("held"),
    ],
)
async def test_a_lock_timeout_or_a_database_error_is_an_unsigned_503(
    ready: tuple[FastAPI, World], monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    app, world = ready

    async def failing(self: Any) -> Any:
        raise error

    monkeypatch.setattr(SqlEgressSummaryRepository, "read_watermarks_shared", failing)
    body = encode_report(report(1, [entry(world.live, allowed=1)]))

    assert_unsigned(await call(app, body, sign(body)), 503, reads=None)
    assert report_guard(app).applies.in_use == 0
    assert await reporter(world.factory) is None


async def test_an_unexpected_error_still_gives_the_apply_place_back(
    ready: tuple[FastAPI, World], monkeypatch: pytest.MonkeyPatch
) -> None:
    app, _ = ready

    async def broken(self: Any, body: Any, at: Any) -> Any:
        raise RuntimeError("bug")

    monkeypatch.setattr(ReportApplier, "apply", broken)
    body = encode_report(report(1))
    with pytest.raises(RuntimeError):
        await call(app, body, sign(body))
    assert report_guard(app).applies.in_use == 0 and report_guard(app).body_reads.in_use == 0


@pytest.mark.parametrize("case", ["401", "413"])
async def test_the_body_read_place_comes_back_after_a_refusal(
    ready: tuple[FastAPI, World], case: str
) -> None:
    app, _ = ready
    body = encode_report(report(1))
    if case == "401":
        wire = await call(app, body + b" ", sign(body), length=False)
    else:
        big = b"y" * (MAX_BODY_BYTES + 10)
        wire = await call(app, big, sign(big), chunks=[big[:CHUNK], big[CHUNK:]], length=False)
    assert wire.status == int(case)
    assert report_guard(app).body_reads.in_use == 0


# --- the auth-failure limiter -------------------------------------------------------------


async def test_unsigned_reports_never_lock_the_address_out_of_the_policy_route(
    make_app: AppFactory,
) -> None:
    app = make_app(auth_failure_limit_per_minute=5)
    body = encode_report(report(1))
    for _ in range(100):
        assert (await call(app, body, None, client="10.0.0.9")).status == 401
    policy = b'{"nonce":"bm9uY2U","sandbox_ids":["sbx_x"]}'
    header = sign_request(request_key(SECRET), policy, int(time.time()), POLICY_PATH)
    token = "Bearer" + " " + "not-a-key"  # an Authorization header makes the limiter look

    wire = await call(app, policy, header, path=POLICY_PATH, client="10.0.0.9",
                      extra=[("authorization", token)])

    assert wire.status == 200

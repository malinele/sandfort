"""B5 phase 4 (design note 4.2, decision 29, integrator notes 4 to 6): how the client reads answers.

Only a MAC-verified answer body for the request in flight changes state, whatever the status
code says. An ack for the seq in flight resolves it, a signed reject moves the body to
``unattributed_lost`` and a signed conflict moves it to the lost ledger per sandbox under a new
instance. Everything else is sent again under the same seq with a fresh nonce, without limit.
"""

import asyncio
import logging
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

import httpx
import pytest
from tests.test_egress_report_client_b5 import (
    SECRET,
    Answer,
    Clock,
    FakeApi,
    ScriptedTally,
    ack,
    make_client,
    now,
    plain,
    reject,
    signed,
    snap,
    unsigned,
)

from sandfort.egress import report_answers
from sandfort.egress.report_ack import encode_report_ack
from sandfort.egress.report_answers import Outcome, decide
from sandfort.egress.report_client import PROBE_INTERVAL_S, REJECTS_FOR_PROBE
from sandfort.egress.report_wire import (
    REPORT_PATH,
    Report,
    report_request_key,
    report_response_key,
    sign_report_response,
)
from sandfort.egress.summary import SandboxCounts

POISON = {"sbx_poison": SandboxCounts(2, 1, {"port": 3})}


def _bad_signature(request: httpx.Request, report: Report) -> httpx.Response:
    body = encode_report_ack(report.seq, True, False)
    other = sign_report_response(report_response_key("other-secret"), request.content, body, now())
    return httpx.Response(200, content=body, headers={"X-Sandfort-Egress-Signature": other})


def _no_signature(request: httpx.Request, report: Report) -> httpx.Response:
    return httpx.Response(200, content=encode_report_ack(report.seq, True, False))


def _timeout(request: httpx.Request, report: Report) -> httpx.Response:
    raise httpx.ReadTimeout("slow", request=request)


def _over_cap(request: httpx.Request, report: Report) -> httpx.Response:
    return signed(request, encode_report_ack(report.seq, True, False) + b" " * 200)


async def _ticks(api: FakeApi, n: int, *, step: float = 60.0) -> list[int]:
    clock = Clock()
    client = make_client(api, ScriptedTally(clock, [snap(plain(1), 940.0, 1000.0)]))
    for _ in range(n):
        await client.tick()
        clock.now += step
    await client.aclose()
    return api.seqs


@pytest.mark.parametrize("status", [401, 404, 415, 422, 429, 503])
async def test_an_unsigned_answer_keeps_the_body_and_its_seq(status: int) -> None:
    api = FakeApi(script=[unsigned(status)])

    seqs = await _ticks(api, 3)

    assert seqs == [1, 1, 2]  # resent under seq 1 and acked, then the next heartbeat as seq 2
    assert api.reports[0].nonce != api.reports[1].nonce
    assert api.reports[0].sandboxes == api.reports[1].sandboxes


async def test_bodies_are_sent_again_without_limit() -> None:
    api = FakeApi(script=[unsigned(503)] * 40)

    seqs = await _ticks(api, 41)

    assert seqs[:41] == [1] * 41
    assert len({report.nonce for report in api.reports}) == len(api.reports)


@pytest.mark.parametrize(
    "answer",
    [_bad_signature, _no_signature, ack(seq=7), unsigned(200, b'{"seq":1,"applied":true}'),
     _timeout, _over_cap],
    ids=["bad_signature", "no_signature", "ack_for_another_seq", "unverifiable_200", "timeout",
         "over_the_cap"],
)  # fmt: skip
async def test_anything_but_a_verified_answer_for_the_seq_is_sent_again(answer: Answer) -> None:
    api = FakeApi(script=[answer])

    seqs = await _ticks(api, 2)

    assert seqs[:2] == [1, 1]
    assert api.reports[0].sandboxes == api.reports[1].sandboxes


async def test_a_signed_ack_sent_with_status_422_is_an_ack() -> None:
    api = FakeApi(script=[ack(422)])

    assert await _ticks(api, 2) == [1, 2]


async def test_a_signed_reject_sent_with_status_200_is_a_reject() -> None:
    api = FakeApi(script=[reject(200)])

    seqs = await _ticks(api, 2)

    assert seqs == [1, 1]  # the reject did not advance the seq: the ledger body takes seq 1
    assert api.reports[1].unattributed_lost == 1


async def test_a_rejected_body_comes_back_only_as_unattributed_lost() -> None:
    api, clock = FakeApi(script=[reject()]), Clock()
    tally = ScriptedTally(clock, [snap(POISON, 940.0, 1000.0)])
    client = make_client(api, tally)

    await client.tick()
    for _ in range(3):
        clock.now += 60
        await client.tick()

    assert api.reports[1].unattributed_lost == 6
    assert api.reports[1].lost_age_s >= 1060 - 940
    assert all(e.sandbox_id != "sbx_poison" for r in api.reports[1:] for e in r.sandboxes)
    await client.aclose()


async def test_three_rejects_start_the_probe_state_and_an_ack_ends_it() -> None:
    api, clock = FakeApi(script=[reject()] * (REJECTS_FOR_PROBE + 1)), Clock()
    client = make_client(api, ScriptedTally(clock, [snap(plain(1), 940.0, 1000.0)]))
    for _ in range(REJECTS_FOR_PROBE):
        await client.tick()
        clock.now += 60
    assert client.reject_state
    sent = len(api.reports)

    for _ in range(4):  # 240 s: no probe before 300 s have passed
        await client.tick()
        clock.now += 60
    probes_before = len(api.reports) - sent
    clock.now += PROBE_INTERVAL_S
    await client.tick()  # this probe is rejected again
    clock.now += 60
    await client.tick()  # under 300 s since the last probe
    clock.now += PROBE_INTERVAL_S
    await client.tick()  # acked: the state ends

    assert probes_before <= 1
    assert len(api.reports) - sent <= 3
    assert not client.reject_state
    await client.aclose()


async def test_in_the_probe_state_sealed_tallies_go_straight_to_the_ledger() -> None:
    api, clock = FakeApi(script=[reject()] * REJECTS_FOR_PROBE), Clock()
    tally = ScriptedTally(clock, [snap(plain(1), 900.0, 940.0)] * 1 + [snap({}, 940, 1000)] * 2)
    client = make_client(api, tally)
    for _ in range(REJECTS_FOR_PROBE):
        await client.tick()
        clock.now += 60
    tally.snapshots.append(snap(plain(2, "late"), 1180.0, 1240.0))

    await client.tick()

    assert set(client.queue.ledger.counts) == set(plain(2, "late"))
    assert client.queue.waiting == ()
    await client.aclose()


async def test_a_signed_conflict_moves_the_body_to_lost_under_a_new_instance_at_seq_1() -> None:
    api, clock = FakeApi(script=[ack(), ack(conflict=True)]), Clock()
    tally = ScriptedTally(clock, [snap(plain(1, "a"), 880, 940), snap(POISON, 940.0, 1000.0)])
    client = make_client(api, tally)
    await client.tick()
    old = client.instance
    clock.now += 60

    await client.tick()  # the conflict, then the ledger body under the new instance

    assert client.instance != old
    assert [(r.instance == old, r.seq) for r in api.reports] == [(True, 1), (True, 2), (False, 1)]
    ledger = api.reports[2]
    assert [(e.sandbox_id, e.allowed, e.lost) for e in ledger.sandboxes] == [("sbx_poison", 0, 6)]
    assert ledger.lost_age_s >= 1060 - 940
    assert all(r.sandboxes != api.reports[1].sandboxes for r in api.reports[2:])
    await client.aclose()


async def test_an_api_that_answers_conflict_to_everything_gets_two_sends_a_tick() -> None:
    api, clock = FakeApi(script=[ack(conflict=True)] * 50), Clock()
    client = make_client(api, ScriptedTally(clock, [snap(POISON, 940.0, 1000.0)]))

    await asyncio.wait_for(client.tick(), 5)

    assert len(api.reports) == 2  # the conflicted body, then the ledger body under the new instance
    await client.aclose()


async def test_the_failure_log_holds_the_status_code_and_no_answer_text(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="sandfort.egress")
    api = FakeApi(script=[unsigned(503, b"ANSWER-TEXT-FROM-THE-API")] * 5)

    await _ticks(api, 5, step=1.0)

    lines = [m for m in caplog.messages if "egress report" in m]
    assert len(lines) == 1  # one line per minute while reports fail
    assert "503" in lines[0]
    assert "ANSWER-TEXT" not in caplog.text


def test_decide_reads_the_verified_body_never_the_status() -> None:
    request = b'{"request":1}'
    key = report_response_key(SECRET)
    body = encode_report_ack(4, True, False)
    header = sign_report_response(key, request, body, now())

    assert decide(key, header, request, body, 4, now()) is Outcome.ACKED
    assert decide(key, header, request, body, 5, now()) is Outcome.RETRY
    assert decide(key, None, request, body, 4, now()) is Outcome.RETRY
    assert decide(key, header, request, None, 4, now()) is Outcome.RETRY
    assert decide(key, header, b"other", body, 4, now()) is Outcome.RETRY


def test_a_parser_fault_that_is_not_a_wire_error_is_never_turned_into_a_resend(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    request, key = b'{"request":1}', report_response_key(SECRET)
    body = encode_report_ack(4, True, False)
    header = sign_report_response(key, request, body, now())

    def broken(raw: bytes) -> object:
        raise ValueError("a bug in the parser, not an answer outside the wire shape")

    monkeypatch.setattr(report_answers, "parse_report_ack", broken)

    with pytest.raises(ValueError, match="a bug in the parser"):
        decide(key, header, request, body, 4, now())


DRIP_S = 0.1
BUDGET_S = 1.0
type Serve = Callable[[asyncio.StreamWriter], Awaitable[None]]


@asynccontextmanager
async def _answering(serve: Serve) -> AsyncIterator[str]:
    """A loopback api that reads the request head and answers with ``serve``."""
    tasks: set[asyncio.Task[object]] = set()

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        tasks.add(asyncio.current_task())  # type: ignore[arg-type]
        try:
            await reader.readuntil(b"\r\n\r\n")
            await serve(writer)
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.transport.abort()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    try:
        yield f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}{REPORT_PATH}"
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        server.close()
        await server.wait_closed()


async def _drip(writer: asyncio.StreamWriter, data: bytes) -> None:
    for index in range(len(data)):
        writer.write(data[index : index + 1])
        await writer.drain()
        await asyncio.sleep(DRIP_S)


async def _drip_body(writer: asyncio.StreamWriter) -> None:
    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
    await _drip(writer, b"x" * 100)


async def _drip_head(writer: asyncio.StreamWriter) -> None:
    await _drip(writer, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Pad: dripping\r\n\r\nok")


async def _eight_mib_chunked(writer: asyncio.StreamWriter) -> None:
    writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
    chunk = b"%x\r\n" % 65536 + b"y" * 65536 + b"\r\n"
    for _ in range(128):
        writer.write(chunk)
        await writer.drain()
    writer.write(b"0\r\n\r\n")
    await writer.drain()


async def _post(url: str) -> tuple[report_answers.Answer, float]:
    request = b'{"request":1}'
    async with httpx.AsyncClient(trust_env=False, follow_redirects=False) as http:
        started = time.monotonic()
        async with asyncio.timeout(3 * BUDGET_S):  # the guard of this test, never the budget
            answer = await report_answers.post_report(
                http, url, report_request_key(SECRET), request, now(), BUDGET_S
            )
        elapsed = time.monotonic() - started
    outcome = decide(report_response_key(SECRET), answer.signature, request, answer.body, 1, now())
    assert outcome is Outcome.RETRY  # send again
    return answer, elapsed


@pytest.mark.parametrize("serve", [_drip_body, _drip_head], ids=["answer_body", "answer_head"])
async def test_a_dripped_answer_ends_at_the_report_timeout(serve: Serve) -> None:
    async with _answering(serve) as url:
        answer, elapsed = await _post(url)

    assert answer.error == "TimeoutError"
    assert BUDGET_S - 0.05 <= elapsed < BUDGET_S + 0.5


async def test_an_8_mib_chunked_answer_over_a_socket_stops_at_the_answer_cap() -> None:
    async with _answering(_eight_mib_chunked) as url:
        answer, elapsed = await _post(url)

    assert (answer.status, answer.body, answer.error) == (200, None, "oversized answer")
    assert elapsed < 0.5

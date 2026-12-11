"""B5 phase 4 (design note 4.2, decision 29): the proxy report client against a fake api.

The fake api is an ``httpx.MockTransport``. It answers each report with a signed ack unless a
test scripts another answer. The tally is scripted too, so a test decides what every seal
returns. Hermetic: no sockets.
"""

import asyncio
import base64
import logging
from collections.abc import Callable
from dataclasses import dataclass, field

import httpx
import pytest

from sandfort.egress import report_client
from sandfort.egress.proxy_limits import ProxyConfig
from sandfort.egress.report_ack import encode_report_ack, encode_report_reject
from sandfort.egress.report_client import ReportClient, new_instance_id
from sandfort.egress.report_wire import (
    AUTH_HEADER,
    REPORT_PATH,
    SIGNATURE_HEADER,
    Report,
    ReportWireError,
    parse_report,
    report_request_key,
    report_response_key,
    sign_report_response,
    verify_report_request,
)
from sandfort.egress.summary import SandboxCounts, TallySnapshot

SECRET = "report-client-test-secret"
BASE = "http://api.test"

type Answer = Callable[[httpx.Request, Report], httpx.Response]


def signed(request: httpx.Request, body: bytes, status: int = 200) -> httpx.Response:
    signature = sign_report_response(report_response_key(SECRET), request.content, body, now())
    return httpx.Response(status, content=body, headers={SIGNATURE_HEADER: signature})


def ack(status: int = 200, *, conflict: bool = False, seq: int | None = None) -> Answer:
    def answer(request: httpx.Request, report: Report) -> httpx.Response:
        body = encode_report_ack(report.seq if seq is None else seq, not conflict, conflict)
        return signed(request, body, status)

    return answer


def reject(status: int = 422) -> Answer:
    return lambda request, report: signed(request, encode_report_reject(), status)


def unsigned(status: int, text: bytes = b"") -> Answer:
    return lambda request, report: httpx.Response(status, content=text)


def now() -> int:
    import time

    return int(time.time())


@dataclass
class FakeApi:
    """Records every report and answers from ``script`` (then with a signed ack)."""

    script: list[Answer] = field(default_factory=list)
    requests: list[httpx.Request] = field(default_factory=list)
    reports: list[Report] = field(default_factory=list)
    hold: asyncio.Event | None = None
    active: int = 0
    most_active: int = 0

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        self.active += 1
        self.most_active = max(self.most_active, self.active)
        try:
            self.requests.append(request)
            report = parse_report(request.content)
            self.reports.append(report)
            if self.hold is not None:
                await self.hold.wait()
            answer = self.script.pop(0) if self.script else ack()
            return answer(request, report)
        finally:
            self.active -= 1

    @property
    def seqs(self) -> list[int]:
        return [report.seq for report in self.reports]


class Clock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


class ScriptedTally:
    """Returns the scripted snapshots, then empty tallies that start where the last one ended."""

    def __init__(self, clock: Clock, snapshots: list[TallySnapshot] | None = None) -> None:
        self.clock, self.snapshots, self.stop_late = clock, list(snapshots or []), 0
        self.started_at, self.frozen = clock(), False

    def seal(self) -> TallySnapshot:
        snapshot = self.snapshots.pop(0) if self.snapshots else None
        if snapshot is None:
            snapshot = TallySnapshot({}, 0, self.started_at, self.clock())
        self.started_at = snapshot.sealed_at or self.clock()
        return snapshot

    def freeze_and_seal(self) -> TallySnapshot:
        snapshot = self.seal()
        self.frozen = True
        return snapshot


def snap(
    counts: dict[str, SandboxCounts], start: float, end: float, lost: int = 0
) -> TallySnapshot:
    return TallySnapshot(counts, lost, start, end)


def plain(n: int, prefix: str = "sbx_") -> dict[str, SandboxCounts]:
    return {f"{prefix}{i:05d}": SandboxCounts(1, 0, {}) for i in range(n)}


def make_client(
    api: FakeApi, tally: ScriptedTally, *, timeout_s: float = 5.0, **kwargs: object
) -> ReportClient:
    return ReportClient(
        tally,
        base_url=BASE,
        secret=SECRET,
        interval_s=60,
        timeout_s=timeout_s,
        transport=httpx.MockTransport(api),
        clock=tally.clock,
        **kwargs,  # type: ignore[arg-type]
    )


async def test_a_request_is_signed_json_without_an_authorization_header() -> None:
    api, clock = FakeApi(), Clock()
    client = make_client(api, ScriptedTally(clock, [snap(plain(2), 940.0, 1000.0)]))

    await client.tick()

    (request,) = api.requests
    assert request.method == "POST"
    assert str(request.url) == BASE + REPORT_PATH
    assert request.headers["Content-Type"] == "application/json"
    assert "Authorization" not in request.headers
    assert request.headers["Accept-Encoding"] == "identity"
    header = request.headers[AUTH_HEADER]
    assert verify_report_request(report_request_key(SECRET), header, request.content, now())
    assert api.reports[0].instance == client.instance
    await client.aclose()


def test_the_client_uses_the_report_timeout_and_the_policy_url_base() -> None:
    config = ProxyConfig(
        host="127.0.0.1",
        port=0,
        secret=SECRET,
        policy_url=BASE + "/",
        policy_timeout_s=2,
        report_s=30,
        report_timeout_s=7,
    )

    client = ReportClient.from_config(config, ScriptedTally(Clock()))

    assert client is not None
    assert (client.timeout_s, client.url, client.interval_s) == (7, BASE + REPORT_PATH, 30)


async def test_each_request_carries_the_report_timeout() -> None:
    api = FakeApi()
    client = make_client(api, ScriptedTally(Clock()), timeout_s=7.0)

    await client.tick()

    assert api.requests[0].extensions["timeout"]["read"] == 7.0
    await client.aclose()


def test_no_client_is_built_when_reports_are_off() -> None:
    config = ProxyConfig(host="127.0.0.1", port=0, secret=SECRET, policy_url=BASE, report_s=0)

    assert ReportClient.from_config(config, ScriptedTally(Clock())) is None


async def test_3000_entries_go_out_as_three_bodies_under_successive_seq_in_one_tick() -> None:
    api, clock = FakeApi(), Clock()
    client = make_client(api, ScriptedTally(clock, [snap(plain(3000), 940.0, 1000.0)]))

    await client.tick()

    assert api.seqs == [1, 2, 3]
    assert [len(report.sandboxes) for report in api.reports] == [1024, 1024, 952]
    assert client.queue.empty
    await client.aclose()


async def test_never_two_bodies_in_flight() -> None:
    api, clock = FakeApi(hold=asyncio.Event()), Clock()
    client = make_client(api, ScriptedTally(clock, [snap(plain(1), 940.0, 1000.0)]))

    first = asyncio.create_task(client.tick())
    second = asyncio.create_task(client.tick())
    for _ in range(20):
        await asyncio.sleep(0)
    assert api.active == 1
    api.hold.set()  # type: ignore[union-attr]
    await asyncio.gather(first, second)

    assert api.most_active == 1
    await client.aclose()


async def test_a_heartbeat_for_an_empty_tally_and_an_empty_queue() -> None:
    api, clock = FakeApi(), Clock()
    client = make_client(api, ScriptedTally(clock, [snap({}, 940.0, 1000.0)]))

    await client.tick()

    (report,) = api.reports
    assert (report.sandboxes, report.unattributed_lost, report.span_s) == ((), 0, 60)
    await client.aclose()


async def test_no_heartbeat_while_a_body_waits() -> None:
    api, clock = FakeApi(script=[unsigned(503)]), Clock()
    tally = ScriptedTally(clock, [snap(plain(1), 940.0, 1000.0), snap({}, 1000.0, 1060.0)])
    client = make_client(api, tally)

    await client.tick()
    clock.now = 1060.0
    await client.tick()

    assert api.seqs == [1, 1]
    assert [len(report.sandboxes) for report in api.reports] == [1, 1]
    assert client.queue.empty
    await client.aclose()


async def test_the_next_waiting_body_goes_out_right_after_an_ack() -> None:
    api, clock = FakeApi(script=[unsigned(503)]), Clock()
    tally = ScriptedTally(clock, [snap(plain(1, "a"), 900, 960), snap(plain(1, "b"), 960, 1000)])
    client = make_client(api, tally)
    await client.tick()  # a is not acknowledged, b is sealed later

    await client.tick()

    assert api.seqs == [1, 1, 2]
    await client.aclose()


@pytest.mark.parametrize(
    "counts",
    [
        SandboxCounts(10**9 + 1, 0, {}),
        SandboxCounts(0, 0, {f"c{chr(97 + i % 26)}{chr(97 + i // 26)}": 1 for i in range(65)}),
    ],
    ids=["count_above_1e9", "65_classes"],
)
async def test_an_entry_outside_a_wire_limit_never_stops_the_loop(counts: SandboxCounts) -> None:
    api, clock = FakeApi(), Clock()
    tally = ScriptedTally(clock, [snap({"sbx_big": counts}, 900.0, 1000.0)])
    client = ReportClient(
        tally,
        base_url=BASE,
        secret=SECRET,
        interval_s=0.01,
        timeout_s=5,
        transport=httpx.MockTransport(api),
        clock=clock,
    )

    client.start()
    for _ in range(500):
        if len(api.reports) >= 3:
            break
        await asyncio.sleep(0.01)

    assert len(api.reports) >= 3
    lost = [e.lost for r in api.reports[:3] for e in r.sandboxes if e.sandbox_id == "sbx_big"]
    assert sum(lost) == counts.total  # replaced by its lost total, a part above 1e9 in the ledger
    assert api.seqs[:3] == [1, 2, 3]
    assert client.running
    await client.aclose()
    assert not client.running


async def test_a_redirect_is_not_followed_and_the_body_is_sent_again() -> None:
    moved = httpx.Response(307, headers={"Location": BASE + "/elsewhere"})
    api, clock = FakeApi(script=[lambda request, report: moved]), Clock()
    client = make_client(api, ScriptedTally(clock, [snap(plain(1), 940.0, 1000.0)]))

    await client.tick()
    assert client.queue.in_flight is not None  # not acknowledged
    clock.now += 60
    await client.tick()

    assert [request.url.path for request in api.requests] == [REPORT_PATH, REPORT_PATH]
    assert api.seqs == [1, 1]
    await client.aclose()


async def test_an_unencodable_body_is_logged_once_a_minute(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    real = report_client.encode_report

    def unencodable(report: Report) -> bytes:
        if any(entry.allowed for entry in report.sandboxes):  # the lost-only ledger body encodes
            raise ReportWireError("over the size cap")
        return real(report)

    monkeypatch.setattr(report_client, "encode_report", unencodable)
    caplog.set_level(logging.INFO, logger="sandfort.egress")
    api, clock = FakeApi(), Clock()
    client = make_client(api, ScriptedTally(clock, [snap(plain(3000), 940.0, 1000.0)]))

    await asyncio.wait_for(client.tick(), 5)  # three bodies, none of them can be encoded

    lines = [m for m in caplog.messages if "could not be encoded" in m]
    assert len(lines) == 1
    assert SECRET not in caplog.text
    assert sum(report.unattributed_lost for report in api.reports) == 3000  # counted as lost
    await client.aclose()


class _FailingTally(ScriptedTally):
    def seal(self) -> TallySnapshot:
        raise RuntimeError("a fault in the tally")


async def test_a_fault_in_the_loop_is_logged_with_its_traceback_once_a_minute(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="sandfort.egress")
    tally, api = _FailingTally(Clock()), FakeApi()
    client = ReportClient(
        tally, base_url=BASE, secret=SECRET, interval_s=0.01, timeout_s=5,
        transport=httpx.MockTransport(api), clock=tally.clock,
    )  # fmt: skip

    client.start()
    await asyncio.sleep(0.2)  # many ticks, all within one minute of the fixed clock
    assert client.running
    await client.aclose()

    records = [r for r in caplog.records if r.name == "sandfort.egress"]
    assert len(records) == 1
    assert records[0].exc_info is not None
    assert "a fault in the tally" in caplog.text
    assert SECRET not in caplog.text


def test_an_instance_id_is_16_random_bytes_in_unpadded_base64url() -> None:
    first, second = new_instance_id(), new_instance_id()

    assert first != second
    assert len(first) == 22 and "=" not in first
    assert len(base64.urlsafe_b64decode(first + "==")) == 16

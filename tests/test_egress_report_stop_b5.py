"""B5 phase 4 (design note 4.2 stop, decision 32): the stop sequence of the proxy.

``stop_proxy`` closes the listener, waits at most ``STOP_HANDLER_WAIT_S`` for the handlers that
are not relaying and cancels the rest, seals and freezes the tally in one call, lets the report
client send what is left and a final heartbeat within the report timeout, and only then cuts the
tunnels, closes the proxy and waits for the server. Hermetic: a fake server and a fake api.
"""

import asyncio
import ipaddress
import logging
import time

import httpx
import pytest
from tests.test_egress_report_client_b5 import BASE, SECRET, FakeApi, ack, reject, unsigned

from sandfort.egress import summary
from sandfort.egress.admission import Seen
from sandfort.egress.metrics import EgressMetrics
from sandfort.egress.report_client import ReportClient
from sandfort.egress.stop_signal import STOP_HANDLER_WAIT_S, HandlerSet, stop_proxy
from sandfort.egress.summary import EgressTally
from sandfort.egress.tunnels import TunnelRecord, TunnelRegistry


class _Server:
    def __init__(self, events: list[str]) -> None:
        self.events, self.serving = events, True

    def close(self) -> None:
        self.serving = False
        self.events.append("close")

    async def wait_closed(self) -> None:
        self.events.append("wait_closed")


class _Proxy:
    def __init__(self, events: list[str]) -> None:
        self.events, self.handlers, self.tunnels = events, HandlerSet(), TunnelRegistry()

    async def aclose(self) -> None:
        self.events.append("aclose")


class _Tally(EgressTally):
    def __init__(self, events: list[str]) -> None:
        super().__init__(EgressMetrics())
        self.events = events

    def freeze_and_seal(self) -> summary.TallySnapshot:
        self.events.append("seal")
        return super().freeze_and_seal()


def _client(tally: EgressTally, api: FakeApi, timeout_s: float = 2.0) -> ReportClient:
    return ReportClient(
        tally,
        base_url=BASE,
        secret=SECRET,
        interval_s=60,
        timeout_s=timeout_s,
        transport=httpx.MockTransport(api),
    )


async def _handler(proxy: _Proxy, seen: Seen, seconds: float, events: list[str], name: str) -> None:
    proxy.handlers.add(seen)
    try:
        await asyncio.sleep(seconds)
    except asyncio.CancelledError:
        events.append(f"cancel {name}")
        raise
    finally:
        proxy.handlers.discard()


def _record(sandbox_id: str, task: "asyncio.Task[None]", terminated: bool) -> TunnelRecord:
    address = ipaddress.ip_address("192.0.2.9")
    return TunnelRecord(sandbox_id, "up.test", address, 443, 1, 2, 1, task, terminated)


async def _stop(
    events: list[str], api: FakeApi, *, wait_s: float = 0.2, timeout_s: float = 2.0
) -> tuple[bool, _Proxy, _Tally]:
    proxy, tally = _Proxy(events), _Tally(events)
    client = _client(tally, api, timeout_s)
    final = await stop_proxy(_Server(events), proxy, client, wait_s=wait_s)  # type: ignore[arg-type]
    return final, proxy, tally


def test_the_handler_wait_is_two_seconds() -> None:
    assert STOP_HANDLER_WAIT_S == 2.0


async def test_a_final_heartbeat_when_the_queue_was_empty_at_the_signal() -> None:
    events: list[str] = []
    api = FakeApi()

    final, _, _ = await _stop(events, api)

    assert final
    (report,) = api.reports
    assert (report.final, report.sandboxes, report.seq) == (True, (), 1)
    assert events == ["close", "seal", "aclose", "wait_closed"]


async def test_the_stop_seal_is_sent_before_the_final_heartbeat() -> None:
    events: list[str] = []
    proxy, tally, api = _Proxy(events), _Tally(events), FakeApi()
    tally.allowed(Seen(sandbox_id="sbx_a"))
    client = _client(tally, api)

    final = await stop_proxy(_Server(events), proxy, client, wait_s=0.2)  # type: ignore[arg-type]

    assert final
    sent = [(r.seq, r.final, len(r.sandboxes)) for r in api.reports]
    assert sent == [(1, False, 1), (2, True, 0)]


async def test_no_final_while_an_earlier_body_is_unacknowledged() -> None:
    events: list[str] = []
    proxy, tally = _Proxy(events), _Tally(events)
    tally.allowed(Seen(sandbox_id="sbx_a"))
    api = FakeApi(script=[unsigned(503)] * 100)
    started = time.monotonic()

    final = await stop_proxy(  # type: ignore[arg-type]
        _Server(events), proxy, _client(tally, api, timeout_s=1.0), wait_s=0.2
    )

    assert not final
    assert not any(report.final for report in api.reports)
    assert time.monotonic() - started < 0.2 + 1.0 + 0.5


async def test_no_final_after_a_count_past_the_stop_seal() -> None:
    events: list[str] = []
    proxy, tally = _Proxy(events), _Tally(events)
    tally.allowed(Seen(sandbox_id="sbx_a"))  # the stop seal body goes out ahead of the heartbeat

    def late_count(request: httpx.Request, report: object) -> httpx.Response:
        tally.allowed(Seen(sandbox_id="sbx_late"))  # counted while the stop seal body is in flight
        return ack()(request, report)  # type: ignore[arg-type]

    api = FakeApi(script=[late_count])

    final = await stop_proxy(_Server(events), proxy, _client(tally, api), wait_s=0.2)  # type: ignore[arg-type]

    assert not final
    assert tally.stop_late == 1
    assert [report.final for report in api.reports] == [False, False]
    assert all(e.sandbox_id != "sbx_late" for r in api.reports for e in r.sandboxes)


async def test_final_when_the_last_body_was_in_flight_at_the_signal_and_then_acked() -> None:
    events: list[str] = []
    proxy, tally = _Proxy(events), _Tally(events)
    api = FakeApi(hold=asyncio.Event())
    client = ReportClient(
        tally, base_url=BASE, secret=SECRET, interval_s=0.01, timeout_s=2.0,
        transport=httpx.MockTransport(api),
    )  # fmt: skip
    tally.allowed(Seen(sandbox_id="sbx_a"))
    client.start()
    while not api.reports:
        await asyncio.sleep(0.01)
    asyncio.get_running_loop().call_later(0.3, api.hold.set)  # type: ignore[union-attr]

    final = await stop_proxy(_Server(events), proxy, client, wait_s=0.2)  # type: ignore[arg-type]

    assert final
    assert api.reports[-1].final
    assert {r.seq for r in api.reports[:-1]} == {1}
    assert api.reports[-1].seq == 2


async def test_a_conflict_during_stop_switches_no_instance_and_sends_no_final() -> None:
    events: list[str] = []
    proxy, tally = _Proxy(events), _Tally(events)
    tally.allowed(Seen(sandbox_id="sbx_a"))
    client = _client(tally, FakeApi(script=[ack(conflict=True)]))
    instance = client.instance

    final = await stop_proxy(_Server(events), proxy, client, wait_s=0.2)  # type: ignore[arg-type]

    assert not final
    assert client.instance == instance


async def test_a_reject_during_the_stop_ends_it_and_sends_no_final() -> None:
    events: list[str] = []
    proxy, tally = _Proxy(events), _Tally(events)
    tally.allowed(Seen(sandbox_id="sbx_a"))
    api = FakeApi(script=[reject()])  # then every later body would be acknowledged

    final = await stop_proxy(_Server(events), proxy, _client(tally, api), wait_s=0.2)  # type: ignore[arg-type]

    assert not final
    assert len(api.reports) == 1
    assert not any(report.final for report in api.reports)


async def test_freeze_and_seal_leave_no_gap_for_a_count_during_the_stop() -> None:
    events: list[str] = []
    proxy, tally, api = _Proxy(events), _Tally(events), FakeApi()
    counted = 0
    running = True

    async def count_forever() -> None:
        nonlocal counted
        while running:
            tally.allowed(Seen(sandbox_id=f"sbx_{counted % 7}"))
            counted += 1
            await asyncio.sleep(0)

    counter = asyncio.create_task(count_forever())
    await asyncio.sleep(0.05)
    await stop_proxy(_Server(events), proxy, _client(tally, api), wait_s=0.2)  # type: ignore[arg-type]
    running = False
    await counter

    reported = sum(e.allowed for r in api.reports for e in r.sandboxes)
    assert reported + tally.stop_late == counted


async def test_a_handler_that_is_not_relaying_is_waited_for_then_cancelled() -> None:
    events: list[str] = []
    proxy, tally, api = _Proxy(events), _Tally(events), FakeApi()
    slow = asyncio.create_task(_handler(proxy, Seen(), 60, events, "slow"))
    quick = asyncio.create_task(_handler(proxy, Seen(), 0.05, events, "quick"))
    await asyncio.sleep(0)
    started = time.monotonic()

    final = await stop_proxy(_Server(events), proxy, _client(tally, api), wait_s=0.3)  # type: ignore[arg-type]

    assert not final  # a handler had to be cancelled
    assert events.index("cancel slow") < events.index("seal")
    assert "cancel quick" not in events
    assert 0.3 <= time.monotonic() - started < 0.3 + 2.0
    assert slow.cancelled() and quick.done()


async def test_a_relaying_tunnel_is_not_waited_for_and_is_cut_after_the_report_stop() -> None:
    events: list[str] = []
    cut_while_reporting: list[int] = []
    proxy, tally = _Proxy(events), _Tally(events)
    seen = Seen(sandbox_id="sbx_a")
    task = asyncio.create_task(_handler(proxy, seen, 60, events, "tunnel"))
    seen.tunnel = proxy.tunnels.register(_record("sbx_a", task, terminated=False))

    def watching(request: httpx.Request, report: object) -> httpx.Response:
        cut_while_reporting.append(task.cancelling())
        return ack()(request, report)  # type: ignore[arg-type]

    api = FakeApi(script=[watching])
    await asyncio.sleep(0)
    started = time.monotonic()

    final = await stop_proxy(_Server(events), proxy, _client(tally, api), wait_s=1.5)  # type: ignore[arg-type]

    assert final
    assert cut_while_reporting == [0]  # the final report went out before the tunnel was cut
    assert time.monotonic() - started < 1.0
    assert events.index("seal") < events.index("cancel tunnel") < events.index("aclose")
    await asyncio.gather(task, return_exceptions=True)
    assert task.cancelled()


async def test_a_bridged_tunnel_is_never_relaying_and_is_cancelled_before_the_seal() -> None:
    events: list[str] = []
    proxy, tally, api = _Proxy(events), _Tally(events), FakeApi()
    seen = Seen(sandbox_id="sbx_a")
    task = asyncio.create_task(_handler(proxy, seen, 60, events, "bridge"))
    seen.tunnel = proxy.tunnels.register(_record("sbx_a", task, terminated=True))
    await asyncio.sleep(0)

    final = await stop_proxy(_Server(events), proxy, _client(tally, api), wait_s=0.2)  # type: ignore[arg-type]

    assert not final
    assert events.index("cancel bridge") < events.index("seal")
    assert not any(report.final for report in api.reports)


@pytest.mark.parametrize("timeout_s", [1.0, 2.0])
async def test_the_report_stop_ends_within_the_report_timeout_on_a_stalled_api(
    timeout_s: float,
) -> None:
    events: list[str] = []
    started = time.monotonic()

    final, _, _ = await _stop(events, FakeApi(hold=asyncio.Event()), timeout_s=timeout_s)

    assert not final
    assert time.monotonic() - started < 0.2 + timeout_s + 0.5
    assert events[-2:] == ["aclose", "wait_closed"]


class _FailingClient:
    def __init__(self, error: BaseException) -> None:
        self.error = error

    async def stop(self, handlers_clean: bool) -> bool:
        raise self.error


async def test_a_fault_in_the_report_stop_still_cuts_tunnels_and_closes(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="sandfort.egress")
    events: list[str] = []
    proxy = _Proxy(events)
    seen = Seen(sandbox_id="sbx_a")
    task = asyncio.create_task(_handler(proxy, seen, 60, events, "tunnel"))
    seen.tunnel = proxy.tunnels.register(_record("sbx_a", task, terminated=False))
    await asyncio.sleep(0)
    client = _FailingClient(RuntimeError("a fault in the report stop"))

    final = await stop_proxy(_Server(events), proxy, client, wait_s=0.2)  # type: ignore[arg-type]

    assert not final
    assert events == ["close", "cancel tunnel", "aclose", "wait_closed"]
    assert task.cancelled()
    assert len([r for r in caplog.records if r.exc_info is not None]) == 1  # with its traceback
    assert "a fault in the report stop" in caplog.text


async def test_a_cancel_during_the_report_stop_is_not_swallowed() -> None:
    events: list[str] = []
    client = _FailingClient(asyncio.CancelledError())

    with pytest.raises(asyncio.CancelledError):
        await stop_proxy(_Server(events), _Proxy(events), client, wait_s=0.2)  # type: ignore[arg-type]

    assert events == ["close"]


class _NeverClosed(_Server):
    async def wait_closed(self) -> None:
        self.events.append("wait_closed")
        await asyncio.Event().wait()  # a connection nobody registered never drops


async def test_the_wait_for_the_listener_is_bounded() -> None:
    events: list[str] = []
    started = time.monotonic()

    final = await stop_proxy(_NeverClosed(events), _Proxy(events), None, wait_s=0.2)  # type: ignore[arg-type]

    assert not final
    assert events == ["close", "aclose", "wait_closed"]
    assert time.monotonic() - started < 0.5


async def test_without_a_report_client_the_stop_still_cuts_tunnels_and_closes() -> None:
    events: list[str] = []
    proxy = _Proxy(events)
    seen = Seen(sandbox_id="sbx_a")
    task = asyncio.create_task(_handler(proxy, seen, 60, events, "tunnel"))
    seen.tunnel = proxy.tunnels.register(_record("sbx_a", task, terminated=False))
    await asyncio.sleep(0)

    final = await stop_proxy(_Server(events), proxy, None)  # type: ignore[arg-type]

    assert not final
    assert events == ["close", "cancel tunnel", "aclose", "wait_closed"]
    assert task.cancelled()

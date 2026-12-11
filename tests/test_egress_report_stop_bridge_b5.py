# ruff: noqa: F401, F811  (names imported from the harness modules are used by name)
"""B221: the proxy stop with a real TLS bridge tunnel open (loopback, real handshakes).

``tests/test_egress_report_stop_b5.py`` covers the stop with a handler double and a hand-built
``TunnelRecord``. Here the real ``EgressProxy`` runs a real ``TlsBridge`` with the production
HTTP layer (``http_bridge.counting``), a sandbox-side client holds the tunnel, and ``stop_proxy``
runs with a ``ReportClient`` on an ``httpx.MockTransport``. The report secret and the fake api
come from the report client tests.
"""

import asyncio
import os
import socket
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
from tests.test_egress_report_client_b5 import BASE, FakeApi
from tests.test_egress_report_client_b5 import SECRET as REPORT_SECRET
from tests.test_egress_tls_bridge_b13 import FREE, IO_TIMEOUT_S, SANDBOX, A, _Answer, _Env

from sandfort.egress import http_bridge
from sandfort.egress.report_client import ReportClient
from sandfort.egress.report_wire import Report
from sandfort.egress.stop_signal import stop_proxy

WAIT_S = 0.2
TIMEOUT_S = 2.0
STOP_BUDGET_S = WAIT_S + TIMEOUT_S + 1.0  # the module docstring of stop_signal: wait + report + 1
GET_ONLY = {"host": A, "methods": ["GET"], "path_prefixes": None}
POST = b"POST /x HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: 0\r\n\r\n"


class Bridged:
    """A running proxy with the production HTTP layer, one bridged tunnel and its observers."""

    def __init__(self, env: _Env, server: asyncio.Server) -> None:
        self.env, self.server = env, server
        self.escaped: list[Exception] = []  # what left ``serve_http`` (CancelledError excluded)
        self.sealed_with: list[list[bool]] = []  # per seal: which bridged tunnel tasks had ended
        self.api = FakeApi()
        self.client = ReportClient(
            env.proxy.tally, base_url=BASE, secret=REPORT_SECRET, interval_s=60,
            timeout_s=TIMEOUT_S, transport=httpx.MockTransport(self.api),
        )  # fmt: skip

    async def open_tunnel(self) -> _Answer:
        answer = await self.env.connect(f"{A}:443", self.env.v2(1))
        assert answer.status == 200
        await answer.tls(epoch=1)
        assert self.env.terminated() == [True]
        return answer

    def watch_seal(self) -> None:
        tasks = [record.task for record in self.env.proxy.tunnels.tunnels_of(SANDBOX)]
        tally = self.env.proxy.tally
        original = tally.freeze_and_seal

        def sealing() -> Any:
            self.sealed_with.append([task.done() for task in tasks])
            return original()

        tally.freeze_and_seal = sealing  # type: ignore[method-assign]

    async def stop(self, wait_s: float = WAIT_S) -> bool:
        return await stop_proxy(self.server, self.env.proxy, self.client, wait_s=wait_s)

    @property
    def allowed(self) -> int:
        return sum(e.allowed for report in self.api.reports for e in report.sandboxes)

    @property
    def denied(self) -> int:
        return sum(sum(e.denied.values()) for r in self.api.reports for e in r.sandboxes)

    def final_reports(self) -> list[Report]:
        return [report for report in self.api.reports if report.final]


@asynccontextmanager
async def bridged(tmp_path: Path, rule: dict[str, Any] = FREE) -> AsyncIterator[Bridged]:
    env = _Env(tmp_path, bridge=True, idle_timeout_s=None)
    assert env.bridge is not None
    inner = http_bridge.counting(env.proxy.metrics)
    escaped: list[Exception] = []

    async def watched(client: Any, upstream: Any, seen: Any, idle_timeout_s: float | None) -> None:
        try:
            await inner(client, upstream, seen, idle_timeout_s)
        except Exception as exc:  # a CancelledError is a BaseException and is not recorded
            escaped.append(exc)
            raise

    env.bridge._http_layer = watched  # the production layer, with a recorder around it
    env.route.set([A], [rule])
    await env.upstream(env.pki.server_context(A))
    server = await env.proxy.start("127.0.0.1", 0)
    env.port = int(server.sockets[0].getsockname()[1])
    held = Bridged(env, server)
    held.escaped = escaped
    try:
        yield held
    finally:
        for answer in env.answers:
            answer.writer.transport.abort()
        server.close()
        for upstream in env.servers:
            upstream.close()
        await held.client.aclose()
        await env.client.aclose()


async def test_a_quiet_bridged_tunnel_is_cancelled_before_the_seal_and_counted_once(
    tmp_path: Path,
) -> None:
    async with bridged(tmp_path) as held:
        await held.open_tunnel()
        held.watch_seal()
        started = time.monotonic()

        final = await held.stop()

        assert held.sealed_with == [[True]]  # the tunnel's handler had ended when the seal ran
        assert not final and held.final_reports() == []  # a handler was cancelled: no final
        assert held.allowed == 1 and held.denied == 0  # the one allow, counted at admission
        assert held.env.proxy.tally.stop_late == 0
        assert held.escaped == []
        assert time.monotonic() - started < STOP_BUDGET_S
        assert held.env.proxy.tunnels.tunnels_of(SANDBOX) == ()


MOMENTS = ["before the stop", "while the report is held", "after the stop"]


@pytest.mark.parametrize("moment", MOMENTS)
async def test_a_client_abort_loses_and_doubles_no_count_and_lets_no_oserror_escape(
    tmp_path: Path, moment: str
) -> None:
    async with bridged(tmp_path) as held:
        answer = await held.open_tunnel()
        held.watch_seal()
        if moment == "before the stop":
            answer.writer.transport.abort()
            await held.env.all_handled()  # the handler has seen the reset and ended
        if moment == "while the report is held":
            held.api.hold = asyncio.Event()
        stopping = asyncio.create_task(held.stop())
        if moment == "while the report is held":
            for _ in range(200):  # the seal has run once the first report reached the api
                if held.api.reports:
                    break
                await asyncio.sleep(0.01)
            assert held.sealed_with  # after the seal
            answer.writer.transport.abort()
            await asyncio.sleep(0.05)
            held.api.hold.set()  # type: ignore[union-attr]
        await asyncio.wait_for(stopping, STOP_BUDGET_S)
        if moment == "after the stop":
            answer.writer.transport.abort()
            await asyncio.sleep(0.05)

        assert held.allowed == 1 and held.denied == 0, held.api.reports
        assert held.env.proxy.tally.stop_late == 0
        assert [e for e in held.escaped if isinstance(e, OSError)] == []
        assert held.env.proxy.tunnels.tunnels_of(SANDBOX) == ()


async def test_a_bad_tls_record_from_the_client_ends_the_tunnel_quietly_and_counts_nothing_more(
    tmp_path: Path,
) -> None:
    async with bridged(tmp_path) as held:
        answer = await held.open_tunnel()
        raw = answer.writer.get_extra_info("socket")
        with socket.socket(fileno=os.dup(raw.fileno())) as injector:
            injector.sendall(b"\x17\x03\x03\x00\x20" + bytes(32))  # a record with a bad MAC
        await held.env.all_handled()  # the handler read it, failed and ended

        final = await held.stop()

        assert held.allowed == 1 and held.denied == 0, held.api.reports
        assert held.env.proxy.tally.stop_late == 0
        assert [e for e in held.escaped if isinstance(e, OSError)] == []
        assert held.env.proxy.tunnels.tunnels_of(SANDBOX) == ()
        assert final, held.api.reports  # no handler had to be cancelled


async def test_a_refusal_counted_just_before_the_signal_is_in_the_sealed_body_once(
    tmp_path: Path,
) -> None:
    async with bridged(tmp_path, GET_ONLY) as held:
        refused_host = await held.env.connect("c.example.com:443", held.env.v2(1))
        assert refused_host.status == 403  # a CONNECT refusal, counted by the tally
        answer = await held.open_tunnel()
        answer.writer.write(POST)  # refused inside the tunnel by the method rule
        await answer.writer.drain()
        head = await asyncio.wait_for(answer.reader.readuntil(b"\r\n\r\n"), IO_TIMEOUT_S)
        assert head.startswith(b"HTTP/1.1 403")  # answered inside the tunnel, which then ends
        await held.env.all_handled()
        denied_text = held.env.proxy.metrics.render().decode()
        assert 'sandfort_egress_http_denied_total{reason="http_method"} 1.0' in denied_text

        final = await held.stop()

        assert final, held.api.reports
        assert held.allowed == 1 and held.denied == 1  # one allow, one CONNECT refusal, each once
        (last,) = held.final_reports()
        assert last.sandboxes == ()  # the final heartbeat repeats nothing
        assert held.env.proxy.tally.stop_late == 0
        assert held.escaped == []
        assert 'sandfort_egress_http_denied_total{reason="http_method"} 1.0' in (
            held.env.proxy.metrics.render().decode()
        )  # and the http refusal is still counted once in the metrics after the stop


async def test_the_stop_with_a_bridged_tunnel_ends_within_the_budget_on_a_stalled_api(
    tmp_path: Path,
) -> None:
    async with bridged(tmp_path) as held:
        await held.open_tunnel()
        held.api.hold = asyncio.Event()  # the api never answers
        started = time.monotonic()

        final = await held.stop()

        assert not final
        assert time.monotonic() - started < STOP_BUDGET_S
        assert held.env.proxy.tunnels.tunnels_of(SANDBOX) == ()
        held.api.hold.set()

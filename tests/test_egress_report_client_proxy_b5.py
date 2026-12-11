"""B5 phase 4: the report client and the stop sequence inside the real proxy process loop.

``_serve`` runs with a permissive ``EgressProxy`` (loopback resolver, no address vetting) and a
fake api on a loopback socket that answers each report with a signed ack. The stop is a real
SIGTERM to this process, sent only after the proxy installed its handler. Hermetic: loopback only.
"""

import asyncio
import base64
import os
import signal
import socket
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime

import pytest

from sandfort.egress import proxy as proxy_module
from sandfort.egress.metrics import DECISIONS_TOTAL
from sandfort.egress.proxy import EgressProxy, ProxyConfig, _serve
from sandfort.egress.report_ack import encode_report_ack
from sandfort.egress.report_wire import (
    Report,
    parse_report,
    report_response_key,
    sign_report_response,
)
from sandfort.egress.stop_signal import STOP_HANDLER_WAIT_S
from sandfort.egress.tokens import mint_egress_token

SECRET = "report-proxy-test-secret"
SANDBOX = "sbx_report"
HOST = "echo.test"
LOOPBACK = "127.0.0.1"
TIMEOUT_S = 1
DROP_LABELS = {"decision": "drop", "status": "none", "reason_class": "connection_error"}


class Api:
    """A loopback http server that records each report and answers it with a signed ack."""

    def __init__(self) -> None:
        self.reports: list[Report] = []
        self.times: list[float] = []
        self.hold: asyncio.Event | None = None
        self.on_report: Callable[[], Awaitable[None]] | None = None
        self.port = 0

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            length = next(
                int(line.split(b":", 1)[1])
                for line in head.split(b"\r\n")
                if line.lower().startswith(b"content-length:")
            )
            body = await reader.readexactly(length)
            report = parse_report(body)
            self.reports.append(report)
            self.times.append(time.monotonic())
            if self.on_report is not None:
                await self.on_report()
            if self.hold is not None:
                await self.hold.wait()
            answer = encode_report_ack(report.seq, True, False)
            mac = sign_report_response(report_response_key(SECRET), body, answer, int(time.time()))
            head = (
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n"
                f"Content-Length: {len(answer)}\r\nX-Sandfort-Egress-Signature: {mac}\r\n\r\n"
            )
            writer.write(head.encode() + answer)
            await writer.drain()
        except (OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            pass
        finally:
            writer.close()


@asynccontextmanager
async def _api() -> AsyncIterator[Api]:
    api = Api()
    server = await asyncio.start_server(api.handle, LOOPBACK, 0)
    api.port = int(server.sockets[0].getsockname()[1])
    try:
        yield api
    finally:
        if api.hold is not None:
            api.hold.set()
        server.close()
        await server.wait_closed()


@asynccontextmanager
async def _upstream() -> AsyncIterator[int]:
    """Echoes what it reads and keeps the connection open until the client closes."""

    async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with suppress(OSError):
            while data := await reader.read(1024):
                writer.write(data)
                await writer.drain()
        writer.close()

    server = await asyncio.start_server(echo, LOOPBACK, 0)
    try:
        yield int(server.sockets[0].getsockname()[1])
    finally:
        server.close()
        await server.wait_closed()


class Running:
    def __init__(self) -> None:
        self.proxy: EgressProxy | None = None
        self.port = 0
        self.task: asyncio.Task[None] | None = None


def _install(monkeypatch: pytest.MonkeyPatch, running: Running, resolver: object = None) -> None:
    async def loopback(host: str) -> list[str]:
        return [LOOPBACK]

    def build(config: ProxyConfig, **kwargs: object) -> EgressProxy:
        running.proxy = EgressProxy(
            config.secret, resolver=resolver or loopback, checker=lambda address: None  # type: ignore[arg-type]
        )
        return running.proxy

    real_start = EgressProxy.start

    async def start(self: EgressProxy, host: str, port: int) -> asyncio.Server:
        server = await real_start(self, host, port)
        running.port = int(server.sockets[0].getsockname()[1])
        return server

    monkeypatch.setattr(proxy_module, "build_proxy", build)
    monkeypatch.setattr(EgressProxy, "start", start)


def _config(api: Api | None, report_s: int = 10) -> ProxyConfig:
    url = f"http://{LOOPBACK}:{api.port}" if api is not None else ""
    return ProxyConfig(
        host=LOOPBACK,
        port=0,
        secret=SECRET,
        policy_url=url,
        report_s=report_s,
        report_timeout_s=TIMEOUT_S,
    )


async def _start(config: ProxyConfig, running: Running) -> asyncio.Task[None]:
    before = signal.getsignal(signal.SIGTERM)
    task = asyncio.create_task(_serve(config))
    for _ in range(200):
        if running.port and signal.getsignal(signal.SIGTERM) is not before:
            return task
        await asyncio.sleep(0.01)
    task.cancel()
    pytest.fail("the proxy never installed its SIGTERM handler")


async def _sigterm_and_wait(task: asyncio.Task[None], budget_s: float) -> float:
    started = time.monotonic()
    os.kill(os.getpid(), signal.SIGTERM)
    await asyncio.wait_for(task, budget_s)
    return time.monotonic() - started


def _connect_request(port: int) -> bytes:
    token = mint_egress_token(SECRET, sandbox_id=SANDBOX, allowlist=[HOST], now=datetime.now(UTC))
    raw = base64.b64encode(f"{SANDBOX}:{token}".encode()).decode()
    scheme = "Basic"
    return (
        f"CONNECT {HOST}:{port} HTTP/1.1\r\nHost: {HOST}\r\n"
        f"Proxy-Authorization: {scheme} {raw}\r\n\r\n".encode()
    )


async def _tunnel(port: int, upstream: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer = await asyncio.open_connection(LOOPBACK, port)
    writer.write(_connect_request(upstream))
    await writer.drain()
    answer = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
    assert answer.startswith(b"HTTP/1.1 200")
    return reader, writer


def _budget() -> float:
    return STOP_HANDLER_WAIT_S + TIMEOUT_S + 1


async def test_with_reports_off_nothing_is_sent(monkeypatch: pytest.MonkeyPatch) -> None:
    running = Running()
    _install(monkeypatch, running)
    async with _api() as api, _upstream() as upstream:
        config = ProxyConfig(host=LOOPBACK, port=0, secret=SECRET, policy_url=f"http://{LOOPBACK}:{api.port}")
        task = await _start(config, running)
        _, writer = await _tunnel(running.port, upstream)
        writer.close()

        await _sigterm_and_wait(task, _budget())

    assert api.reports == []


async def test_sigterm_sends_the_stop_seal_then_a_final_heartbeat(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    running = Running()
    _install(monkeypatch, running)
    async with _api() as api, _upstream() as upstream:
        task = await _start(_config(api), running)
        reader, writer = await _tunnel(running.port, upstream)
        writer.close()
        await reader.read()

        await _sigterm_and_wait(task, _budget())

    assert [(r.seq, r.final) for r in api.reports] == [(1, False), (2, True)]
    assert [(e.sandbox_id, e.allowed) for e in api.reports[0].sandboxes] == [(SANDBOX, 1)]


async def test_an_idle_tunnel_is_cut_only_after_the_final_report(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    running = Running()
    _install(monkeypatch, running)
    async with _api() as api, _upstream() as upstream:
        task = await _start(_config(api), running)
        reader, writer = await _tunnel(running.port, upstream)
        cut = asyncio.create_task(reader.read())

        elapsed = await _sigterm_and_wait(task, _budget())
        assert await asyncio.wait_for(cut, 1) == b""
        cut_at = time.monotonic()
        writer.close()

    assert elapsed < STOP_HANDLER_WAIT_S + TIMEOUT_S + 1
    assert api.reports[-1].final
    assert api.times[-1] <= cut_at


async def test_a_connect_is_answered_while_the_api_stalls(monkeypatch: pytest.MonkeyPatch) -> None:
    running = Running()
    _install(monkeypatch, running)
    async with _api() as api, _upstream() as upstream:
        api.hold = asyncio.Event()
        task = await _start(_config(api, report_s=1), running)
        for _ in range(300):
            if api.reports:
                break
            await asyncio.sleep(0.01)
        assert api.reports  # a report is held open by the api

        reader, writer = await _tunnel(running.port, upstream)
        writer.write(b"ping")
        assert await asyncio.wait_for(reader.readexactly(4), 2) == b"ping"
        writer.close()

        elapsed = await _sigterm_and_wait(task, _budget())

    assert elapsed < _budget()
    assert not any(report.final for report in api.reports)


async def test_a_handler_held_in_admission_does_not_hold_the_stop_seal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    running, resolving = Running(), asyncio.Event()

    async def slow(host: str) -> list[str]:
        resolving.set()
        await asyncio.sleep(30)
        return [LOOPBACK]

    _install(monkeypatch, running, resolver=slow)
    async with _api() as api:
        task = await _start(_config(api), running)
        _, writer = await asyncio.open_connection(LOOPBACK, running.port)
        writer.write(_connect_request(443))
        await asyncio.wait_for(resolving.wait(), 5)

        signalled = time.monotonic()
        await _sigterm_and_wait(task, _budget())
        writer.close()

    assert api.times[0] - signalled < STOP_HANDLER_WAIT_S + 0.5
    assert [r.final for r in api.reports] == [False]
    assert running.proxy is not None
    assert running.proxy.metrics.value(DECISIONS_TOTAL, DROP_LABELS) == 0


async def test_a_connect_still_reading_its_request_line_is_not_counted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    running = Running()
    _install(monkeypatch, running)
    async with _api() as api:
        task = await _start(_config(api), running)
        _, writer = await asyncio.open_connection(LOOPBACK, running.port)
        writer.write(b"CONNECT echo.te")
        await writer.drain()
        await asyncio.sleep(0.05)

        await _sigterm_and_wait(task, _budget())
        writer.close()

    assert [r.final for r in api.reports] == [False]
    assert all(r.sandboxes == () and r.unattributed_lost == 0 for r in api.reports)
    assert running.proxy is not None
    assert running.proxy.metrics.value(DECISIONS_TOTAL, DROP_LABELS) == 0


async def test_the_listener_is_closed_when_the_stop_seal_runs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    running, refused = Running(), []
    _install(monkeypatch, running)
    async with _api() as api:

        async def probe() -> None:
            try:
                _, writer = await asyncio.open_connection(LOOPBACK, running.port)
            except OSError:
                refused.append(True)
                return
            writer.close()
            refused.append(False)

        api.on_report = probe
        task = await _start(_config(api), running)

        await _sigterm_and_wait(task, _budget())

    assert refused and all(refused)


@asynccontextmanager
async def _flood() -> AsyncIterator[int]:
    """An upstream that writes without end to whoever connects."""

    async def flood(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with suppress(OSError):
            while True:
                writer.write(b"y" * 65536)
                await writer.drain()
        writer.transport.abort()

    server = await asyncio.start_server(flood, LOOPBACK, 0)
    try:
        yield int(server.sockets[0].getsockname()[1])
    finally:
        server.close()
        with suppress(TimeoutError):
            await asyncio.wait_for(server.wait_closed(), 2)


async def test_a_peer_that_stops_reading_does_not_hold_the_stop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    running, loop = Running(), asyncio.get_running_loop()
    _install(monkeypatch, running)
    peer = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    peer.setblocking(False)
    try:
        async with _api() as api, _flood() as upstream:
            task = await _start(_config(api), running)
            await loop.sock_connect(peer, (LOOPBACK, running.port))
            await loop.sock_sendall(peer, _connect_request(upstream))
            head = b""
            while b"\r\n\r\n" not in head:
                head += await asyncio.wait_for(loop.sock_recv(peer, 1), 5)
            assert head.startswith(b"HTTP/1.1 200")
            await asyncio.sleep(0.3)  # the proxy's buffer toward this peer fills, then stays full

            elapsed = await _sigterm_and_wait(task, _budget())
    finally:
        peer.close()

    assert elapsed < _budget()
    assert api.reports[-1].final

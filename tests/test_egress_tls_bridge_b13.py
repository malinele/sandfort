"""B13 phase 1f (round 115 lane L5): the TLS bridge of the egress proxy, built but dark.

docs/credential-injection-design.md section 4.1: verified upstream TLS (502 before any 200), the
200, the client's handshake with a leaf of the sandbox CA (SNI = CONNECT host), then an HTTP layer.
Pipelined plaintext is a 400 (STARTTLS injection). Here the bridge gets a byte-relay layer and a
test upstream CA (loopback, real handshakes, signed mock policy route); production uses http_bridge.
"""

import asyncio
import base64
import json
import logging
import ssl
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from cryptography import x509
from tests.test_egress_tls_context_b13 import TLS_SECRET, TestPki, sandbox_client_context

from sandfort.egress import tls_bridge
from sandfort.egress.admission import Seen
from sandfort.egress.metrics import classify
from sandfort.egress.policy_client import PolicyClient
from sandfort.egress.policy_wire import SIGNATURE_HEADER, response_key, sign_response
from sandfort.egress.proxy import EgressProxy
from sandfort.egress.relay import Connection, Deny, relay
from sandfort.egress.tls_ca import LeafCache
from sandfort.egress.tls_context import upstream_context
from sandfort.egress.tokens_v2 import mint_egress_token_v2

SECRET = "test-egress-secret-bridge-0123456789-abc"
SANDBOX = "sbx_ctx"  # the sandbox the shared client trust helper derives its CA for
A, B = "a.example.com", "b.example.com"
LITERAL = "93.184.216.34"
NOW = 1_795_000_000
IO_TIMEOUT_S = 5.0
FREE = {"host": A, "methods": None, "path_prefixes": None}
REASONS = {400: "malformed", 502: "upstream", 503: "tls_bridge"}  # metrics.classify


@pytest.fixture(autouse=True)
def _setup(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)  # every logger: no path, header or SNI text anywhere


async def _relay_layer(
    client: Connection, upstream: Connection, seen: Seen, idle_timeout_s: float | None
) -> None:
    await relay(client, upstream, idle_timeout_s)


class _Route:
    def __init__(self) -> None:
        self.record: dict[str, Any] = {"sandbox_id": SANDBOX, "found": False}

    def set(
        self, rules: list[str], tls: Any = None, *, generation: int = 1, epoch: int = 1
    ) -> None:
        self.record = {"sandbox_id": SANDBOX, "found": True, "rules": rules, "tls": tls}
        self.record.update(generation=generation, epoch=epoch)

    async def handle(self, request: httpx.Request) -> httpx.Response:
        body = json.dumps({"issued_at": NOW, "policies": [self.record]}).encode()
        signature = sign_response(response_key(SECRET), request.content, body, NOW)
        return httpx.Response(200, content=body, headers={SIGNATURE_HEADER: signature})


class _Upstream:
    """An echo server; ``bye`` makes it close. Records what it received and the SNI it saw."""

    def __init__(self) -> None:
        self.received = bytearray()
        self.sni: list[str | None] = []
        self.closed = asyncio.Event()

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with suppress(ConnectionError, ssl.SSLError):
            while chunk := await reader.read(65536):
                self.received += chunk
                if chunk.endswith(b"bye"):
                    break
                writer.write(chunk)
                await writer.drain()
        writer.close()
        with suppress(Exception):
            await writer.wait_closed()
        self.closed.set()


class _Answer:
    def __init__(self, head: bytes, reader: asyncio.StreamReader, writer: Any) -> None:
        self.status = int(head.split(b" ", 2)[1])
        self.reader, self.writer = reader, writer

    async def tls(self, *, epoch: int = 1, sni: str = A, verify: bool = True) -> None:
        context = sandbox_client_context(epoch, verify=verify)
        await asyncio.wait_for(self.writer.start_tls(context, server_hostname=sni), IO_TIMEOUT_S)

    async def echo(self, data: bytes) -> bytes:
        self.writer.write(data)
        await self.writer.drain()
        return await asyncio.wait_for(self.reader.readexactly(len(data)), IO_TIMEOUT_S)

    async def closed_by_proxy(self) -> bool:
        try:
            return await asyncio.wait_for(self.reader.read(1), IO_TIMEOUT_S) == b""
        except (ConnectionError, ssl.SSLError):
            return True


class _Env:
    def __init__(self, tmp_path: Path, *, bridge: bool, idle_timeout_s: float | None) -> None:
        self.now = 1000.0
        self.route = _Route()
        self.pki = TestPki(tmp_path)
        self.leaves = tmp_path / "leaves"
        self.leaves.mkdir()
        self.client = PolicyClient(
            "http://api.internal:8000", SECRET, cache_s=5, timeout_s=2.0, max_stale_s=60,
            transport=httpx.MockTransport(self.route.handle), clock=lambda: self.now,
            now=lambda: NOW,
        )  # fmt: skip
        self.bridge = None if not bridge else tls_bridge.TlsBridge(
            LeafCache(TLS_SECRET), _relay_layer, upstream_context=upstream_context(self.pki.ca_pem),
            handshake_timeout_s=0.5, shutdown_timeout_s=0.5, leaf_root=str(self.leaves),
        )  # fmt: skip
        self.proxy = EgressProxy(
            SECRET, resolver=self._resolve, checker=lambda address: None, allowed_ports={443},
            policy_client=self.client, idle_timeout_s=idle_timeout_s, tls_bridge=self.bridge,
        )  # fmt: skip
        self.proxy._open = self._open  # type: ignore[method-assign]  # test seam
        self.handled: list[asyncio.Event] = []
        original = self.proxy.handle

        async def tracked(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            done = asyncio.Event()
            self.handled.append(done)
            try:
                await original(reader, writer)
            finally:
                done.set()

        self.proxy.handle = tracked  # type: ignore[method-assign]  # see when a handler ends
        self.port = self.upstream_port = self.dials = 0
        self.servers: list[asyncio.Server] = []
        self.answers: list[_Answer] = []

    async def _resolve(self, host: str) -> list[str]:
        return [LITERAL]

    async def _open(self, addresses: list[Any], port: int) -> Any:
        self.dials += 1
        return await asyncio.open_connection("127.0.0.1", self.upstream_port)

    async def upstream(self, context: ssl.SSLContext | None) -> _Upstream:
        """Start an echo upstream (TLS when ``context`` is given); later dials reach it."""
        upstream = _Upstream()
        if context is not None:

            def note_sni(obj: Any, name: str | None, ctx: Any) -> None:
                upstream.sni.append(name)

            context.sni_callback = note_sni
        server = await asyncio.start_server(upstream.handle, "127.0.0.1", 0, ssl=context)
        self.servers.append(server)
        self.upstream_port = int(server.sockets[0].getsockname()[1])
        return upstream

    async def connect(self, target: str, token: str | None = None, extra: bytes = b"") -> _Answer:
        credential = base64.b64encode(f"{SANDBOX}:{token or self.v2()}".encode()).decode()
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        request = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
        writer.write(f"{request}Proxy-Authorization: Basic {credential}\r\n\r\n".encode() + extra)
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), IO_TIMEOUT_S)
        self.answers.append(_Answer(head, reader, writer))
        return self.answers[-1]

    @staticmethod
    def v2(epoch: int = 1) -> str:
        return mint_egress_token_v2(SECRET, sandbox_id=SANDBOX, epoch=epoch, now=datetime.now(UTC))

    async def all_handled(self) -> None:
        await asyncio.wait_for(asyncio.gather(*(e.wait() for e in self.handled)), IO_TIMEOUT_S)

    def terminated(self) -> list[bool]:
        return [record.terminated for record in self.proxy.tunnels.tunnels_of(SANDBOX)]

    async def sweep(self) -> None:
        self.now += 10.0
        await self.proxy.sweep_once()


@asynccontextmanager
async def _env(
    tmp_path: Path, *, bridge: bool = True, idle_timeout_s: float | None = None
) -> AsyncIterator[_Env]:
    env = _Env(tmp_path, bridge=bridge, idle_timeout_s=idle_timeout_s)
    server = await env.proxy.start("127.0.0.1", 0)
    env.port = int(server.sockets[0].getsockname()[1])
    try:
        yield env
    finally:
        for answer in env.answers:
            answer.writer.transport.abort()  # close() would wait on a paused TLS peer's close
        server.close()
        for upstream in env.servers:
            upstream.close()
        await env.client.aclose()


def _decisions(env: _Env) -> str:
    return env.proxy.metrics.render().decode()


async def test_a_v2_credential_gets_200_then_a_verified_leaf_and_bytes_echo_through_tls(
    tmp_path: Path,
) -> None:
    async with _env(tmp_path) as env:
        env.route.set([A, B], [FREE], epoch=3)
        upstream = await env.upstream(env.pki.server_context(A))

        answer = await env.connect("A.example.com.:443", env.v2(3))
        assert answer.status == 200
        await answer.tls(epoch=3)  # the client trusts only the derived CA of this epoch
        echoed = await answer.echo(b"ping through the bridge")

        peer = answer.writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
        leaf = x509.load_der_x509_certificate(peer)
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        assert echoed == b"ping through the bridge"
        assert bytes(upstream.received) == b"ping through the bridge"
        assert upstream.sni == [A]  # the proxy sets its own SNI upstream
        assert san.get_values_for_type(x509.DNSName) == [A]
        assert env.terminated() == [True]
        assert list(env.leaves.iterdir()) == []  # no leaf file survives

        answer.writer.write(b"bye")
        await env.all_handled()
        counts = env.proxy.tally.snapshot().sandboxes[SANDBOX]
        assert (counts.allowed, counts.dropped, dict(counts.denied)) == (1, 0, {})  # one allow
        assert 'decision="allow",reason_class="allowed",status="200"} 1.0' in _decisions(env)


@pytest.mark.parametrize(
    "make",
    [
        pytest.param(lambda pki: pki.server_context(A, self_signed=True), id="self signed"),
        pytest.param(lambda pki: pki.server_context(B), id="another name"),
    ],
)
async def test_a_bad_upstream_certificate_gives_502_and_never_a_200(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, make: Callable[[TestPki], Any]
) -> None:
    async with _env(tmp_path) as env:
        env.route.set([A, B], [FREE])
        upstream = await env.upstream(make(env.pki))

        answer = await env.connect(f"{A}:443")

        assert answer.status == 502
        assert await answer.closed_by_proxy()
        await env.all_handled()
        assert 'reason_class="upstream",status="502"' in _decisions(env)
        assert "reason=upstream tls failed" in caplog.text
        assert "certificate verify failed" not in caplog.text.lower()  # a fixed text only
        assert bytes(upstream.received) == b""
        counts = env.proxy.tally.snapshot().sandboxes[SANDBOX]
        assert (counts.allowed, dict(counts.denied)) == (0, {"upstream": 1})


async def test_plaintext_pipelined_after_the_connect_head_is_a_400_and_reaches_nothing(
    tmp_path: Path,
) -> None:
    async with _env(tmp_path) as env:
        env.route.set([A, B], [FREE])
        upstream = await env.upstream(env.pki.server_context(A))

        injected = b"GET /injected HTTP/1.1\r\nHost: a.example.com\r\n\r\n"
        answer = await env.connect(f"{A}:443", extra=injected)

        assert answer.status == 400
        await env.all_handled()
        assert bytes(upstream.received) == b"" and upstream.sni == []  # not even a handshake
        assert env.proxy.tunnels.tunnels_of(SANDBOX) == ()


async def test_a_silent_client_is_dropped_after_the_handshake_timeout_and_releases_everything(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    async with _env(tmp_path) as env:
        env.route.set([A, B], [FREE])
        upstream = await env.upstream(env.pki.server_context(A))

        answer = await env.connect(f"{A}:443")  # 200, then no ClientHello
        assert answer.status == 200
        started = time.monotonic()

        assert await answer.closed_by_proxy()
        await env.all_handled()  # the stream writer is closable after a failed handshake
        await asyncio.wait_for(upstream.closed.wait(), IO_TIMEOUT_S)
        assert 0.4 <= time.monotonic() - started < IO_TIMEOUT_S  # the 0.5 s handshake timeout
        assert env.proxy.tunnels.tunnels_of(SANDBOX) == ()
        assert env.proxy.open_connections == 0
        assert "drop sandbox=sbx_ctx host='a.example.com' reason=connection error" in caplog.text


async def test_closing_toward_a_silent_peer_does_not_wait_for_the_default_shutdown(
    tmp_path: Path,
) -> None:
    async with _env(tmp_path) as env:
        env.route.set([A, B], [FREE])
        await env.upstream(env.pki.server_context(A))
        answer = await env.connect(f"{A}:443")
        await answer.tls()
        assert await answer.echo(b"ping") == b"ping"

        answer.writer.transport.pause_reading()  # never answers the proxy's close_notify
        started = time.monotonic()
        answer.writer.write(b"bye")  # the upstream closes, so the proxy closes the client side

        await env.all_handled()  # within IO_TIMEOUT_S, far below the 30 s asyncio default
        assert time.monotonic() - started < IO_TIMEOUT_S


@pytest.mark.parametrize("sni", ["b.example.com", ""], ids=["another name", "no SNI"])
async def test_a_client_sni_other_than_the_connect_host_fails_the_handshake(
    tmp_path: Path, sni: str
) -> None:
    async with _env(tmp_path) as env:
        env.route.set([A, B], [FREE])
        upstream = await env.upstream(env.pki.server_context(A))
        answer = await env.connect(f"{A}:443")

        with pytest.raises((ssl.SSLError, ConnectionError)):
            await answer.tls(sni=sni, verify=False)
        await env.all_handled()
        assert bytes(upstream.received) == b""
        assert env.proxy.tunnels.tunnels_of(SANDBOX) == ()


async def test_logs_hold_no_path_header_or_sni_text(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    async with _env(tmp_path) as env:
        env.route.set([A, B], [FREE])
        await env.upstream(env.pki.server_context(A))
        answer = await env.connect(f"{A}:443")
        await answer.tls()
        request = b"GET /very-secret-path HTTP/1.1\r\nX-Marker-Header: hv-4711\r\n\r\n"
        await answer.echo(request)
        refused = await env.connect(f"{A}:443")
        with pytest.raises((ssl.SSLError, ConnectionError)):
            await refused.tls(sni="sni-marker.example.net", verify=False)
        await refused.closed_by_proxy()

        for marker in ("very-secret-path", "X-Marker-Header", "hv-4711", "sni-marker"):
            assert marker not in caplog.text


# ---- prepare and the reader-buffer helper (fake streams) ------------------------------------


@pytest.mark.parametrize(
    ("fed", "status", "handshakes"),
    [("client", 400, 0), ("during", 400, 1), ("upstream", 502, 0), ("none", 0, 1), ("dir", 503, 0)],
)
async def test_prepare_refuses_bytes_buffered_before_or_during_the_upstream_handshake(
    tmp_path: Path, fed: str, status: int, handshakes: int
) -> None:
    client, upstream, upstream_writer = asyncio.StreamReader(), asyncio.StreamReader(), MagicMock()

    async def handshake(*args: Any, **kwargs: Any) -> None:
        if fed == "during":  # the client pipelines while the upstream handshake runs
            client.feed_data(b"GET / HTTP/1.1")

    upstream_writer.start_tls = AsyncMock(side_effect=handshake)
    if fed in ("client", "upstream"):
        (client if fed == "client" else upstream).feed_data(b"plaintext")
    root = tmp_path / "gone" if fed == "dir" else tmp_path  # no leaf directory: fail closed
    bridge = tls_bridge.TlsBridge(LeafCache(TLS_SECRET), _relay_layer, leaf_root=str(root))
    prepared = bridge.prepare(client, (upstream, upstream_writer), Seen(SANDBOX, A, epoch=1))

    if status:
        with pytest.raises(Deny) as raised:
            await prepared
        assert (raised.value.status, classify(raised.value)) == (status, REASONS[status])
    else:
        assert isinstance(await prepared, ssl.SSLContext)
    assert upstream_writer.start_tls.await_count == handshakes
    assert isinstance(getattr(client, "_buffer", None), bytearray)  # what ``buffered`` reads
    with pytest.raises(RuntimeError):
        tls_bridge.buffered(object())  # type: ignore[arg-type]

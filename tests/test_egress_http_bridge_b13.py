"""B13 phase 1g.2 (round 115 lane L9): the HTTP layer of a terminated tunnel.

docs/credential-injection-design.md sections 4.1 and 6. Inside the sandbox's TLS session each
request is parsed with h11, checked with ``http_rules.check_request`` against the CONNECT host and
port and the tunnel's ``TlsHost`` rule, and re-serialized in origin-form toward the host. A
refusal answers 400, 403, 431 or 501 inside the tunnel, logs no path or header value and closes
it. The loopback proxy, PKI and policy route are those of tests/test_egress_tls_bridge_b13.py;
the upstream here is an HTTP origin that records the raw bytes it received.
"""

import asyncio
import logging
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import h11
import pytest
from tests.test_egress_tls_bridge_b13 import _Answer, _Env, _env

from sandfort.egress import http_bridge
from sandfort.egress.admission import Seen

A, B = "a.example.com", "b.example.com"
IO_TIMEOUT_S = 5.0
FREE: dict[str, Any] = {"host": A, "methods": None, "path_prefixes": None}
NARROW: dict[str, Any] = {"host": A, "methods": ["GET", "HEAD"], "path_prefixes": ["/v1/"]}
HEAD_A = b"Host: a.example.com\r\n"
GET = b"GET /v1/x HTTP/1.1\r\n" + HEAD_A + b"\r\n"

Respond = Callable[[h11.Request, bytes], tuple[bytes, bool]]


def ok(request: h11.Request, body: bytes) -> tuple[bytes, bool]:
    """200 whose body names the method, the target and the request body."""
    text = b"%s %s %s" % (request.method, request.target, body)
    return b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(text), text), False


def fixed(*answers: bytes, close: bool = False) -> Respond:
    """Answers ``answers`` in turn (the last one repeats); ``close`` closes after each."""
    queue = list(answers)

    def respond(request: h11.Request, body: bytes) -> tuple[bytes, bool]:
        return (queue.pop(0) if len(queue) > 1 else queue[0]), close

    return respond


class _Origin:
    """An HTTP/1.1 origin behind TLS: parses with h11, records raw bytes, answers raw bytes."""

    def __init__(self, respond: Respond) -> None:
        self.respond = respond
        self.raw = bytearray()
        self.requests: list[tuple[h11.Request, bytes]] = []

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        conn, current, body = h11.Connection(h11.SERVER), None, bytearray()
        with suppress(ConnectionError, OSError, h11.ProtocolError):
            while True:
                event = conn.next_event()
                if event is h11.NEED_DATA:
                    data = await reader.read(65536)
                    self.raw += data
                    conn.receive_data(data)
                elif isinstance(event, h11.Request):
                    current, body = event, bytearray()
                elif isinstance(event, h11.Data):
                    body += event.data
                elif isinstance(event, h11.EndOfMessage) and current is not None:
                    self.requests.append((current, bytes(body)))
                    answer, close = self.respond(current, bytes(body))
                    writer.write(answer)
                    await writer.drain()
                    if close:
                        break
                    left, conn = conn.trailing_data[0], h11.Connection(h11.SERVER)
                    conn.receive_data(left) if left else None  # a fresh cycle: raw answers
                else:
                    break
        writer.close()


class _Responses:
    """Reads the responses of one tunnel in order (an h11 client primed with the method)."""

    def __init__(self, answer: _Answer) -> None:
        self.answer, self.buffer = answer, b""

    async def next(self, method: str = "GET") -> tuple[h11.Response, bytes, list[int]]:
        conn = h11.Connection(h11.CLIENT)
        conn.send(h11.Request(method=method, target="/", headers=[("host", A)]))
        conn.send(h11.EndOfMessage())
        if self.buffer:  # b"" would mean the end of the stream to h11
            conn.receive_data(self.buffer)
        informational, response, body = [], None, bytearray()
        while not isinstance(event := conn.next_event(), h11.EndOfMessage):
            if event is h11.NEED_DATA:
                read = self.answer.reader.read(65536)
                conn.receive_data(await asyncio.wait_for(read, IO_TIMEOUT_S))
            elif isinstance(event, h11.InformationalResponse):
                informational.append(event.status_code)
            elif isinstance(event, h11.Response):
                response = event
            elif isinstance(event, h11.Data):
                body += event.data
        self.buffer = conn.trailing_data[0]
        assert response is not None
        return response, bytes(body), informational


async def _read_all(answer: _Answer) -> bytes:
    data = bytearray()
    with suppress(ConnectionError, OSError):
        while chunk := await asyncio.wait_for(answer.reader.read(65536), IO_TIMEOUT_S):
            data += chunk
    return bytes(data)


async def _origin_env(env: _Env, respond: Respond) -> _Origin:
    assert env.bridge is not None
    env.bridge._http_layer = http_bridge.serve_http  # the layer the configured proxy uses
    origin = _Origin(respond)
    context = env.pki.server_context(A)
    server = await asyncio.start_server(origin.handle, "127.0.0.1", 0, ssl=context)
    env.servers.append(server)
    env.upstream_port = int(server.sockets[0].getsockname()[1])
    return origin


@asynccontextmanager
async def _tunnel(
    tmp_path: Path, rule: dict[str, Any] | None = None, respond: Respond = ok, **kw: Any
) -> AsyncIterator[tuple[_Env, _Origin, _Answer]]:
    async with _env(tmp_path, **kw) as env:
        env.route.set([A, B], [rule or FREE])
        origin = await _origin_env(env, respond)
        answer = await env.connect(f"{A}:443")
        assert answer.status == 200
        await answer.tls()
        yield env, origin, answer


async def _send(answer: _Answer, *parts: bytes) -> None:
    for part in parts:
        answer.writer.write(part)
        await answer.writer.drain()
        await asyncio.sleep(0.05)  # each part leaves in its own TLS record


async def _refused(answer: _Answer, origin: _Origin, raw: bytes, status: int) -> None:
    await _send(answer, raw)
    data = await _read_all(answer)
    assert data.startswith(b"HTTP/1.1 %d " % status), data[:40]
    assert b"Connection: close" in data and data.endswith(b"\r\n\r\n")
    assert origin.requests == []


# ---- refusals: nothing reaches the host ---------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "status"),
    [
        (b"POST /v1/x HTTP/1.1\r\n" + HEAD_A + b"Content-Length: 5\r\n"
         b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400),
        (b"GET /v1/x HTTP/1.1\r\n" + HEAD_A + HEAD_A + b"\r\n", 400),  # h11 refuses it
        (b"GET /v1/x HTTP/1.1\r\nHost: b.example.com\r\n\r\n", 403),
        (b"GET /v1/x HTTP/1.1\r\nHost: a.example.com:8443\r\n\r\n", 403),
        (b"GET https://b.example.com/v1/x HTTP/1.1\r\n" + HEAD_A + b"\r\n", 403),
        (b"GET * HTTP/1.1\r\n" + HEAD_A + b"\r\n", 400),
        (b"GET /v1/x HTTP/1.1\r\n" + HEAD_A + b"Proxy-Authorization: Basic eDp5\r\n\r\n", 403),
        (b"TRACE /v1/x HTTP/1.1\r\n" + HEAD_A + b"\r\n", 403),
        (b"GET /v1/x HTTP/1.1\r\n" + HEAD_A + b"Upgrade: websocket\r\n\r\n", 403),
        (b"POST /v1/x HTTP/1.1\r\n" + HEAD_A + b"Expect: 100-continue\r\n\r\n", 403),
        (b"GET /v1/x HTTP/1.1\r\n" + HEAD_A + b"X-Big: " + b"a" * 20000 + b"\r\n\r\n", 431),
        (b"POST /v1/x HTTP/1.1\r\n" + HEAD_A + b"Transfer-Encoding: gzip\r\n\r\n", 501),
        (b"GET /v1/x HTTP/1.1\r\n" + HEAD_A + b"Bad Name: x\r\n\r\n", 400),
        (b"GET /v1/x HTTP/1.0\r\n\r\n", 403),
    ],
    ids=["CL+TE", "two Hosts", "other Host", "other port", "other authority", "asterisk",
         "proxy auth", "TRACE", "Upgrade", "Expect", "oversize head", "TE gzip",
         "bad header name", "no Host"],
)  # fmt: skip
async def test_a_refusal_is_answered_in_the_tunnel(tmp_path: Path, raw: bytes, status: int) -> None:
    async with _tunnel(tmp_path) as (env, origin, answer):
        await _refused(answer, origin, raw, status)
        await env.all_handled()
        assert bytes(origin.raw) == b""
        assert env.proxy.tunnels.tunnels_of(env.route.record["sandbox_id"]) == ()


@pytest.mark.parametrize(
    ("sni", "host"), [(A, B), (B, A), (B, B)], ids=["Host differs", "SNI differs", "both differ"]
)
async def test_sni_host_and_connect_name_all_agree(tmp_path: Path, sni: str, host: str) -> None:
    async with _env(tmp_path) as env:
        env.route.set([A, B], [FREE])
        origin = await _origin_env(env, ok)
        answer = await env.connect(f"{A}:443")
        if sni == A:
            await answer.tls()
            raw = b"GET /v1/x HTTP/1.1\r\nHost: %s\r\n\r\n" % host.encode()
            await _refused(answer, origin, raw, 403)
        else:
            with pytest.raises(OSError):
                await answer.tls(sni=sni, verify=False)
        assert bytes(origin.raw) == b""


# ---- forwarding ---------------------------------------------------------------------------------


async def test_the_head_is_rebuilt_in_origin_form_with_a_canonical_host(tmp_path: Path) -> None:
    async with _tunnel(tmp_path) as (_, origin, answer):
        await _send(answer, b"GET https://A.Example.com/v1/x?q=1 HTTP/1.1\nHost: A.EXAMPLE.COM.\n"
                    b"X-A: a\n b\nConnection: x-tenant, keep-alive\nX-Tenant: t1\n"
                    b"Keep-Alive: timeout=5\nTE: trailers\nProxy-Connection: x\n\n")  # fmt: skip
        response, body, _ = await _Responses(answer).next()

        assert response.status_code == 200 and body == b"GET /v1/x?q=1 "
        raw = bytes(origin.raw)
        assert raw.startswith(b"GET /v1/x?q=1 HTTP/1.1\r\nhost: a.example.com\r\n"), raw[:60]
        assert b"x-a: a b\r\n" in raw and b"x-tenant: t1\r\n" in raw  # tokens strip nothing
        assert raw.count(b"\n") == raw.count(b"\r\n")  # no bare LF and no fold left
        for dropped in (b"connection", b"keep-alive", b"\r\nte:"):
            assert dropped not in raw.lower()


async def test_rules_hold_per_request_and_a_refusal_closes_the_tunnel(tmp_path: Path) -> None:
    async with _tunnel(tmp_path, NARROW) as (_, origin, answer):
        responses = _Responses(answer)
        await _send(answer, GET)
        assert (await responses.next())[0].status_code == 200
        await _send(answer, b"HEAD /v1/y HTTP/1.1\r\n" + HEAD_A + b"\r\n")
        assert (await responses.next("HEAD"))[1] == b""

        await _send(answer, b"POST /v1/x HTTP/1.1\r\n" + HEAD_A + b"Content-Length: 0\r\n\r\n")
        assert (await _read_all(answer)).startswith(b"HTTP/1.1 403 ")
        assert [request.target for request, _ in origin.requests] == [b"/v1/x", b"/v1/y"]


@pytest.mark.parametrize(
    ("second", "targets", "statuses"),
    [(b"/v1/z", [b"/v1/x", b"/v1/z"], [200, 200]), (b"/v10", [b"/v1/x"], [200, 403])],
    ids=["both allowed", "second outside the prefix"],
)
async def test_two_pipelined_requests_in_one_record_are_each_checked(
    tmp_path: Path, second: bytes, targets: list[bytes], statuses: list[int]
) -> None:
    async with _tunnel(tmp_path, NARROW) as (_, origin, answer):
        await _send(answer, GET + b"GET %s HTTP/1.1\r\n" % second + HEAD_A + b"\r\n")
        responses = _Responses(answer)
        got = [(await responses.next())[0].status_code for _ in statuses]

        assert got == statuses
        assert [request.target for request, _ in origin.requests] == targets


CHUNKED = (
    b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"
)


async def test_bodies_stream_both_ways_in_either_framing(tmp_path: Path) -> None:
    async with _tunnel(tmp_path, respond=fixed(CHUNKED)) as (_, origin, answer):
        responses = _Responses(answer)
        head = b"POST /v1/x HTTP/1.1\r\n" + HEAD_A
        await _send(answer, head + b"Content-Length: 11\r\n\r\nhello", b" worl", b"d")
        assert (await responses.next())[1] == b"abcde"
        await _send(
            answer,
            head + b"Transfer-Encoding: chunked\r\n\r\n4;x=1\r\nab",
            b"cd\r\n0\r\nX-Trail: t\r\n\r\n",
        )
        response, body, _ = await responses.next()

        assert (response.status_code, body) == (201, b"abcde")
        assert [body for _, body in origin.requests] == [b"hello world", b"abcd"]
        assert b"x=1" not in origin.raw and b"x-trail" not in origin.raw.lower()  # no trailer


@pytest.mark.parametrize(
    ("method", "answer_bytes", "status", "informational"),
    [
        ("HEAD", b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n", 200, []),
        ("GET", b"HTTP/1.1 204 No Content\r\n\r\n", 204, []),
        ("GET", b"HTTP/1.1 304 Not Modified\r\nETag: x\r\n\r\n", 304, []),
        ("GET", b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\n"
         b"Content-Length: 0\r\n\r\n", 200, [103]),
    ],
    ids=["HEAD", "204", "304", "1xx"],
)  # fmt: skip
async def test_bodiless_and_informational_answers_keep_the_tunnel_in_step(
    tmp_path: Path, method: str, answer_bytes: bytes, status: int, informational: list[int]
) -> None:
    respond = fixed(answer_bytes, b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nnext")
    async with _tunnel(tmp_path, respond=respond) as (_, origin, answer):
        responses = _Responses(answer)
        await _send(answer, b"%s /v1/x HTTP/1.1\r\n" % method.encode() + HEAD_A + b"\r\n")
        response, body, seen = await responses.next(method)
        assert (response.status_code, body, seen) == (status, b"", informational)

        await _send(answer, GET)  # the next request on the same tunnel still lines up
        assert (await responses.next())[1] == b"next"
        assert len(origin.requests) == 2


async def test_an_http_1_0_answer_is_read_until_close_and_ends_the_tunnel(tmp_path: Path) -> None:
    respond = fixed(b"HTTP/1.0 200 OK\r\n\r\nread until close", close=True)
    async with _tunnel(tmp_path, respond=respond) as (env, _, answer):
        await _send(answer, GET)
        response, body, _ = await _Responses(answer).next()

        assert body == b"read until close"
        assert (b"connection", b"close") in list(response.headers)
        assert await answer.closed_by_proxy()
        await env.all_handled()


async def test_an_upstream_closing_mid_body_never_completes_the_answer(tmp_path: Path) -> None:
    respond = fixed(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc", close=True)
    async with _tunnel(tmp_path, respond=respond) as (env, _, answer):
        await _send(answer, GET)
        with pytest.raises((h11.RemoteProtocolError, OSError)):
            await _Responses(answer).next()
        await env.all_handled()


@pytest.mark.parametrize(
    "answer_bytes",
    [
        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nX-Big: " + b"a" * 70000 + b"\r\nContent-Length: 0\r\n\r\n",
    ],
    ids=["CL+TE", "101", "two lengths", "oversize head"],
)
async def test_an_ambiguous_answer_is_a_502(tmp_path: Path, answer_bytes: bytes) -> None:
    async with _tunnel(tmp_path, respond=fixed(answer_bytes)) as (_, _origin, answer):
        await _send(answer, GET)
        data = await _read_all(answer)
        assert data.startswith(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0")


async def test_unasked_host_bytes_never_answer_the_next_request(tmp_path: Path) -> None:
    extra = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok" + CHUNKED  # sent with one answer
    async with _tunnel(tmp_path, respond=fixed(extra)) as (_, origin, answer):
        await _send(answer, GET)
        assert (await _Responses(answer).next())[1] == b"ok"
        await _send(answer, GET)
        assert (await _read_all(answer)).startswith(b"HTTP/1.1 502 ")
        assert len(origin.requests) == 1


async def test_a_slowloris_head_is_bounded_by_the_idle_timeout(tmp_path: Path) -> None:
    async with _tunnel(tmp_path, idle_timeout_s=0.4) as (env, origin, answer):
        started = time.monotonic()
        with suppress(OSError):
            for byte in GET[:-4] + b"\r\nX-Slow: " + b"a" * 60:
                answer.writer.write(bytes([byte]))
                await answer.writer.drain()
                await asyncio.sleep(0.05)  # each byte well inside the idle timeout
                if answer.reader.at_eof():
                    break
        assert await answer.closed_by_proxy()
        await env.all_handled()
        assert time.monotonic() - started < 2.0 and origin.requests == []


async def test_inner_refusals_are_logged_without_path_or_header_values(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    async with _tunnel(tmp_path, NARROW) as (env, origin, answer):
        await _send(answer, GET)
        await _Responses(answer).next()
        raw = b"GET /secret-path-77?k=v HTTP/1.1\r\n" + HEAD_A + b"X-Marker: hv-4711\r\n\r\n"
        await _send(answer, raw)
        assert (await _read_all(answer)).startswith(b"HTTP/1.1 403 ")
        await env.all_handled()

    assert "reason=http_path" in caplog.text and "method=GET" in caplog.text
    for marker in ("secret-path-77", "k=v", "X-Marker", "hv-4711", "/v1/x"):
        assert marker not in caplog.text
    assert len(origin.requests) == 1


async def test_a_tunnel_without_a_recorded_rule_forwards_nothing() -> None:
    client, upstream = MagicMock(), MagicMock()
    seen = Seen("sbx", A, terminate=True, epoch=1)  # no tunnel record: fail closed, read nothing

    await http_bridge.serve_http((MagicMock(), client), (MagicMock(), upstream), seen, None)
    assert not client.write.called and not upstream.write.called

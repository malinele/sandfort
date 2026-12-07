"""B13 phase 1g.2 review fixes (round 115 lane L9): desync, answer framing and tunnel lifetime.

docs/credential-injection-design.md section 4.1. tests/test_egress_http_bridge_b13.py holds the
lane's first cases and is at the 400-line limit, so the review cases live here on its harness:
- a body on GET, HEAD or OPTIONS is refused before anything reaches the host (CL.0 / TE.0),
- headers that let a host replace the method, the path or the host are refused,
- hop-by-hop headers are dropped from answers and ``Connection: close`` of an HTTP/1.1 answer
  (or a close-delimited HTTP/1.1 body) is passed on and ends the tunnel,
- a close-delimited body that ends without the host's TLS close_notify is never completed,
- the tunnel ends as soon as either side goes away, not at the idle timeout.
"""

import asyncio
import socket
import time
from pathlib import Path
from typing import Any

import h11
import pytest
from tests.test_egress_http_bridge_b13 import (
    FREE,
    GET,
    HEAD_A,
    NARROW,
    _origin_env,
    _read_all,
    _refused,
    _Responses,
    _send,
    _tunnel,
    fixed,
)
from tests.test_egress_tls_bridge_b13 import SANDBOX, _env

A = "a.example.com"
METHODS_ONLY: dict[str, Any] = {"host": A, "methods": ["GET", "POST"], "path_prefixes": None}
PREFIX_ONLY: dict[str, Any] = {"host": A, "methods": None, "path_prefixes": ["/v1/"]}
SMUGGLED = b"DELETE /admin/all HTTP/1.1\r\nHost: a.example.com\r\n\r\n"
FAST_S = 1.5  # well under the 3 s idle timeout of the lifetime tests


# ---- a body where a method gives it no meaning ----------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        b"GET /v1/x HTTP/1.1\r\n" + HEAD_A + b"Content-Length: %d\r\n\r\n" % len(SMUGGLED)
        + SMUGGLED,
        b"HEAD /v1/x HTTP/1.1\r\n" + HEAD_A + b"Content-Length: 1\r\n\r\nx",
        b"OPTIONS /v1/x HTTP/1.1\r\n" + HEAD_A + b"Content-Length: 1\r\n\r\nx",
        b"GET /v1/x HTTP/1.1\r\n" + HEAD_A + b"Transfer-Encoding: chunked\r\n\r\n"
        b"%x\r\n%s\r\n0\r\n\r\n" % (len(SMUGGLED), SMUGGLED),
        b"get /v1/x HTTP/1.1\r\n" + HEAD_A + b"Content-Length: 1\r\n\r\nx",
    ],
    ids=["GET CL.0", "HEAD", "OPTIONS", "GET TE.0", "lower-case get"],
)  # fmt: skip
async def test_a_body_on_a_bodiless_method_is_refused(tmp_path: Path, raw: bytes) -> None:
    async with _tunnel(tmp_path, NARROW if raw.startswith(b"GET") else FREE) as (env, origin, a):
        await _refused(a, origin, raw, 400)
        await env.all_handled()
        assert bytes(origin.raw) == b""


async def test_an_empty_length_on_get_and_a_post_body_still_pass(tmp_path: Path) -> None:
    async with _tunnel(tmp_path, METHODS_ONLY) as (_, origin, answer):
        responses = _Responses(answer)
        await _send(answer, b"GET /v1/x HTTP/1.1\r\n" + HEAD_A + b"Content-Length: 00\r\n\r\n")
        assert (await responses.next())[0].status_code == 200
        await _send(answer, b"POST /v1/x HTTP/1.1\r\n" + HEAD_A + b"Content-Length: 2\r\n\r\nhi")
        assert (await responses.next())[1] == b"POST /v1/x hi"
        assert [body for _, body in origin.requests] == [b"", b"hi"]


# ---- headers that replace the method, the path or the host ------------------------------------


@pytest.mark.parametrize(
    ("rule", "header", "status"),
    [
        (METHODS_ONLY, b"X-HTTP-Method-Override: DELETE", 403),
        (METHODS_ONLY, b"X-HTTP-Method: DELETE", 403),
        (METHODS_ONLY, b"x-method-override: PUT", 403),
        (PREFIX_ONLY, b"X-Original-URL: /admin/delete", 403),
        (PREFIX_ONLY, b"X-Rewrite-URL: /admin/delete", 403),
        (FREE, b"X-Forwarded-Host: b.example.com", 403),
        (FREE, b"Forwarded: host=b.example.com", 403),
    ],
    ids=["method override", "x-http-method", "x-method-override", "original url",
         "rewrite url", "forwarded host", "forwarded"],
)  # fmt: skip
async def test_an_override_header_is_refused_where_the_rule_narrows(
    tmp_path: Path, rule: dict[str, Any], header: bytes, status: int
) -> None:
    async with _tunnel(tmp_path, rule) as (env, origin, answer):
        raw = b"GET /v1/x HTTP/1.1\r\n" + HEAD_A + header + b"\r\n\r\n"
        await _refused(answer, origin, raw, status)
        await env.all_handled()
        assert bytes(origin.raw) == b""


@pytest.mark.parametrize(
    ("rule", "header"),
    [(PREFIX_ONLY, b"X-HTTP-Method-Override: DELETE"), (METHODS_ONLY, b"X-Original-URL: /a")],
    ids=["method override without methods", "url override without prefixes"],
)
async def test_an_override_header_passes_where_the_rule_does_not_narrow_it(
    tmp_path: Path, rule: dict[str, Any], header: bytes
) -> None:
    async with _tunnel(tmp_path, rule) as (_, origin, answer):
        await _send(answer, b"GET /v1/x HTTP/1.1\r\n" + HEAD_A + header + b"\r\n\r\n")
        assert (await _Responses(answer).next())[0].status_code == 200
        assert header.split(b":")[0].lower() in bytes(origin.raw)


# ---- answer headers and the end of an answer --------------------------------------------------

HOP_ANSWER = (
    b"HTTP/1.1 103 Early Hints\r\nConnection: x-early\r\nKeep-Alive: 1\r\nLink: </a>\r\n\r\n"
    b"HTTP/1.1 200 OK\r\nConnection: close, x-hop\r\nKeep-Alive: timeout=5\r\nUpgrade: h2c\r\n"
    b"Content-Length: 2\r\n\r\nok"
)


@pytest.mark.parametrize(
    "answer_bytes",
    [HOP_ANSWER, b"HTTP/1.1 200 OK\r\n\r\nread until close"],
    ids=["1.1 Connection close", "1.1 close-delimited"],
)
async def test_a_closing_http_1_1_answer_says_so_and_ends_the_tunnel(
    tmp_path: Path, answer_bytes: bytes
) -> None:
    async with _tunnel(tmp_path, respond=fixed(answer_bytes, close=True)) as (env, _, answer):
        await _send(answer, GET)
        raw = (await _read_all(answer)).lower()

        assert raw.count(b"connection:") == 1 and b"\r\nconnection: close\r\n" in raw, raw
        for dropped in (b"keep-alive", b"upgrade:", b"x-hop", b"x-early"):
            assert dropped not in raw
        assert raw.endswith(b"ok" if b"103" in answer_bytes else b"0\r\n\r\n")
        await env.all_handled()
        assert env.proxy.tunnels.tunnels_of(SANDBOX) == ()


@pytest.mark.parametrize(
    ("method", "first"),
    [("HEAD", b"HTTP/1.1 200 OK\r\n\r\n"), ("GET", b"HTTP/1.1 204 No Content\r\n\r\n")],
    ids=["HEAD", "204"],
)
async def test_a_lengthless_answer_without_a_body_keeps_the_tunnel(
    tmp_path: Path, method: str, first: bytes
) -> None:
    respond = fixed(first, b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nnext")
    async with _tunnel(tmp_path, respond=respond) as (_, origin, answer):
        responses = _Responses(answer)
        await _send(answer, b"%s /v1/x HTTP/1.1\r\n" % method.encode() + HEAD_A + b"\r\n")
        response, _, _ = await responses.next(method)
        assert (b"connection", b"close") not in list(response.headers)
        await _send(answer, GET)
        assert (await responses.next())[1] == b"next" and len(origin.requests) == 2


async def _ragged_origin(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """Answers close-delimited, then sends a TCP FIN without TLS close_notify (a cut on path)."""
    await reader.readuntil(b"\r\n\r\n")
    writer.write(b"HTTP/1.0 200 OK\r\n\r\npartial-")
    await writer.drain()
    await asyncio.sleep(0.05)
    writer.get_extra_info("socket").shutdown(socket.SHUT_WR)
    await asyncio.sleep(1.0)
    writer.transport.abort()


async def test_a_close_delimited_body_cut_without_close_notify_never_completes(
    tmp_path: Path,
) -> None:
    async with _env(tmp_path) as env:
        env.route.set([A], [FREE])
        await _origin_env(env, fixed(b""))  # installs the HTTP layer and the origin certificate
        server = await asyncio.start_server(
            _ragged_origin, "127.0.0.1", 0, ssl=env.pki.server_context(A)
        )
        env.servers.append(server)
        env.upstream_port = int(server.sockets[0].getsockname()[1])
        answer = await env.connect(f"{A}:443")
        await answer.tls()
        await _send(answer, GET)

        with pytest.raises((h11.RemoteProtocolError, OSError)):
            await _Responses(answer).next()
        await env.all_handled()


# ---- the tunnel ends when either side goes away ----------------------------------------------


async def test_a_host_closing_an_idle_keep_alive_ends_the_tunnel_at_once(tmp_path: Path) -> None:
    keep = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    async with _tunnel(tmp_path, respond=fixed(keep, close=True), idle_timeout_s=3.0) as (
        env, _, answer,
    ):  # fmt: skip
        await _send(answer, GET)
        assert (await _Responses(answer).next())[1] == b"ok"
        started = time.monotonic()

        assert await answer.closed_by_proxy()
        await env.all_handled()
        assert time.monotonic() - started < FAST_S
        assert env.proxy.tunnels.tunnels_of(SANDBOX) == () and env.proxy.open_connections == 0


async def test_a_sandbox_leaving_mid_answer_ends_the_tunnel_at_once(tmp_path: Path) -> None:
    partial = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc"
    async with _tunnel(tmp_path, respond=fixed(partial), idle_timeout_s=3.0) as (env, _, answer):
        await _send(answer, GET)
        await asyncio.wait_for(answer.reader.read(65536), 2.0)
        started = time.monotonic()
        answer.writer.transport.abort()

        await env.all_handled()
        assert time.monotonic() - started < FAST_S
        assert env.proxy.tunnels.tunnels_of(SANDBOX) == () and env.proxy.open_connections == 0

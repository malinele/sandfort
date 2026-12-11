"""The HTTP layer of a terminated tunnel (B13 phase 1g.2, docs/credential-injection-design.md 4.1).

``sandfort.egress.tls_bridge`` calls ``serve_http(client, upstream, seen, idle_timeout_s)`` once
both TLS sessions are up. Requests are handled one at a time:

- The sandbox side is an ``h11`` server connection and the host side an ``h11`` client
  connection, both with a bounded head (``MAX_REQUEST_HEAD_BYTES``, ``MAX_RESPONSE_HEAD_BYTES``).
  A head must arrive within the head budget (the idle timeout, at most ``HEAD_TIMEOUT_S``) from
  its first byte, so a slow head cannot hold the tunnel.
- Each request goes through ``http_rules.check_request`` against the CONNECT host
  (``Seen.host``), the CONNECT port and the rule recorded with the tunnel (``TunnelRecord.tls``),
  then ``http_forward.forward_problem`` (a body on GET, HEAD or OPTIONS, and headers that
  replace the host, a narrowed method or a narrowed path), so keep-alive and pipelined requests
  are each checked. A refusal answers the reason's status inside the tunnel (an unparsable head
  answers h11's hint: 400, 431 or 501) and closes it.
- An admitted request is re-serialized: origin-form target, ``Host`` set to the CONNECT host,
  hop-by-hop headers dropped, the ``Connection`` tokens of the sandbox not acted on (they remove
  no other header), the body re-framed by h11 and trailers dropped.
- Bytes the host sent that no request asked for (after an answer, or while the tunnel was idle)
  are a 502 for the next request, so an answer can never be paired with the wrong request.
- The answer is relayed the same way: 1xx (not 101), HEAD, 204 and 304 framing and HTTP/1.0
  read-until-close are h11's. An answer h11 refuses, a 101, or one with ``Content-Length`` and
  ``Transfer-Encoding`` is a 502 when nothing of it was sent, else the tunnel closes. An answer
  that ends the upstream connection (HTTP/1.0, ``Connection: close``, or a body that ends when
  the host closes) is sent with ``Connection: close`` and ends the tunnel. A body that ends
  when the host closes is completed only after the host's TLS close_notify. After a bare TCP
  FIN the sandbox connection is aborted, so the sandbox never sees a cut body as complete.
- Each read also watches the other side: the tunnel ends as soon as the host closes while no
  request is open, or the sandbox goes away while an answer is on its way, not at the idle
  timeout.

The two watch tasks are cancelled and awaited when the exchange ends or is cancelled, so
cancelling the handler task stops everything. A refusal is logged with the sandbox id, host,
method and reason, never the target, a header or a body. A connection error on either side
(``OSError``, which includes the idle ``TimeoutError``) ends the tunnel quietly, so a reset after
a refusal was counted adds no second count and raises nothing into the proxy handler. When
``counting(metrics)`` built the layer, a refusal by one of the eight ``http_rules`` reasons is
also counted once in ``sandfort_egress_http_denied_total{reason}``. The count changes nothing the
layer forwards or refuses, and a malformed head or an upstream fault (``REASON_MALFORMED``,
``REASON_UPSTREAM``) is not counted.
"""

import asyncio
import logging
from collections.abc import Awaitable, Callable
from functools import partial
from http import HTTPStatus
from typing import Any

import h11

from sandfort.egress.admission import Seen
from sandfort.egress.http_forward import (
    CLOSE,
    HOP_BY_HOP,
    REQUEST_DROPPED,
    closed_cleanly,
    closes,
    forward_problem,
    head_size,
    kept,
    read_until_close,
)
from sandfort.egress.http_rules import (
    DEFAULT_PORT,
    STATUS_BY_REASON,
    _split_target,
    check_request,
    framing_problem,
)
from sandfort.egress.metrics import EgressMetrics
from sandfort.egress.policy_wire import TlsHost
from sandfort.egress.relay import RELAY_CHUNK_BYTES, Connection, Deny, send_error

MAX_REQUEST_HEAD_BYTES = 16 * 1024
MAX_RESPONSE_HEAD_BYTES = 64 * 1024
HEAD_TIMEOUT_S = 15.0
REASON_MALFORMED = "http_malformed"  # a log reason, not a metric class
REASON_UPSTREAM = "upstream_http"
REASON_TRUNCATED = "upstream_truncated"
_MAX_LOGGED_METHOD = 16

_log = logging.getLogger("sandfort.egress")


class _Refused(Exception):
    """Answer ``status`` when nothing of an answer was sent yet, then close."""

    def __init__(self, status: int, reason: str) -> None:
        super().__init__(reason)
        self.status, self.reason = status, reason


def buffered(reader: asyncio.StreamReader) -> int:
    """Bytes the reader holds that nobody has read yet; fails closed if asyncio changes."""
    buffer = getattr(reader, "_buffer", None)
    if not isinstance(buffer, bytearray):
        raise RuntimeError("asyncio.StreamReader has no _buffer: pipelined bytes are unchecked")
    return len(buffer)


class _Exchange:
    """One terminated tunnel: the two h11 connections and the request loop."""

    def __init__(
        self, client: Connection, upstream: Connection, seen: Seen, rule: TlsHost, port: int,
        idle_timeout_s: float | None,
    ) -> None:  # fmt: skip
        self.client, self.upstream, self.seen = client, upstream, seen
        self.rule, self.port, self.idle = rule, port, idle_timeout_s
        self.head_budget = (
            HEAD_TIMEOUT_S if idle_timeout_s is None else min(idle_timeout_s, HEAD_TIMEOUT_S)
        )
        self.inner = h11.Connection(h11.SERVER, max_incomplete_event_size=MAX_REQUEST_HEAD_BYTES)
        self.outer = h11.Connection(h11.CLIENT, max_incomplete_event_size=MAX_RESPONSE_HEAD_BYTES)
        self.host = seen.host if port == DEFAULT_PORT else f"{seen.host}:{port}"
        self.method = "-"

    async def run(self) -> None:
        # Resolve on connection_lost and read nothing, so pipelined bytes and backpressure stay.
        self.client_gone = asyncio.ensure_future(self.client[1].wait_closed())
        self.upstream_gone = asyncio.ensure_future(self.upstream[1].wait_closed())
        try:
            await self._cycles()
        finally:
            watches = (self.client_gone, self.upstream_gone)
            for watch in watches:
                watch.cancel()
            await asyncio.wait(watches)
            for watch in watches:  # mark a connection_lost error as seen
                _ = watch.cancelled() or watch.exception()

    async def _cycles(self) -> None:
        while True:
            request = await self._request()
            if request is None:
                return
            if self.outer.trailing_data[0] or buffered(self.upstream[0]):
                raise _Refused(HTTPStatus.BAD_GATEWAY, REASON_UPSTREAM)  # bytes nobody asked for
            if self.upstream_gone.done() or self.upstream[0].at_eof():
                return  # the host closed before a pipelined request: end like a closed keep-alive
            await self._forward(request)
            if not await self._answer(request.method):
                return
            if {self.inner.our_state, self.inner.their_state, self.outer.our_state,
                    self.outer.their_state} != {h11.DONE}:  # fmt: skip
                return
            self.inner.start_next_cycle()
            self.outer.start_next_cycle()

    async def _read(
        self,
        reader: asyncio.StreamReader,
        watch: asyncio.Future[None] | None,
        timeout: float | None,
    ) -> bytes | None:
        """One read of ``reader``, or None when ``watch`` (the other side's close) ends first."""
        if watch is None:
            return await asyncio.wait_for(reader.read(RELAY_CHUNK_BYTES), timeout)
        read = asyncio.ensure_future(reader.read(RELAY_CHUNK_BYTES))
        racing: set[asyncio.Future[Any]] = {read, watch}
        try:
            await asyncio.wait(racing, timeout=timeout, return_when=asyncio.FIRST_COMPLETED)
        finally:
            read.cancel()  # a cancelled read leaves the reader's buffer as it was
            await asyncio.wait({read})
        if not read.cancelled():
            return read.result()  # data wins over a close seen in the same turn
        if watch.done():
            return None
        raise TimeoutError

    async def _receive(
        self, conn: h11.Connection, reader: asyncio.StreamReader, *, head: bool,
        watch: asyncio.Future[None] | None = None,
    ) -> object:  # fmt: skip
        """The next event of ``conn`` (never ``NEED_DATA``), or None when ``watch`` ended first.

        A started head has a time budget.
        """
        loop = asyncio.get_running_loop()
        deadline: float | None = None
        while (event := conn.next_event()) is h11.NEED_DATA:
            timeout = self.idle
            if head and conn.trailing_data[0]:
                deadline = deadline or loop.time() + self.head_budget
                left = deadline - loop.time()
                timeout = left if timeout is None else min(timeout, left)
            if timeout is not None and timeout <= 0:
                raise TimeoutError
            if (data := await self._read(reader, watch, timeout)) is None:
                return None
            conn.receive_data(data)
        return event

    async def _write(self, writer: asyncio.StreamWriter, data: bytes) -> None:
        if data:
            writer.write(data)
            await asyncio.wait_for(writer.drain(), self.idle)

    async def _request(self) -> h11.Request | None:
        """The next admitted request, or None when the tunnel ends (a refusal is answered)."""
        try:
            event = await self._receive(
                self.inner, self.client[0], head=True, watch=self.upstream_gone
            )
        except h11.RemoteProtocolError as exc:
            raise _Refused(exc.error_status_hint, REASON_MALFORMED) from None
        if not isinstance(event, h11.Request):
            return None  # the sandbox or the host closed the connection
        method = event.method.decode("ascii", "replace")
        self.method = method if len(method) <= _MAX_LOGGED_METHOD else "-"
        if head_size(event.method + event.target, event.headers) > MAX_REQUEST_HEAD_BYTES:
            raise _Refused(HTTPStatus.REQUEST_HEADER_FIELDS_TOO_LARGE, REASON_MALFORMED)
        headers = list(event.headers)
        reason = check_request(
            event.method, event.target, headers, connect_host=self.seen.host,
            connect_port=self.port, rule=self.rule,
        ) or forward_problem(event.method, headers, self.rule)  # fmt: skip
        if reason is not None:
            raise _Refused(STATUS_BY_REASON[reason], reason)
        return event

    async def _forward(self, request: h11.Request) -> None:
        """Send the re-serialized head, then stream the request body to the host."""
        problem, origin = _split_target(request.target.decode("ascii"), self.seen.host, self.port)
        if problem is not None:  # check_request accepted the same target: never expected
            raise _Refused(STATUS_BY_REASON[problem], problem)
        headers = [(b"host", self.host.encode("ascii")), *kept(request.headers, REQUEST_DROPPED)]
        writer = self.upstream[1]
        head = h11.Request(method=request.method, target=origin.encode("ascii"), headers=headers)
        await self._write(writer, self.outer.send(head) or b"")
        while True:
            try:
                event = await self._receive(self.inner, self.client[0], head=False)
            except h11.RemoteProtocolError as exc:
                raise _Refused(exc.error_status_hint, REASON_MALFORMED) from None
            if isinstance(event, h11.Data):
                await self._write(writer, self.outer.send(h11.Data(data=event.data)) or b"")
            elif isinstance(event, h11.EndOfMessage):
                await self._write(writer, self.outer.send(h11.EndOfMessage()) or b"")
                return
            else:  # the sandbox closed in the middle of a body
                raise ConnectionResetError("request body incomplete")

    async def _outer_event(self, *, head: bool) -> object:
        try:
            return await self._receive(
                self.outer, self.upstream[0], head=head, watch=self.client_gone
            )
        except h11.RemoteProtocolError:
            raise _Refused(HTTPStatus.BAD_GATEWAY, REASON_UPSTREAM) from None

    async def _answer(self, method: bytes) -> bool:
        """Relay the host's answer; False when the tunnel ends after it."""
        writer = self.client[1]
        while isinstance(event := await self._outer_event(head=True), h11.InformationalResponse):
            if event.status_code == HTTPStatus.SWITCHING_PROTOCOLS:
                raise _Refused(HTTPStatus.BAD_GATEWAY, REASON_UPSTREAM)
            informational = h11.InformationalResponse(
                status_code=event.status_code, headers=kept(event.headers, HOP_BY_HOP),
                reason=event.reason,
            )  # fmt: skip
            await self._write(writer, self.inner.send(informational) or b"")
        if event is None:
            return False  # the sandbox went away while it waited
        if not isinstance(event, h11.Response) or framing_problem(event.headers) is not None:
            raise _Refused(HTTPStatus.BAD_GATEWAY, REASON_UPSTREAM)
        if head_size(event.reason, event.headers) > MAX_RESPONSE_HEAD_BYTES:
            raise _Refused(HTTPStatus.BAD_GATEWAY, REASON_UPSTREAM)
        until_close = read_until_close(method, event)
        closing = closes(event) or until_close
        headers = kept(event.headers, HOP_BY_HOP) + ([CLOSE] if closing else [])
        response = h11.Response(status_code=event.status_code, headers=headers, reason=event.reason)
        await self._write(writer, self.inner.send(response) or b"")
        while True:
            try:
                event = await self._receive(
                    self.outer, self.upstream[0], head=False, watch=self.client_gone
                )
            except h11.RemoteProtocolError:
                return False  # cut short: the sandbox never sees a complete answer
            if isinstance(event, h11.Data):
                await self._write(writer, self.inner.send(h11.Data(data=event.data)) or b"")
            elif isinstance(event, h11.EndOfMessage):
                if until_close and not closed_cleanly(self.upstream[1]):
                    _log.info(
                        "drop sandbox=%s host=%r method=%s reason=%s",
                        self.seen.sandbox_id, self.seen.host, self.method, REASON_TRUNCATED,
                    )  # fmt: skip
                    writer.transport.abort()  # no close_notify: the cut stays visible
                    return False
                await self._write(writer, self.inner.send(h11.EndOfMessage()) or b"")
                return not closing
            else:  # ConnectionClosed, or None when the sandbox went away
                return False


async def serve_http(
    client: Connection,
    upstream: Connection,
    seen: Seen,
    idle_timeout_s: float | None,
    *,
    metrics: EgressMetrics | None = None,
) -> None:
    """Check and forward the requests of one terminated tunnel until either side ends it.

    With ``metrics`` a refusal by an ``http_rules`` reason is counted once, as it is logged.
    """
    tunnel = seen.tunnel
    if tunnel is None or tunnel.tls is None:  # no recorded rule: forward nothing
        return
    exchange = _Exchange(client, upstream, seen, tunnel.tls, tunnel.port, idle_timeout_s)
    try:
        await exchange.run()
    except _Refused as refused:
        _log.info(
            "refuse sandbox=%s host=%r method=%s reason=%s",
            seen.sandbox_id, seen.host, exchange.method, refused.reason,
        )  # fmt: skip
        if metrics is not None:
            metrics.http_denied(refused.reason)  # never raises; ignores a reason not in the eight
        if exchange.inner.our_state in (h11.IDLE, h11.SEND_RESPONSE):  # nothing of an answer sent
            try:
                status = HTTPStatus(refused.status)
            except ValueError:  # a hint outside the standard codes: a plain 400
                status = HTTPStatus.BAD_REQUEST
            await send_error(client[1], Deny(int(status), status.phrase, refused.reason))
    except h11.LocalProtocolError:  # an answer h11 will not send to this client
        return
    except OSError:  # idle or a slow head (TimeoutError), or a peer that reset: end like the relay
        return


def counting(
    metrics: EgressMetrics,
) -> Callable[[Connection, Connection, Seen, float | None], Awaitable[None]]:
    """``serve_http`` that counts the refusals of its tunnels into ``metrics`` (the proxy's own)."""
    return partial(serve_http, metrics=metrics)

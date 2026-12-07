"""The TLS bridge of the egress proxy (B13 phase 1f, docs/credential-injection-design.md 4.1).

For a tunnel that admission marked ``Seen.terminate`` (a v2 credential, a TLS host with a
rule-free entry), ``sandfort.egress.after_admission.serve_admitted`` calls ``prepare`` before
the 200 and ``serve`` after it:

- ``prepare`` refuses (400) when the client sent bytes after the CONNECT head: they would sit in
  the plain ``StreamReader`` buffer and reach the HTTP layer as if they had been decrypted (the
  STARTTLS injection). It builds the server context for the leaf, then upgrades the upstream to
  TLS verified against the proxy host's roots with the CONNECT host as SNI and name. A failed
  upstream handshake is a 502 ``upstream tls failed``, before any 200. The client buffer is
  checked again after that handshake, with no await before the 200.
- ``serve`` takes the client's handshake (SNI must name the CONNECT host, ``tls_context``) and
  runs the HTTP layer over the two decrypted streams. A client handshake that fails or does not
  start within ``handshake_timeout_s`` ends as a drop, and ``shutdown_timeout_s`` bounds the
  wait for a silent peer's close_notify (the asyncio default is 30 s).

The handshake timeouts are outside ``admission_cap_s``, which bounds admission only.

The switch (phase 1g): ``bridge_from`` builds a bridge whenever ``SANDFORT_EGRESS_TLS_SECRET`` is
set, with ``sandfort.egress.http_bridge.serve_http`` as the HTTP layer, which checks every
request against the host's rule. Without the secret it builds none and every TLS host keeps the
round 114 403. Nothing here logs a host, a path, a header or an SNI.
"""

import asyncio
import logging
import ssl
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime

from sandfort.egress.admission import Seen
from sandfort.egress.http_bridge import buffered as buffered  # re-export: one definition
from sandfort.egress.http_bridge import serve_http
from sandfort.egress.proxy_limits import ProxyConfig
from sandfort.egress.relay import Connection, Deny
from sandfort.egress.tls_ca import LeafCache
from sandfort.egress.tls_context import ContextCache, default_upstream_context

HANDSHAKE_TIMEOUT_S = 10.0
SHUTDOWN_TIMEOUT_S = 5.0
UPSTREAM_TLS_FAILED = "upstream tls failed"
PIPELINED = "bytes before the tunnel was established"
BRIDGE_UNAVAILABLE = "tls bridge unavailable"

type HttpLayer = Callable[[Connection, Connection, Seen, float | None], Awaitable[None]]

_log = logging.getLogger("sandfort.egress")


def _utc_now() -> datetime:
    return datetime.now(UTC)


async def upgrade(
    writer: asyncio.StreamWriter,
    context: ssl.SSLContext,
    *,
    server_hostname: str | None,
    handshake_timeout_s: float,
    shutdown_timeout_s: float,
) -> None:
    """``StreamWriter.start_tls`` that leaves the writer closable when the handshake fails.

    A failed or cancelled handshake closes the transport while the TLS protocol owns it, so the
    stream protocol never hears ``connection_lost`` and ``wait_closed`` would wait forever.
    """
    protocol = writer.transport.get_protocol()
    try:
        await writer.start_tls(
            context,
            server_hostname=server_hostname,
            ssl_handshake_timeout=handshake_timeout_s,
            ssl_shutdown_timeout=shutdown_timeout_s,
        )
    except BaseException:
        protocol.connection_lost(None)
        raise


class TlsBridge:
    """Terminates the sandbox's TLS with a leaf of its CA and re-encrypts toward the host."""

    def __init__(
        self,
        leaves: LeafCache,
        http_layer: HttpLayer,
        *,
        upstream_context: ssl.SSLContext | None = None,
        handshake_timeout_s: float = HANDSHAKE_TIMEOUT_S,
        shutdown_timeout_s: float = SHUTDOWN_TIMEOUT_S,
        now: Callable[[], datetime] = _utc_now,
        leaf_root: str | None = None,
    ) -> None:
        self.contexts = ContextCache(leaves, root=leaf_root)
        self.upstream_context = upstream_context or default_upstream_context()
        self.handshake_timeout_s = handshake_timeout_s
        self.shutdown_timeout_s = shutdown_timeout_s
        self._http_layer = http_layer
        self._now = now

    async def prepare(
        self, reader: asyncio.StreamReader, upstream: Connection, seen: Seen
    ) -> ssl.SSLContext:
        """Before the 200: no pipelined bytes, a server context, a verified upstream session."""
        if buffered(reader):
            raise Deny(400, "Bad Request", PIPELINED)
        if seen.epoch is None:  # admission sets it with ``terminate``
            raise Deny(503, "Service Unavailable", BRIDGE_UNAVAILABLE)
        try:
            context = self.contexts.get(seen.sandbox_id, seen.epoch, seen.host, now=self._now())
        except (OSError, ValueError):  # no private directory for the leaf: fail closed
            raise Deny(503, "Service Unavailable", BRIDGE_UNAVAILABLE) from None
        upstream_reader, upstream_writer = upstream
        if buffered(upstream_reader):  # plaintext from the network must not pass as TLS
            raise Deny(502, "Bad Gateway", UPSTREAM_TLS_FAILED)
        try:
            await upgrade(
                upstream_writer,
                self.upstream_context,
                server_hostname=seen.host,
                handshake_timeout_s=self.handshake_timeout_s,
                shutdown_timeout_s=self.shutdown_timeout_s,
            )
        except (OSError, TimeoutError):  # ssl.SSLError is an OSError; no error text is logged
            raise Deny(502, "Bad Gateway", UPSTREAM_TLS_FAILED) from None
        if buffered(reader):  # sent while the upstream handshake ran
            raise Deny(400, "Bad Request", PIPELINED)
        return context

    async def serve(
        self,
        client: Connection,
        upstream: Connection,
        context: ssl.SSLContext,
        seen: Seen,
        idle_timeout_s: float | None,
    ) -> None:
        """After the 200 (written, not drained): the client handshake, then the HTTP layer."""
        reader, writer = client
        if buffered(reader):  # cannot happen without an await since the check in prepare
            raise ConnectionResetError("bytes before the client handshake")
        await upgrade(
            writer,
            context,
            server_hostname=None,
            handshake_timeout_s=self.handshake_timeout_s,
            shutdown_timeout_s=self.shutdown_timeout_s,
        )
        await self._http_layer(client, upstream, seen, idle_timeout_s)


def bridge_from(config: ProxyConfig, http_layer: HttpLayer = serve_http) -> TlsBridge | None:
    """The bridge for ``config`` (the HTTP layer of phase 1g), or None without the TLS secret."""
    if not config.tls_secret:
        return None
    paths = ssl.get_default_verify_paths()
    _log.info("egress tls bridge on, upstream roots: %s", paths.cafile or paths.capath or "-")
    return TlsBridge(LeafCache(config.tls_secret), http_layer)

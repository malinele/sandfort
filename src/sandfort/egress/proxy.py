"""CONNECT-method forward proxy that enforces a per-sandbox egress allowlist.

Credentials arrive as ``Proxy-Authorization: Basic base64(<sandbox_id>:<egress token>)``
(``sandfort.egress.auth``). A v1 token (``sandfort.egress.tokens``) carries the sandbox's
allowlist; a v2 token (``sandfort.egress.tokens_v2``) names the sandbox and a credential epoch,
and the policy is looked up through ``sandfort.egress.policy_client`` when
``SANDFORT_EGRESS_POLICY_URL`` is set (then v1 tokens are looked up too and the stored row
decides; ``sandfort.egress.admission`` has the decision table, ``sandfort.egress.tunnels``
closes open tunnels a changed policy no longer admits).
For ``CONNECT host:port`` the proxy verifies the token, matches ``host`` against the allowlist
(``sandfort.egress.rules``), refuses ports outside the allowed-ports setting, resolves the name
itself and vets every resolved address with ``sandfort.webhooks.ssrf.check_address`` and the
denied CIDRs (loopback, link-local, RFC 1918, the node's own addresses by default), so a tenant
that controls DNS for an allowlisted name cannot make the proxy dial the host itself. It
connects to a vetted address and keeps that set pinned for the sandbox and name for
``dns_pin_s`` seconds (``sandfort.egress.pinning``), so a second DNS answer cannot redirect a
later connection, then relays bytes both ways (``sandfort.egress.relay``) until either side
closes or the tunnel is idle for too long. Tunnels per sandbox, connections in total and
unauthenticated connections per source are all bounded.

The proxy fails closed: a bad or missing credential (407), a name outside the allowlist or a
blocked address or port (403), too many tunnels or unauthenticated connections (429), the
global ceiling or an unavailable policy (503), an unresolvable name or unreachable upstream
(502) and any method other than CONNECT (405) are answered with an error and the connection is
closed. Decisions are logged to stderr with the sandbox id, target host and ``gen=``, never the
credential; a refused name only as its length and a keyed digest (``sandfort.egress.logname``),
repeated denies once per interval (``sandfort.egress.deny_log``). Every decision is also counted
with bounded labels (``sandfort.egress.metrics``), served on loopback only when configured
(``sandfort.egress.metrics_listener``) and counted per verified sandbox in an in-memory tally
(``sandfort.egress.summary``), which ``sandfort.egress.report_client`` reports to the api when
``SANDFORT_EGRESS_REPORT_S`` is set (the stop on SIGTERM is in ``sandfort.egress.stop_signal``).
The dial, the 200 and relay, the deny and drop answers and the release of slots are in
``sandfort.egress.after_admission``. The TLS bridge (``sandfort.egress.tls_bridge``) is built
only when ``SANDFORT_EGRESS_TLS_SECRET`` is set. The request read is bounded by
``REQUEST_TIMEOUT_S``, everything after it by ``admission_cap_s``.
``SANDFORT_EGRESS_SECRET`` is required; the other settings are in
``sandfort.egress.proxy_limits`` and docs/operations.md. ``EgressProxy`` is permissive;
``ProxyConfig`` (re-exported) and ``EgressProxy.from_config`` are restrictive.
"""

import asyncio
import ipaddress
import logging
import os
import sys
import time
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from contextlib import aclosing, suppress
from datetime import datetime
from typing import Self

from sandfort.egress.admission import (
    NO_POLICY_WARNING,
    Seen,
    admission_cap_s,
    admit_target,
    policy_client_from,
    wire_policy,
)
from sandfort.egress.after_admission import (
    answer_denied,
    dial,
    finish,
    note_dropped,
    serve_admitted,
)
from sandfort.egress.auth import EgressCredential, authenticate_connect
from sandfort.egress.deny_log import DenyLog
from sandfort.egress.dns_sink import serving_dns_sink
from sandfort.egress.http_bridge import counting
from sandfort.egress.metrics import EgressMetrics
from sandfort.egress.metrics_listener import serving_metrics
from sandfort.egress.pinning import PinStore
from sandfort.egress.policy_client import PolicyClient, PolicyEntry
from sandfort.egress.proxy_limits import (
    DEFAULT_LISTEN_HOST,
    DEFAULT_LISTEN_PORT,
    ENV_LISTEN_HOST,
    ENV_LISTEN_PORT,
    ENV_SECRET,
    PROBE_V4,
    PROBE_V6,
    IpNetwork,
    ProxyConfig,
    discover_local_addresses,
    host_allowed,
)
from sandfort.egress.relay import (
    MAX_HEADER_LINES,
    MAX_LINE_BYTES,
    RELAY_CHUNK_BYTES,
    Connection,
    Deny,
    Request,
    parse_target,
    read_request,
    relay,
)
from sandfort.egress.rules import target_address
from sandfort.egress.slots import ConnectionSlots
from sandfort.egress.stop_signal import HandlerSet, serve_until_stopped
from sandfort.egress.summary import EgressTally
from sandfort.egress.tls_bridge import TlsBridge, bridge_from
from sandfort.egress.tokens import LEGACY_TOKEN_CUTOVER
from sandfort.egress.tunnels import TunnelRegistry, stop_sweeper, sweep_while_serving
from sandfort.egress.upstream import (
    CONNECT_TIMEOUT_S as CONNECT_TIMEOUT_S,  # re-export: proxy.CONNECT_TIMEOUT_S still resolves
)
from sandfort.egress.upstream import AddressCheck, Resolver, open_tunnel
from sandfort.webhooks.ssrf import IpAddress, check_address, resolve_host

__all__ = [
    "DEFAULT_LISTEN_HOST",
    "DEFAULT_LISTEN_PORT",
    "ENV_LISTEN_HOST",
    "ENV_LISTEN_PORT",
    "ENV_SECRET",
    "MAX_HEADER_LINES",
    "MAX_LINE_BYTES",
    "PROBE_V4",
    "PROBE_V6",
    "RELAY_CHUNK_BYTES",
    "Connection",
    "EgressProxy",
    "IpNetwork",
    "ProxyConfig",
    "build_proxy",
    "discover_local_addresses",
    "host_allowed",
    "main",
    "relay",
]

REQUEST_TIMEOUT_S = 15.0  # bounds reading the request line and headers only

_log = logging.getLogger("sandfort.egress")


class EgressProxy:
    """The CONNECT proxy. ``resolver`` and ``checker`` are seams for tests.

    ``denied_networks``, ``allowed_ports`` (``None`` = any), ``max_connections`` (per sandbox),
    ``max_total_connections``, ``max_preauth_per_source`` (``None`` = unbounded),
    ``idle_timeout_s`` and ``max_token_lifetime_s`` default to no restriction here;
    ``from_config`` applies the configured, restrictive values. ``legacy_cutover`` (``None``
    here, ``LEGACY_TOKEN_CUTOVER`` from ``from_config``) exempts tokens issued before it from
    the lifetime limit. ``policy_client`` (``None`` = policy channel off) is the policy lookup.
    """

    def __init__(
        self,
        secret: str,
        *,
        resolver: Resolver = resolve_host,
        checker: AddressCheck = check_address,
        denied_networks: Sequence[IpNetwork] = (),
        allowed_ports: Collection[int] | None = None,
        max_connections: int | None = None,
        max_total_connections: int | None = None,
        max_preauth_per_source: int | None = None,
        idle_timeout_s: float | None = None,
        max_token_lifetime_s: int | None = None,
        legacy_cutover: datetime | None = None,
        policy_client: PolicyClient | None = None,
        dns_pin_s: float = 0,
        deny_log: DenyLog | None = None,
        tls_bridge: TlsBridge | None = None,
        metrics: EgressMetrics | None = None,
    ) -> None:
        self._secret = secret
        self._bridge = tls_bridge  # None: every TLS host keeps the round 114 403
        self._deny_log = deny_log or DenyLog()
        self.metrics = EgressMetrics() if metrics is None else metrics
        self.tally = EgressTally(self.metrics)
        self.handlers = HandlerSet()  # what each open handler reached, for the stop
        self._resolver = resolver
        self._checker = checker
        self._denied = tuple(denied_networks)
        self._ports = None if allowed_ports is None else frozenset(allowed_ports)
        self._idle_timeout_s = idle_timeout_s
        self._max_token_lifetime_s = max_token_lifetime_s
        self._legacy_cutover = legacy_cutover
        self._legacy_noted: set[str] = set()  # sandboxes already logged for a legacy token
        self._slots = ConnectionSlots(
            max_connections, max_total_connections, max_preauth_per_source
        )
        self._policy = policy_client
        self._tunnels, lookup_s = wire_policy(policy_client)
        self._pins = PinStore(dns_pin_s, policy_client.clock if policy_client else time.monotonic)
        if policy_client is not None:  # one change callback: the registry and the pins both hear it
            policy_client.set_on_change(self._policy_changed)
        self._sweeper: asyncio.Task[None] | None = None
        self._admission_cap_s = admission_cap_s(lookup_s)

    @classmethod
    def from_config(
        cls,
        config: ProxyConfig,
        *,
        local_addresses: Iterable[IpAddress] = (),
        resolver: Resolver = resolve_host,
        checker: AddressCheck = check_address,
    ) -> Self:
        """Build a proxy with the configured limits; the node's own addresses are denied too."""
        networks: list[IpNetwork] = [ipaddress.ip_network(c) for c in config.denied_cidrs]
        networks.extend(ipaddress.ip_network(address) for address in local_addresses)
        return cls(
            config.secret,
            resolver=resolver,
            checker=checker,
            denied_networks=networks,
            allowed_ports=config.allowed_ports,
            max_connections=config.max_connections,
            max_total_connections=config.max_total_connections,
            max_preauth_per_source=config.max_preauth_per_source,
            idle_timeout_s=config.idle_timeout_s,
            max_token_lifetime_s=config.token_ttl_s,
            legacy_cutover=LEGACY_TOKEN_CUTOVER,
            policy_client=policy_client_from(config),
            dns_pin_s=config.dns_pin_s,
            tls_bridge=bridge_from(config, counting(metrics := EgressMetrics())),  # one registry
            metrics=metrics,
        )

    @property
    def denied_networks(self) -> tuple[IpNetwork, ...]:
        return self._denied

    @property
    def allowed_ports(self) -> frozenset[int] | None:
        """The CONNECT target ports this proxy accepts (``None`` = any)."""
        return self._ports

    @property
    def open_connections(self) -> int:
        """Client connections currently holding a global slot."""
        return self._slots.open_connections

    @property
    def tunnels(self) -> TunnelRegistry:
        """The registry of admitted, still open tunnels."""
        return self._tunnels

    def _policy_changed(self, sandbox_id: str, entry: PolicyEntry) -> None:
        self._tunnels.recheck_sandbox(sandbox_id, entry)
        self._pins.recheck_sandbox(sandbox_id, entry)  # also when the sandbox holds no tunnel

    def unauthenticated_from(self, source: str) -> int:
        """Connections from ``source`` that have not authenticated yet."""
        return self._slots.unauthenticated_from(source)

    async def sweep_once(self) -> None:
        """Refresh the policy of every sandbox with tunnels and close what it no longer admits."""
        if self._policy is not None:
            await self._tunnels.sweep_once(self._policy)

    async def start(self, host: str, port: int) -> asyncio.Server:
        server = await asyncio.start_server(self.handle, host, port, limit=MAX_LINE_BYTES)
        if self._policy is not None:
            sweep = sweep_while_serving(self._tunnels, self._policy, server.is_serving)
            self._sweeper = asyncio.create_task(sweep)
        return server

    async def aclose(self) -> None:
        await stop_sweeper(self._sweeper, self._policy)

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        seen = self.handlers.add(Seen(), writer)
        try:
            self._slots.enter(writer, seen)
            request = await asyncio.wait_for(read_request(reader), REQUEST_TIMEOUT_S)
            upstream = await asyncio.wait_for(self._admit(request, seen), self._admission_cap_s)
            await serve_admitted(
                reader,
                writer,
                upstream,
                seen,
                tally=self.tally,
                idle_timeout_s=self._idle_timeout_s,
                bridge=self._bridge,
            )
        except Deny as deny:
            await answer_denied(
                writer, deny, seen, tally=self.tally, deny_log=self._deny_log, secret=self._secret
            )
        except (OSError, TimeoutError):
            note_dropped(seen, tally=self.tally, secret=self._secret)
        finally:
            self.handlers.discard()
            await finish(writer, seen, tunnels=self._tunnels, slots=self._slots)

    async def _admit(self, request: Request, seen: Seen) -> Connection:
        """Steps 2 to 12 of docs/egress-v2-design.md section 4.1 (the request is read)."""
        if request.method != "CONNECT":
            raise Deny(405, "Method Not Allowed", "method is not CONNECT", {"Allow": "CONNECT"})
        credential = self._authenticate(request.proxy_authorization)
        sandbox_id = seen.sandbox_id = credential.sandbox_id
        self._slots.end_preauth(seen)
        host, port = parse_target(request.target)
        seen.host = host.lower().rstrip(".")
        address = target_address(host)  # a zone id is a 400 here, before the port check
        if self._ports is not None and port not in self._ports:
            raise Deny(403, "Forbidden", f"port {port} is not allowed")
        return await admit_target(
            credential,
            seen,
            policy=self._policy,
            tunnels=self._tunnels,
            host=host,
            address=address,
            port=port,
            take_slot=lambda: self._slots.take(sandbox_id),
            bridge=self._bridge is not None,
            dial=lambda: dial(
                sandbox_id,
                host,
                address,
                port,
                pins=self._pins,
                resolver=self._resolver,
                checker=self._checker,
                denied=self._denied,
                opener=self._open,
            ),
        )

    def _authenticate(self, header: str | None) -> EgressCredential:
        lifetime, cutover = self._max_token_lifetime_s, self._legacy_cutover
        return authenticate_connect(
            self._secret, header, self._legacy_noted, max_lifetime_s=lifetime, cutover=cutover
        )

    async def _open(self, addresses: list[IpAddress], port: int) -> Connection:
        return await open_tunnel(addresses, port)


def build_proxy(
    config: ProxyConfig,
    *,
    discover: Callable[[], Iterable[IpAddress]] = discover_local_addresses,
) -> EgressProxy:
    """The startup proxy: configured limits plus the node's own addresses, denied set logged."""
    proxy = EgressProxy.from_config(config, local_addresses=discover())
    denied = ", ".join(str(network) for network in proxy.denied_networks)
    _log.info("egress denied networks: %s", denied or "(none)")
    _log.info("egress allowed ports: %s", ",".join(str(port) for port in config.allowed_ports))
    if not config.policy_url:
        _log.warning(NO_POLICY_WARNING)
    return proxy


async def _serve(config: ProxyConfig) -> None:
    proxy = build_proxy(config)
    server = await proxy.start(config.host, config.port)
    _log.info("egress proxy listening on %s:%d", config.host, config.port)
    async with server, aclosing(proxy), serving_dns_sink(config.dns_sink_address):
        async with serving_metrics(config.metrics_listen, proxy.metrics):
            await serve_until_stopped(server, proxy, config)


def main(environ: Mapping[str, str] | None = None) -> int:
    logging.basicConfig(
        stream=sys.stderr,
        level=logging.INFO,
        format="%(asctime)s egress %(levelname)s %(message)s",
    )
    try:
        config = ProxyConfig.from_env(os.environ if environ is None else environ)
    except ValueError as exc:
        _log.error("configuration error: %s", exc)
        return 2
    with suppress(KeyboardInterrupt):
        asyncio.run(_serve(config))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

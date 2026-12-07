"""What the egress proxy does once a CONNECT has an outcome (docs/credential-injection-design.md
section 11, phase 0).

``dial`` is steps 8 to 10 of docs/egress-v2-design.md section 4.1 (vet or resolve through the
sandbox's DNS pin, then connect). ``serve_admitted`` answers 200 and relays until either side
closes. ``answer_denied`` and ``note_dropped`` handle the other two outcomes. ``finish`` runs on
every exit path and gives back the tunnel record, the slots and both sockets. The module only
moved out of ``sandfort.egress.proxy`` to make room, behaviour is unchanged.

The three ``tally`` calls (allowed, denied, dropped) are here and nowhere else. They replaced the
three ``metrics`` calls one for one (B5, docs/egress-v2-design.md section 16.8): the tally forwards
each decision to the B21 counters and counts it per sandbox (``sandfort.egress.summary``). For a
terminated host (phase 1f, credential-injection-design.md section 4.1) the TLS bridge
(``sandfort.egress.tls_bridge``) replaces the ``relay`` call in ``serve_admitted``; without the
TLS secret the proxy builds no bridge, so admission refuses such a host before this point.
"""

import asyncio
import logging
from collections.abc import Awaitable, Callable, Sequence

from sandfort.egress.admission import TERMINATION_REFUSED, Seen
from sandfort.egress.deny_log import DenyLog
from sandfort.egress.logname import redacted_name
from sandfort.egress.pinning import PinStore
from sandfort.egress.proxy_limits import IpNetwork
from sandfort.egress.relay import Connection, Deny, close_writer, relay, send_error
from sandfort.egress.slots import ConnectionSlots
from sandfort.egress.summary import EgressTally
from sandfort.egress.tls_bridge import TlsBridge
from sandfort.egress.tunnels import TunnelRegistry
from sandfort.egress.upstream import AddressCheck, Resolver, open_pinned, vet_address
from sandfort.webhooks.ssrf import IpAddress

_log = logging.getLogger("sandfort.egress")

ESTABLISHED = b"HTTP/1.1 200 Connection Established\r\n\r\n"

Opener = Callable[[list[IpAddress], int], Awaitable[Connection]]


async def dial(
    sandbox_id: str,
    host: str,
    address: IpAddress | None,
    port: int,
    *,
    pins: PinStore,
    resolver: Resolver,
    checker: AddressCheck,
    denied: Sequence[IpNetwork],
    opener: Opener,
) -> tuple[Connection, list[IpAddress]]:
    """Steps 8 to 10: vet or resolve (through the sandbox's DNS pin) and connect."""
    if address is None:
        return await open_pinned(
            sandbox_id,
            host,
            port,
            pins=pins,
            resolver=resolver,
            checker=checker,
            denied=denied,
            opener=opener,
        )
    vet_address(address, checker=checker, denied=denied)
    return await opener([address], port), [address]


async def serve_admitted(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    upstream: Connection,
    seen: Seen,
    *,
    tally: EgressTally,
    idle_timeout_s: float | None,
    bridge: TlsBridge | None = None,
) -> None:
    """Log and count the allow, answer 200, then relay both ways (or bridge a terminated host).

    A terminated tunnel is prepared before the 200 (its refusals are still answered) and never
    relayed as plain bytes. From the 200 to the client handshake there is no await, so the
    client's ClientHello cannot land in the plain reader buffer.
    """
    context = None
    if seen.terminate:
        if bridge is None:  # admission refuses first; never a plain tunnel to a TLS host
            raise Deny(403, "Forbidden", TERMINATION_REFUSED)
        context = await bridge.prepare(reader, upstream, seen)
    _log.info("allow sandbox=%s host=%r gen=%s", seen.sandbox_id, seen.host, seen.gen)
    tally.allowed(seen)
    writer.write(ESTABLISHED)
    if bridge is not None and context is not None:
        await bridge.serve((reader, writer), upstream, context, seen, idle_timeout_s)
        return
    await writer.drain()
    await relay((reader, writer), upstream, idle_timeout_s)


def logged_host(secret: str, seen: Seen) -> str:
    """The raw name once it matched a rule (a slot is held), else only its length and digest."""
    if seen.slot_held or seen.host == "-":
        return repr(seen.host)
    return redacted_name(secret, seen.host)


async def answer_denied(
    writer: asyncio.StreamWriter,
    deny: Deny,
    seen: Seen,
    *,
    tally: EgressTally,
    deny_log: DenyLog,
    secret: str,
) -> None:
    """Count and log a refusal (once per interval), then answer it."""
    tally.denied(deny, seen)
    deny_log.log(seen.sandbox_id, deny, seen.gen, lambda: logged_host(secret, seen))
    await send_error(writer, deny)


def note_dropped(seen: Seen, *, tally: EgressTally, secret: str) -> None:
    """Count and log a connection that broke or timed out, with no answer to send."""
    tally.dropped(seen)
    _log.info(
        "drop sandbox=%s host=%s reason=connection error",
        seen.sandbox_id,
        logged_host(secret, seen),
    )


async def finish(
    writer: asyncio.StreamWriter,
    seen: Seen,
    *,
    tunnels: TunnelRegistry,
    slots: ConnectionSlots,
) -> None:
    """Release every slot and the tunnel record this connection holds, then close both sockets."""
    if seen.tunnel is not None:
        tunnels.unregister(seen.tunnel)
        seen.tunnel = None
    slots.leave(seen)
    if seen.upstream is not None:
        await close_writer(seen.upstream[1])
    await close_writer(writer)

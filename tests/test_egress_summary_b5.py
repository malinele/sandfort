"""B5 phase 1 (docs/egress-v2-design.md sections 16.2, 16.5, 16.8, 16.9): the proxy tally.

``EgressTally`` counts decisions per sandbox, but only for a sandbox whose credential verified
(``Seen.sandbox_id`` is ``"-"`` until then). The node-level classes stay out of it, the table is
bounded by an LRU whose evicted counts move to ``unattributed_lost``, and the B21 counters keep
their values because the tally forwards every decision to ``EgressMetrics`` unchanged.
"""

import asyncio
import base64
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime
from typing import Final

import pytest

from sandfort.egress.admission import Seen
from sandfort.egress.metrics import (
    DECISIONS_TOTAL,
    HTTP_DENIED_REASONS,
    REASON_CLASSES,
    EgressMetrics,
)
from sandfort.egress.proxy import EgressProxy
from sandfort.egress.relay import Deny
from sandfort.egress.summary import (
    NODE_LEVEL_CLASSES,
    EgressTally,
    SandboxCounts,
    TallySnapshot,
)
from sandfort.egress.tokens import mint_egress_token
from sandfort.webhooks import ssrf

SECRET = "test-egress-secret"
NAME = "upstream.test"
SOURCE = "127.0.0.1"
IO_TIMEOUT_S = 5.0
CLOSED_EARLY: Final = "connection closed before the request was complete"

ALLOWLIST = Deny(403, "Forbidden", "host is not in the allowlist")
CAP_SANDBOX = Deny(429, "Too Many Requests", "too many concurrent connections for sandbox")
CAP_SOURCE = Deny(429, "Too Many Requests", "too many unauthenticated connections")
CAP_GLOBAL = Deny(503, "Service Unavailable", "global connection ceiling reached")
BAD_CREDENTIAL = Deny(407, "Proxy Authentication Required", "invalid token")
BAD_METHOD = Deny(405, "Method Not Allowed", "method is not CONNECT")
MALFORMED = Deny(400, "Bad Request", "request target is not host:port")
HUNG_UP = Deny(400, "Bad Request", CLOSED_EARLY)


def _seen(sandbox_id: str = "sbx_one", *, tunnel: bool = False) -> Seen:
    seen = Seen(sandbox_id=sandbox_id)
    if tunnel:
        seen.tunnel = object()  # type: ignore[assignment]
    return seen


def _tally(max_sandboxes: int = 8) -> EgressTally:
    return EgressTally(EgressMetrics(), max_sandboxes=max_sandboxes)


def _counts(tally: EgressTally, sandbox_id: str) -> SandboxCounts:
    return tally.snapshot().sandboxes[sandbox_id]


def _empty(snapshot: TallySnapshot) -> bool:
    return snapshot.sandboxes == {} and snapshot.unattributed_lost == 0


def test_an_allow_counts_for_the_verified_sandbox() -> None:
    tally = _tally()

    tally.allowed(_seen("sbx_one"))
    tally.allowed(_seen("sbx_one"))
    tally.allowed(_seen("sbx_two"))

    assert _counts(tally, "sbx_one") == SandboxCounts(allowed=2, dropped=0, denied={})
    assert _counts(tally, "sbx_two").allowed == 1


@pytest.mark.parametrize(
    ("deny", "reason_class"),
    [(ALLOWLIST, "allowlist"), (CAP_SANDBOX, "cap_sandbox"), (MALFORMED, "malformed")],
)
def test_a_refusal_after_the_credential_counts_by_class(deny: Deny, reason_class: str) -> None:
    tally = _tally()

    tally.denied(deny, _seen("sbx_one"))
    tally.denied(deny, _seen("sbx_one"))

    assert _counts(tally, "sbx_one").denied == {reason_class: 2}


@pytest.mark.parametrize("deny", [BAD_CREDENTIAL, BAD_METHOD, CAP_SOURCE, CAP_GLOBAL])
def test_node_level_classes_are_never_per_sandbox(deny: Deny) -> None:
    tally = _tally()

    tally.denied(deny, _seen("sbx_one"))  # even if a sandbox id were somehow set

    assert _empty(tally.snapshot())


def test_the_node_level_classes_match_the_design_table() -> None:
    assert NODE_LEVEL_CLASSES == {"credential", "method", "cap_source", "cap_global"}
    assert NODE_LEVEL_CLASSES <= REASON_CLASSES


def test_the_inner_http_reasons_are_per_sandbox_and_never_node_level() -> None:
    # B13 round 116: the eight http_rules reasons are counted per reason (metrics.HTTP_DENIED_TOTAL)
    # and are not decision classes, so they can never enter the node-level set.
    assert NODE_LEVEL_CLASSES.isdisjoint(HTTP_DENIED_REASONS)
    assert HTTP_DENIED_REASONS.isdisjoint(REASON_CLASSES)


@pytest.mark.parametrize("deny", [ALLOWLIST, MALFORMED, CAP_SANDBOX, HUNG_UP])
def test_nothing_counts_per_sandbox_before_the_credential_verified(deny: Deny) -> None:
    tally = _tally()

    tally.denied(deny, Seen())  # sandbox_id is "-"
    tally.dropped(Seen())

    assert _empty(tally.snapshot())


def test_a_drop_after_the_credential_counts_unless_a_tunnel_was_open() -> None:
    tally = _tally()

    tally.dropped(_seen("sbx_one"))
    tally.dropped(_seen("sbx_one", tunnel=True))  # a tunnel ending is not a decision

    assert _counts(tally, "sbx_one").dropped == 1


def test_a_client_that_hung_up_after_the_credential_is_a_drop_not_a_refusal() -> None:
    tally = _tally()

    tally.denied(HUNG_UP, _seen("sbx_one"))

    assert _counts(tally, "sbx_one") == SandboxCounts(allowed=0, dropped=1, denied={})


def test_the_least_recently_counted_sandbox_is_evicted_into_dropped() -> None:
    tally = _tally(max_sandboxes=2)
    tally.allowed(_seen("sbx_a"))
    tally.allowed(_seen("sbx_a"))
    tally.denied(ALLOWLIST, _seen("sbx_a"))
    tally.allowed(_seen("sbx_b"))
    tally.allowed(_seen("sbx_a"))  # a is now the most recent, b the least

    tally.allowed(_seen("sbx_c"))

    snapshot = tally.snapshot()
    assert set(snapshot.sandboxes) == {"sbx_a", "sbx_c"}
    assert snapshot.unattributed_lost == 1  # b's one decision


def test_an_eviction_moves_every_kind_of_decision_of_the_sandbox() -> None:
    tally = _tally(max_sandboxes=1)
    tally.allowed(_seen("sbx_a"))
    tally.denied(ALLOWLIST, _seen("sbx_a"))
    tally.denied(CAP_SANDBOX, _seen("sbx_a"))
    tally.dropped(_seen("sbx_a"))

    tally.allowed(_seen("sbx_b"))

    assert tally.snapshot().unattributed_lost == 4
    assert set(tally.snapshot().sandboxes) == {"sbx_b"}


def test_a_snapshot_is_a_copy() -> None:
    tally = _tally()
    tally.denied(ALLOWLIST, _seen("sbx_one"))
    before = tally.snapshot()

    tally.denied(ALLOWLIST, _seen("sbx_one"))
    tally.allowed(_seen("sbx_one"))

    assert before.sandboxes["sbx_one"].denied == {"allowlist": 1}
    assert before.sandboxes["sbx_one"].allowed == 0


def test_the_bound_must_be_positive() -> None:
    with pytest.raises(ValueError, match="max_sandboxes"):
        EgressTally(EgressMetrics(), max_sandboxes=0)


def _traffic(tally: EgressTally) -> None:
    tally.allowed(_seen("sbx_one"))
    tally.denied(ALLOWLIST, _seen("sbx_one"))
    tally.denied(CAP_SANDBOX, _seen("sbx_one"))
    tally.denied(CAP_SOURCE, Seen())
    tally.denied(CAP_GLOBAL, Seen())
    tally.denied(BAD_CREDENTIAL, Seen())
    tally.denied(BAD_METHOD, Seen())
    tally.denied(HUNG_UP, Seen())
    tally.denied(MALFORMED, _seen("sbx_two"))
    tally.dropped(Seen())
    tally.dropped(_seen("sbx_two"))
    tally.dropped(_seen("sbx_two", tunnel=True))


def _samples(metrics: EgressMetrics) -> dict[tuple[str, tuple[tuple[str, str], ...]], float]:
    return {
        (sample.name, tuple(sorted(sample.labels.items()))): sample.value
        for family in metrics.registry.collect()
        for sample in family.samples
    }


def test_the_b21_counter_values_are_the_same_with_and_without_the_tally() -> None:
    bare = EgressMetrics()
    for deny in (ALLOWLIST, CAP_SANDBOX, CAP_SOURCE, CAP_GLOBAL, BAD_CREDENTIAL, BAD_METHOD):
        bare.denied(deny)
    bare.denied(HUNG_UP)
    bare.denied(MALFORMED)
    bare.allowed()
    bare.dropped(admitted=False)
    bare.dropped(admitted=False)
    bare.dropped(admitted=True)
    tallied = _tally(max_sandboxes=1)  # an eviction in the middle changes no counter either

    _traffic(tallied)

    assert _samples(tallied.metrics) == _samples(bare)


def test_a_failing_tally_does_not_change_the_b21_counters(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="sandfort.egress")
    tally = _tally()

    def _boom(*args: object) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(tally, "_add", _boom)

    tally.allowed(_seen("sbx_one"))
    tally.denied(ALLOWLIST, _seen("sbx_one"))
    tally.dropped(_seen("sbx_one"))

    assert tally.failures == 3
    assert tally.snapshot().sandboxes == {}
    assert tally.snapshot().unattributed_lost == 3  # each fault is one decision lost
    assert tally.metrics.value(DECISIONS_TOTAL, _label("allow", "200", "allowed")) == 1.0
    assert tally.metrics.value(DECISIONS_TOTAL, _label("deny", "403", "allowlist")) == 1.0
    assert tally.metrics.value(DECISIONS_TOTAL, _label("drop", "none", "connection_error")) == 1.0
    warnings = [m for m in caplog.messages if m.startswith("egress tally failed")]
    assert len(warnings) == 1


def _label(decision: str, status: str, reason_class: str) -> dict[str, str]:
    return {"decision": decision, "status": status, "reason_class": reason_class}


def _auth_header(username: str, token_of: str) -> str:
    token = mint_egress_token(SECRET, sandbox_id=token_of, allowlist=[NAME], now=datetime.now(UTC))
    encoded = base64.b64encode(f"{username}:{token}".encode()).decode("ascii")
    return f"Proxy-Authorization: Basic {encoded}"


def _permit_all(address: ssrf.IpAddress) -> None:
    """Stands in for the public-address rules so only the tally is under test."""


async def _resolve(host: str) -> list[str]:
    return [SOURCE]


@asynccontextmanager
async def _echo_upstream() -> AsyncIterator[int]:
    async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            with suppress(OSError):
                while data := await reader.read(1024):
                    writer.write(data)
                    await writer.drain()
        finally:
            writer.close()

    server = await asyncio.start_server(echo, SOURCE, 0)
    try:
        yield int(server.sockets[0].getsockname()[1])
    finally:
        server.close()
        await server.wait_closed()


async def _connect_status(
    port: int, upstream: int, header: str, writers: list[asyncio.StreamWriter]
) -> int:
    reader, writer = await asyncio.open_connection(SOURCE, port)
    writers.append(writer)
    target = f"{NAME}:{upstream}"
    lines = [f"CONNECT {target} HTTP/1.1", f"Host: {target}", header]
    writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
    await writer.drain()
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), IO_TIMEOUT_S)
    return int(head.split(b" ", 2)[1])


async def _close_all(writers: list[asyncio.StreamWriter]) -> None:
    for writer in writers:
        writer.close()
        with suppress(OSError):
            await writer.wait_closed()


async def test_through_the_proxy_a_bad_token_with_a_real_sandbox_id_adds_nothing_to_it() -> None:
    proxy = EgressProxy(SECRET, resolver=_resolve, checker=_permit_all)
    writers: list[asyncio.StreamWriter] = []
    server = await proxy.start(SOURCE, 0)
    port = int(server.sockets[0].getsockname()[1])
    try:
        async with _echo_upstream() as upstream:
            try:
                good = await _connect_status(
                    port, upstream, _auth_header("sbx_real", "sbx_real"), writers
                )
                # username is a real sandbox id, the token is another sandbox's token
                bad = await _connect_status(
                    port, upstream, _auth_header("sbx_real", "sbx_other"), writers
                )
                garbage = await _connect_status(
                    port,
                    upstream,
                    "Proxy-Authorization: Basic " + base64.b64encode(b"sbx_real:x").decode(),
                    writers,
                )
            finally:
                await _close_all(writers)
    finally:
        server.close()
        await server.wait_closed()

    assert (good, bad, garbage) == (200, 407, 407)
    snapshot = proxy.tally.snapshot()
    assert set(snapshot.sandboxes) == {"sbx_real"}
    assert snapshot.sandboxes["sbx_real"] == SandboxCounts(allowed=1, dropped=0, denied={})
    credential = _label("deny", "407", "credential")
    assert proxy.metrics.value(DECISIONS_TOTAL, credential) == 2.0  # the node still counts them


async def test_through_the_proxy_a_cap_hit_is_per_sandbox_and_matches_the_b21_counter() -> None:
    proxy = EgressProxy(SECRET, resolver=_resolve, checker=_permit_all, max_connections=1)
    writers: list[asyncio.StreamWriter] = []
    server = await proxy.start(SOURCE, 0)
    port = int(server.sockets[0].getsockname()[1])
    try:
        async with _echo_upstream() as upstream:
            try:
                header = _auth_header("sbx_one", "sbx_one")
                statuses = [
                    await _connect_status(port, upstream, header, writers) for _ in range(3)
                ]
            finally:
                await _close_all(writers)
    finally:
        server.close()
        await server.wait_closed()

    assert statuses == [200, 429, 429]
    counts = proxy.tally.snapshot().sandboxes["sbx_one"]
    assert counts == SandboxCounts(allowed=1, dropped=0, denied={"cap_sandbox": 2})
    metrics = proxy.metrics
    assert metrics.value(DECISIONS_TOTAL, _label("allow", "200", "allowed")) == counts.allowed
    assert metrics.value(DECISIONS_TOTAL, _label("deny", "429", "cap_sandbox")) == 2.0


async def test_through_the_proxy_a_refusal_before_any_credential_is_node_level_only() -> None:
    proxy = EgressProxy(SECRET)
    server = await proxy.start(SOURCE, 0)
    port = int(server.sockets[0].getsockname()[1])
    try:
        reader, writer = await asyncio.open_connection(SOURCE, port)
        writer.write(b"GET / HTTP/1.1\r\n\r\n")
        await writer.drain()
        head = await asyncio.wait_for(reader.readline(), IO_TIMEOUT_S)
        writer.close()
    finally:
        server.close()
        await server.wait_closed()

    assert int(head.split()[1]) == 405
    assert _empty(proxy.tally.snapshot())
    assert proxy.metrics.value(DECISIONS_TOTAL, _label("deny", "405", "method")) == 1.0


def test_the_tally_is_the_proxys_view_of_its_metrics() -> None:
    proxy = EgressProxy(SECRET)

    assert proxy.tally.metrics is proxy.metrics

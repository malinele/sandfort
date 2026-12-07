"""B13 phases 1f and 1g (round 115 lanes L5 and L9): a tunnel record knows its TLS rule.

docs/credential-injection-design.md section 4.1. ``TunnelRecord.terminated`` comes from
``Seen.terminate`` and ``TunnelRecord.tls`` (last field, default None) is the entry's rule for the
host at registration. ``tunnels._admitted`` closes a tunnel whose mode no longer matches the
policy, and a terminated one also needs a v2 credential and the same rule as the current entry,
so a rule edit closes it. The ``bridge`` flag of ``admission.admit_target`` (default False: round
114) admits a TLS host whatever its methods and prefixes, which the HTTP layer enforces. The
end-to-end cases use the loopback proxy of tests/test_egress_tls_bridge_b13.py. The configured
proxy builds a bridge only with ``SANDFORT_EGRESS_TLS_SECRET``.
"""

import asyncio
import itertools
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from tests.test_egress_tls_bridge_b13 import LITERAL, _decisions, _env, _relay_layer
from tests.test_egress_tls_bridge_b13 import SANDBOX as PROXY_SANDBOX
from tests.test_egress_tls_bridge_b13 import SECRET as PROXY_SECRET
from tests.test_egress_tls_context_b13 import TLS_SECRET

import sandfort.egress.admission as adm
from sandfort.egress import http_bridge, tls_bridge, tunnels
from sandfort.egress.after_admission import serve_admitted
from sandfort.egress.auth import EgressCredential
from sandfort.egress.policy_client import PolicyEntry
from sandfort.egress.policy_wire import TlsHost
from sandfort.egress.proxy import EgressProxy, ProxyConfig
from sandfort.egress.relay import Deny
from sandfort.egress.rules import EgressRules
from sandfort.egress.tokens import mint_egress_token
from sandfort.egress.tunnels import TunnelRecord, TunnelRegistry

SANDBOX = "sbx_term"
A, B = "a.example.com", "b.example.com"
ADDRESS = ip_address("198.51.100.8")
ISSUED = datetime(2026, 12, 1, tzinfo=UTC)
TLS_REASON = "host is not in the allowlist: host needs TLS termination, not available on this proxy"
FREE = (TlsHost(A),)
NARROWED = (TlsHost(A, ("GET",), None),)
FREE_RULE: dict[str, Any] = {"host": A, "methods": None, "path_prefixes": None}

Maker = Callable[..., TunnelRecord]


@pytest.fixture
async def make() -> AsyncIterator[Maker]:
    tasks: list[asyncio.Task[None]] = []

    def build(host: str = A, version: int = 2, epoch: int | None = 1, **mode: Any) -> TunnelRecord:
        task = asyncio.create_task(asyncio.Event().wait())  # type: ignore[arg-type]
        tasks.append(task)
        epoch = None if version == 1 else epoch
        terminated: bool = mode.get("terminated", False)
        rule = mode.get("tls") or (TlsHost(host) if terminated else None)
        return TunnelRecord(SANDBOX, host, ADDRESS, 443, 1, version, epoch, task, terminated, rule)

    yield build
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


def _entry(tls: tuple[TlsHost, ...] | None, *, generation: int = 1, epoch: int = 1) -> PolicyEntry:
    return PolicyEntry(True, generation, epoch, (A, B), 0.0, tls)


def _admitted(record: TunnelRecord, entry: PolicyEntry) -> bool:
    return tunnels._admitted(record, entry, EgressRules.from_entries(entry.rules))


# ---- the record --------------------------------------------------------------------------------


def test_tls_is_the_last_field_and_eight_positional_fields_build_a_plain_record() -> None:
    assert list(TunnelRecord.__dataclass_fields__)[-2:] == ["terminated", "tls"]
    record = TunnelRecord(SANDBOX, A, ADDRESS, 443, 1, 2, 1, None)  # type: ignore[arg-type]
    assert (record.terminated, record.tls) == (False, None)


# ---- the _admitted matrix ----------------------------------------------------------------------


def _expected(
    terminated: bool, terminates: bool, version: int, same_epoch: bool, generation: int
) -> bool:
    """Written from the rules, not from the code: the credential first, then the mode."""
    if version == 2 and not same_epoch:
        return False  # a reset bumped the epoch
    if version == 1 and generation >= 1:
        return False  # the v1 token is superseded
    if terminated != terminates:
        return False  # the mode of the open tunnel no longer matches the policy
    return not (terminated and version == 1)  # only a v2 credential is ever terminated


MATRIX = list(itertools.product((False, True), (False, True), (1, 2), (True, False), (0, 1)))


@pytest.mark.parametrize(
    ("terminated", "terminates", "version", "same_epoch", "generation"),
    MATRIX,
    ids=[
        f"{'term' if t else 'plain'}-{'tls' if s else 'notls'}-v{v}-"
        f"{'epoch' if e else 'newepoch'}-gen{g}"
        for t, s, v, e, g in MATRIX
    ],
)
async def test_the_admitted_matrix(
    make: Maker,
    terminated: bool,
    terminates: bool,
    version: int,
    same_epoch: bool,
    generation: int,
) -> None:
    record = make(version=version, epoch=1, terminated=terminated)
    entry = _entry(
        FREE if terminates else None, generation=generation, epoch=1 if same_epoch else 2
    )
    assert _admitted(record, entry) is _expected(
        terminated, terminates, version, same_epoch, generation
    )


@pytest.mark.parametrize(
    ("current", "kept"),
    [
        (NARROWED, True),
        ((TlsHost(B), TlsHost(A, ("GET",), None)), True),
        (FREE, False),
        ((TlsHost(A, ("GET", "POST"), None),), False),
        ((TlsHost(A, ("GET",), ("/v1/",)),), False),
        ((TlsHost(A, ("GET",), ()),), False),
    ],
    ids=["same rule", "same rule, other hosts", "widened", "method added", "prefix added",
         "empty prefixes"],
)  # fmt: skip
async def test_a_rule_edit_closes_a_terminated_tunnel_and_an_unchanged_rule_keeps_it(
    make: Maker, current: tuple[TlsHost, ...], kept: bool
) -> None:
    assert _admitted(make(terminated=True, tls=NARROWED[0]), _entry(current)) is kept
    assert _admitted(make(terminated=True), _entry(current)) is (current == FREE)


async def test_another_hosts_tls_rule_leaves_a_plain_tunnel_alone(make: Maker) -> None:
    assert _admitted(make(B), _entry(NARROWED)) is True
    assert _admitted(make(B), _entry(FREE)) is True


async def test_the_registry_closes_only_the_tunnels_whose_mode_changed(make: Maker) -> None:
    registry = TunnelRegistry()
    terminated, plain = make(A, terminated=True), make(B)
    registry.register(terminated)
    registry.register(plain)

    registry.recheck_sandbox(SANDBOX, _entry(FREE, generation=2))
    await asyncio.sleep(0)
    assert not terminated.task.done() and not plain.task.done()

    registry.recheck_sandbox(SANDBOX, _entry(None, generation=3))
    await asyncio.sleep(0)
    assert terminated.task.cancelled() and not plain.task.done()


# ---- admission with the bridge flag ------------------------------------------------------------


class _Policy:
    """Answers ``entries`` in turn (the last one repeats): admission, then the step 11 recheck."""

    def __init__(self, *entries: PolicyEntry) -> None:
        self.entries = list(entries)

    async def lookup(self, sandbox_id: str) -> PolicyEntry:
        return self.entries.pop(0) if len(self.entries) > 1 else self.entries[0]


class _Steps:
    def __init__(self) -> None:
        self.calls: list[str] = []
        self.writer = MagicMock(wait_closed=AsyncMock())
        self.writer.get_extra_info.return_value = None

    def take_slot(self) -> None:
        self.calls.append("slot")

    async def dial(self) -> tuple[Any, list[Any]]:
        self.calls.append("dial")
        return (asyncio.StreamReader(), self.writer), [ADDRESS]


def _v2(epoch: int = 1) -> EgressCredential:
    return EgressCredential(SANDBOX, 2, (), epoch, ISSUED, ISSUED + timedelta(days=1))


def _v1() -> EgressCredential:
    return EgressCredential(SANDBOX, 1, (A, B), None, ISSUED, ISSUED + timedelta(days=1))


async def _admit(
    policy: _Policy,
    host: str = A,
    *,
    bridge: bool,
    credential: EgressCredential | None = None,
    seen: adm.Seen | None = None,
    steps: _Steps | None = None,
) -> adm.Seen:
    seen = seen or adm.Seen()
    steps = steps or _Steps()
    await adm.admit_target(
        credential or _v2(), seen, policy=policy, tunnels=TunnelRegistry(), host=host,  # type: ignore[arg-type]
        address=None, port=443, take_slot=steps.take_slot, dial=steps.dial, bridge=bridge,
    )  # fmt: skip
    return seen


async def test_with_the_bridge_a_v2_credential_and_a_rule_free_tls_host_is_admitted() -> None:
    steps = _Steps()
    seen = await _admit(_Policy(_entry(FREE, epoch=4)), bridge=True, credential=_v2(4), steps=steps)

    assert steps.calls == ["slot", "dial"]
    assert (seen.terminate, seen.epoch) == (True, 4)
    assert seen.tunnel is not None and seen.tunnel.terminated is True


@pytest.mark.parametrize(("bridge", "v1"), [(False, False), (True, True)], ids=["dark", "v1"])
async def test_without_the_bridge_or_with_a_v1_credential_the_tls_host_keeps_the_403(
    bridge: bool, v1: bool
) -> None:
    steps, seen, entry = _Steps(), adm.Seen(), _entry(NARROWED, generation=0 if v1 else 1)
    with pytest.raises(Deny) as raised:
        credential = _v1() if v1 else None
        await _admit(_Policy(entry), bridge=bridge, credential=credential, steps=steps, seen=seen)

    assert (raised.value.status, raised.value.detail) == (403, TLS_REASON)
    assert steps.calls == [] and (seen.terminate, seen.epoch) == (True, 1)


@pytest.mark.parametrize(
    "rule", [TlsHost(A, ("GET",), None), TlsHost(A, None, ("/v1/",)), TlsHost(A, (), ())]
)
async def test_with_the_bridge_a_narrowed_rule_is_admitted_and_recorded_for_the_http_layer(
    rule: TlsHost,
) -> None:
    steps = _Steps()
    seen = await _admit(_Policy(_entry((TlsHost(B), rule))), bridge=True, steps=steps)

    assert steps.calls == ["slot", "dial"]
    assert seen.tunnel is not None and (seen.tunnel.terminated, seen.tunnel.tls) == (True, rule)


async def test_with_the_bridge_a_plain_host_is_a_plain_tunnel() -> None:
    seen = await _admit(_Policy(_entry(FREE)), B, bridge=True)

    assert (seen.terminate, seen.epoch) == (False, None)
    assert seen.tunnel is not None and (seen.tunnel.terminated, seen.tunnel.tls) == (False, None)


@pytest.mark.parametrize(("before", "after"), [(FREE, None), (None, FREE)], ids=["stops", "starts"])
async def test_the_recheck_decides_the_mode_when_the_host_changes_tls_status(
    before: tuple[TlsHost, ...] | None, after: tuple[TlsHost, ...] | None
) -> None:
    seen = await _admit(_Policy(_entry(before), _entry(after, generation=2)), bridge=True)

    assert (seen.terminate, seen.epoch) == ((True, 1) if after else (False, None))
    assert seen.tunnel is not None and seen.tunnel.tls == (after[0] if after else None)


async def test_a_rule_narrowed_while_dialling_records_the_rule_of_the_recheck() -> None:
    steps = _Steps()
    seen = await _admit(
        _Policy(_entry(FREE), _entry(NARROWED, generation=2)), bridge=True, steps=steps
    )

    assert seen.tunnel is not None and seen.tunnel.tls == NARROWED[0]
    assert seen.tunnel.generation == 2 and not steps.writer.close.called


async def test_serve_admitted_never_relays_a_terminated_tunnel_without_a_bridge() -> None:
    writer, seen = MagicMock(), adm.Seen(SANDBOX, A, terminate=True, epoch=1)
    upstream = (asyncio.StreamReader(), MagicMock())

    with pytest.raises(Deny) as raised:
        await serve_admitted(
            asyncio.StreamReader(), writer, upstream, seen, tally=MagicMock(), idle_timeout_s=None
        )
    assert (raised.value.status, raised.value.detail) == (403, TLS_REASON)
    assert not writer.write.called


# ---- through the proxy -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("bridge", "rule", "v1", "reason"),
    [
        (False, FREE_RULE, False, TLS_REASON),
        (False, {**FREE_RULE, "methods": ["GET"]}, False, TLS_REASON),
        (True, FREE_RULE, True, TLS_REASON),
        (True, {**FREE_RULE, "path_prefixes": ["/v1/"]}, True, TLS_REASON),
    ],
    ids=["no bridge, the exact round 114 text", "no bridge, narrowed", "v1", "v1, narrowed"],
)
async def test_through_the_proxy_a_guard_answers_403_and_never_reaches_the_upstream(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, bridge: bool, rule: Any, v1: bool, reason: str
) -> None:
    async with _env(tmp_path, bridge=bridge) as env:
        env.route.set([A, B], [rule], generation=0 if v1 else 1)
        upstream = await env.upstream(env.pki.server_context(A))
        now = datetime.now(UTC)
        token = mint_egress_token(PROXY_SECRET, sandbox_id=PROXY_SANDBOX, allowlist=[A, B], now=now)

        answer = await env.connect(f"{A}:443", token if v1 else None)

        assert answer.status == 403
        assert f"reason={reason}" in caplog.text
        assert 'reason_class="allowlist",status="403"' in _decisions(env)
        assert env.dials == 0 and upstream.sni == []  # refused before any slot or dial


@pytest.mark.parametrize("target", [f"{B}:443", f"{LITERAL}:443"], ids=["passthrough", "literal"])
async def test_through_the_proxy_plain_and_literal_targets_relay_opaque_bytes(
    tmp_path: Path, target: str
) -> None:
    async with _env(tmp_path) as env:
        env.route.set([A, B, f"{LITERAL}/32"], [FREE_RULE])
        upstream = await env.upstream(None)
        raw = b"\x16\x03\x01 not decrypted by the proxy"

        answer = await env.connect(target)

        assert answer.status == 200 and await answer.echo(raw) == raw
        assert bytes(upstream.received) == raw and env.terminated() == [False]


@pytest.mark.parametrize(
    ("change", "closed"),
    [({"tls": None}, True), ({"epoch": 2}, True), ({"methods": ["GET"]}, True),
     ({"prefixes": ["/v1/"]}, True), ({}, False)],
    ids=["tls removed", "epoch bumped", "methods added", "prefixes added", "same rule, new gen"],
)  # fmt: skip
async def test_through_the_proxy_a_policy_change_decides_the_terminated_tunnel(
    tmp_path: Path, change: dict[str, Any], closed: bool
) -> None:
    async with _env(tmp_path) as env:
        env.route.set([A, B], [FREE_RULE])
        await env.upstream(env.pki.server_context(A))
        answer = await env.connect(f"{A}:443")
        await answer.tls()
        assert await answer.echo(b"ping") == b"ping"

        edited = {"methods": change.get("methods"), "path_prefixes": change.get("prefixes")}
        tls = change.get("tls", [{**FREE_RULE, **edited}])
        env.route.set([A, B], tls, generation=2, epoch=change.get("epoch", 1))
        await env.sweep()

        if closed:
            assert await answer.closed_by_proxy()
            await env.all_handled()
        else:
            assert await answer.echo(b"still open") == b"still open"
        assert env.terminated() == ([] if closed else [True])


async def test_through_the_proxy_the_idle_timeout_ends_a_bridged_tunnel(tmp_path: Path) -> None:
    async with _env(tmp_path, idle_timeout_s=0.3) as env:
        env.route.set([A, B], [FREE_RULE])
        await env.upstream(env.pki.server_context(A))
        answer = await env.connect(f"{A}:443")
        await answer.tls()

        assert await answer.closed_by_proxy()
        await env.all_handled()


def _config(tls_secret: str) -> ProxyConfig:
    environ = {"SANDFORT_EGRESS_SECRET": PROXY_SECRET}
    if tls_secret:
        environ["SANDFORT_EGRESS_TLS_SECRET"] = tls_secret
    return ProxyConfig.from_env(environ)


def test_the_secret_alone_switches_the_http_bridge_on() -> None:
    assert tls_bridge.bridge_from(_config(""), http_layer=_relay_layer) is None
    assert EgressProxy.from_config(_config(""))._bridge is None  # round 114: every TLS host 403
    on = _config(TLS_SECRET)
    proxy = EgressProxy.from_config(on)
    for bridge in (tls_bridge.bridge_from(on), proxy._bridge):
        assert isinstance(bridge, tls_bridge.TlsBridge)
    assert tls_bridge.bridge_from(on)._http_layer is http_bridge.serve_http  # type: ignore[union-attr]
    layer: Any = proxy._bridge._http_layer  # type: ignore[union-attr]
    assert layer.func is http_bridge.serve_http and layer.keywords == {"metrics": proxy.metrics}

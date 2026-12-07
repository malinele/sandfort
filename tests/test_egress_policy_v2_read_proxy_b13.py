"""B13 phase 1d (round 114): the proxy side of the v2 policy read, admission and tunnels.

A plain host of a sandbox with ``egress_tls`` tunnels as before, a TLS host is refused 403 before
any dial, a policy change that adds a TLS host closes the plain tunnel to it, a target that is not
a plain host name is refused before any lookup, and one malformed record stays local to its
sandbox. Also the size pins of the touched egress modules. Hermetic: httpx.MockTransport and fake
clocks. Shared helpers: ``tests/egress_policy_v2_support.py``. The policy route reads and the wire
parsing are in ``tests/test_egress_policy_v2_read_b13.py``.
"""

import asyncio
from datetime import timedelta
from pathlib import Path

import pytest
import tests.egress_policy_v2_support as support
from tests.egress_policy_v2_support import (
    CONNECTED,
    ISSUED,
    SANDBOX,
    TLS_REASON,
    A,
    B,
    Route,
    Steps,
    _admit,
    _v2,
)

import sandfort.egress.admission as adm
import sandfort.egress.policy_wire as wire
from sandfort.egress.auth import EgressCredential
from sandfort.egress.metrics import classify
from sandfort.egress.policy_client import PolicyClient, PolicyEntry, PolicyUnavailable
from sandfort.egress.relay import Deny
from sandfort.egress.tunnels import TunnelRecord, TunnelRegistry

route = support.route  # the fixture lives in the support module

EGRESS_MODULES = ("policy_wire.py", "policy_client.py", "admission.py", "tunnels.py", "proxy.py")
EGRESS_DIR = Path(__file__).resolve().parents[1] / "src" / "sandfort" / "egress"


async def test_a_plain_host_of_an_egress_tls_sandbox_is_tunnelled_as_before(
    route: tuple[Route, PolicyClient],
) -> None:
    fake, client = route
    fake.set([A, B], [{"host": A, "methods": None, "path_prefixes": None}])
    seen, steps = adm.Seen(), Steps()

    await _admit(client, B, seen, steps)

    assert steps.calls == ["slot", "dial"]
    assert seen.tunnel is not None and seen.tunnel.host == B
    assert seen.terminate is False and seen.epoch is None


async def test_a_tls_host_is_refused_403_before_any_dial_and_marked_for_termination(
    route: tuple[Route, PolicyClient],
) -> None:
    fake, client = route
    fake.set([A, B], [{"host": A, "methods": None, "path_prefixes": None}], epoch=7)
    seen, steps = adm.Seen(), Steps()

    with pytest.raises(Deny) as raised:
        await _admit(client, "A.example.com.", seen, steps, _v2(7))

    assert raised.value.status == 403
    assert TLS_REASON in raised.value.detail
    assert classify(raised.value) == "allowlist"
    assert steps.calls == []
    assert (seen.terminate, seen.epoch) == (True, 7)


async def test_seen_takes_the_epoch_from_the_policy_entry_not_the_credential(
    route: tuple[Route, PolicyClient],
) -> None:
    fake, client = route  # a v1 credential has no epoch; generation 0 keeps it admitted
    fake.set([A, B], [{"host": A, "methods": None, "path_prefixes": None}], generation=0, epoch=9)
    v1 = EgressCredential(SANDBOX, 1, (A, B), None, ISSUED, ISSUED + timedelta(days=1))
    seen = adm.Seen()

    with pytest.raises(Deny):
        await _admit(client, A, seen, Steps(), v1)

    assert (seen.terminate, seen.epoch) == (True, 9)


async def test_the_recheck_refuses_a_host_that_became_a_tls_host_while_dialling(
    route: tuple[Route, PolicyClient],
) -> None:
    fake, client = route
    fake.set([A, B], None, epoch=5)
    await client.lookup(SANDBOX)
    fake.set([A, B], [{"host": A, "methods": None, "path_prefixes": None}], 2, epoch=5)
    fake.now += 10.0  # past cache_s: the step 11 recheck fetches the new record

    seen = adm.Seen()
    with pytest.raises(Deny) as raised:
        await adm.recheck(_v2(5), client, sandbox_id=SANDBOX, host=A, address=None, seen=seen)

    assert raised.value.status == 403 and TLS_REASON in raised.value.detail
    assert (seen.terminate, seen.gen, seen.epoch) == (True, "2", 5)


def test_a_sandbox_without_tls_decides_exactly_as_before() -> None:
    entry = PolicyEntry(True, 1, 1, (A, B), 0.0)
    rules, gen = adm.decide(_v2(), entry, policy_configured=True)

    assert rules.admits_name(A) and rules.admits_name(B) and gen == "1"
    adm.refuse_terminated(entry, A, None, adm.Seen())  # no tls: nothing is refused


# ---- tunnels: a tls host added by a policy change closes the plain tunnel --------------------


async def test_a_policy_change_that_adds_a_tls_host_closes_the_plain_tunnel_to_it() -> None:
    registry = TunnelRegistry()
    cancelled: dict[str, bool] = {}

    async def hold(host: str) -> None:
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            cancelled[host] = True
            raise

    tasks = {host: asyncio.create_task(hold(host)) for host in (A, B)}
    for host, task in tasks.items():
        registry.register(TunnelRecord(SANDBOX, host, CONNECTED, 443, 1, 2, 1, task))
    await asyncio.sleep(0)

    registry.recheck_sandbox(SANDBOX, PolicyEntry(True, 2, 1, (A, B), 0.0, (wire.TlsHost(A),)))
    await asyncio.sleep(0)

    assert cancelled == {A: True}
    assert tasks[A].cancelled() and not tasks[B].done()
    tasks[B].cancel()
    await asyncio.gather(tasks[B], return_exceptions=True)


# ---- review fixes: the name compared is the name resolved; one bad record stays local --------

# getaddrinfo maps or drops these (IDNA nameprep, \DDD escapes, a NUL ends the name), so each
# one resolves to a.example.com or to a name outside the allowlist while the rule match and
# the TLS check compare the raw text
SMUGGLED_TARGETS = [
    pytest.param("\xad" + A, id="a soft hyphen"),
    pytest.param("\xaa" + A[1:], id="a feminine ordinal for a"),
    pytest.param("\\097" + A[1:], id="a decimal escape"),
    pytest.param(A + "\x00.example.com", id="a NUL before an allowed suffix"),
    pytest.param("evil.test\x00.example.com", id="a NUL that leaves the allowlist"),
]


@pytest.mark.parametrize("host", SMUGGLED_TARGETS)
async def test_a_target_that_is_not_a_plain_host_name_is_refused_before_any_lookup(
    route: tuple[Route, PolicyClient], host: str
) -> None:
    fake, client = route
    fake.set([".example.com", A], [{"host": A, "methods": None, "path_prefixes": None}])
    seen, steps = adm.Seen(), Steps()

    with pytest.raises(Deny) as raised:
        await _admit(client, host, seen, steps)

    assert raised.value.status == 400 and classify(raised.value) == "malformed"
    assert steps.calls == [] and fake.sent == [] and seen.tunnel is None


@pytest.mark.parametrize("host", ["B.Example.COM.", "_x.example.com", "x-1.example.com"])
async def test_plain_host_names_with_case_underscores_and_digits_still_tunnel(
    route: tuple[Route, PolicyClient], host: str
) -> None:
    fake, client = route
    fake.set([".example.com", A], [{"host": A, "methods": None, "path_prefixes": None}])
    seen, steps = adm.Seen(), Steps()

    await _admit(client, host, seen, steps)

    assert steps.calls == ["slot", "dial"] and seen.tunnel is not None


async def test_a_tls_only_change_runs_the_change_callback(
    route: tuple[Route, PolicyClient],
) -> None:
    fake, client = route
    changed: list[PolicyEntry] = []
    client.set_on_change(lambda sandbox_id, entry: changed.append(entry))
    fake.set([A, B], None)
    await client.lookup(SANDBOX)
    fake.set([A, B], [{"host": A, "methods": None, "path_prefixes": None}])  # same gen, epoch
    fake.now += 10.0

    await client.lookup(SANDBOX)

    assert [entry.tls for entry in changed] == [(wire.TlsHost(A),)]


async def test_one_malformed_record_fails_only_its_own_sandbox_in_a_batch(
    route: tuple[Route, PolicyClient],
) -> None:
    fake, client = route
    fake.set([A, B], [{"host": A, "bindings": []}])  # a field this proxy does not know
    fake.records["sbx_plain"] = {"generation": 1, "epoch": 1, "rules": [B]}

    await client.refresh_many([SANDBOX, "sbx_plain"])

    assert client.last_success_at("sbx_plain") == 0.0
    assert client.last_success_at(SANDBOX) is None
    assert (await client.lookup("sbx_plain")).rules == (B,)
    with pytest.raises(PolicyUnavailable):
        await client.lookup(SANDBOX)
    assert len(fake.sent) == 1


async def test_a_record_that_turns_malformed_closes_its_sandboxs_tunnels_at_once(
    route: tuple[Route, PolicyClient],
) -> None:
    fake, client = route
    registry, _ = adm.wire_policy(client)
    task = asyncio.create_task(asyncio.sleep(3600))
    fake.set([A, B], None)
    await client.lookup(SANDBOX)
    registry.register(TunnelRecord(SANDBOX, B, CONNECTED, 443, 1, 2, 1, task))
    fake.set([A, B], [{"host": A, "bindings": []}])  # same generation and epoch
    fake.now += 10.0

    await client.refresh_many([SANDBOX])
    await asyncio.sleep(0)

    closed = task.cancelled()
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    assert closed


def test_decide_refuses_a_malformed_entry_with_503() -> None:
    entry = PolicyEntry(True, 1, 1, (A, B), 0.0, None, malformed=True)

    with pytest.raises(Deny) as raised:
        adm.decide(_v2(), entry, policy_configured=True)

    assert (raised.value.status, raised.value.detail) == (503, adm.POLICY_UNAVAILABLE)


# ---- size pins ------------------------------------------------------------------------------


@pytest.mark.parametrize("name", EGRESS_MODULES)
def test_every_touched_egress_module_stays_under_400_lines(name: str) -> None:
    assert len((EGRESS_DIR / name).read_text(encoding="utf-8").splitlines()) < 400


def test_the_proxy_module_is_not_grown() -> None:
    assert len((EGRESS_DIR / "proxy.py").read_text(encoding="utf-8").splitlines()) <= 380

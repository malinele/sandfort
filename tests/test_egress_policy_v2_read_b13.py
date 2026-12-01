"""B13 phase 1d (round 114): the egress proxy reads the v2 policy route and knows the TLS hosts.

docs/credential-injection-design.md sections 4.4 and 11. The proxy's ``PolicyClient`` asks
``/internal/egress/v2/policies`` (request MAC over the v2 path), and each record may carry
``tls``: ``null`` for a sandbox created without ``egress_tls``, otherwise the hosts the proxy is
meant to terminate. Until the TLS bridge exists (1f), a CONNECT to such a host is refused with a
403 before any dial, while the plain allowlisted hosts of the same sandbox tunnel as before.
Malformed ``tls`` in a signed answer and an unsigned 404 are ``PolicyUnavailable`` (503).
Hermetic: httpx.MockTransport, fake clocks; MACs are recomputed here from the documented labels.
"""

import asyncio
import base64
import hashlib
import hmac
import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path
from typing import Any

import httpx
import pytest
from tests.test_egress_tls_api_r108 import (  # noqa: F401 - make_app is a fixture
    ALLOWLIST,
    AppFactory,
    make_app,
    post_create,
    seed,
)
from tests.test_egress_tls_api_r108 import SECRET as API_SECRET

import sandfort.egress.admission as adm
import sandfort.egress.policy_wire as wire
from sandfort.egress.auth import EgressCredential
from sandfort.egress.metrics import classify
from sandfort.egress.policy_client import PolicyClient, PolicyEntry, PolicyUnavailable
from sandfort.egress.relay import Deny
from sandfort.egress.tunnels import TunnelRecord, TunnelRegistry

SECRET = "test-egress-secret"
NOW = 1_795_000_000
SANDBOX = "sbx_tls"
A, B = "a.example.com", "b.example.com"
V2_PATH = "/internal/egress/v2/policies"
TLS_REASON = "host needs TLS termination, not available on this proxy"
K_REQ = hmac.new(SECRET.encode(), b"sandfort/egress/policy/request/v1", hashlib.sha256).digest()
K_RESP = hmac.new(SECRET.encode(), b"sandfort/egress/policy/response/v1", hashlib.sha256).digest()
ISSUED = datetime(2026, 12, 1, tzinfo=UTC)
CONNECTED = ip_address("198.51.100.8")
EGRESS_MODULES = ("policy_wire.py", "policy_client.py", "admission.py", "tunnels.py", "proxy.py")
EGRESS_DIR = Path(__file__).resolve().parents[1] / "src" / "sandfort" / "egress"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _signed(request_body: bytes, body: bytes) -> str:
    digests = f"{hashlib.sha256(request_body).hexdigest()}\n{hashlib.sha256(body).hexdigest()}"
    return f"t={NOW},s={_b64(hmac.new(K_RESP, f'{NOW}\n{digests}'.encode(), 'sha256').digest())}"


class Route:
    """A policy route that answers ``records`` (a sandbox id -> record fields) signed, or not."""

    def __init__(self) -> None:
        self.records: dict[str, dict[str, Any]] = {}
        self.sent: list[httpx.Request] = []
        self.unsigned_status: int | None = None
        self.now = 0.0  # the client's monotonic clock

    def set(self, rules: list[str], tls: Any, generation: int = 1, epoch: int = 1) -> None:
        self.records[SANDBOX] = {"generation": generation, "epoch": epoch, "rules": rules}
        self.records[SANDBOX]["tls"] = tls

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.sent.append(request)
        if self.unsigned_status is not None:
            return httpx.Response(self.unsigned_status, json={"detail": "Not Found"})
        ids = json.loads(request.content)["sandbox_ids"]
        policies = [
            {"sandbox_id": i, "found": i in self.records, **self.records.get(i, {})} for i in ids
        ]
        body = json.dumps({"issued_at": NOW, "policies": policies}).encode()
        headers = {"X-Sandfort-Egress-Signature": _signed(request.content, body)}
        return httpx.Response(200, content=body, headers=headers)


@pytest.fixture
async def route() -> AsyncIterator[tuple[Route, PolicyClient]]:
    fake = Route()
    client = PolicyClient(
        "http://policy.test",
        SECRET,
        cache_s=5.0,
        timeout_s=2.0,
        max_stale_s=60.0,
        transport=httpx.MockTransport(fake.handler),
        clock=lambda: fake.now,
        now=lambda: NOW,
    )
    yield fake, client
    await client.aclose()


def _body(tls: Any, rules: list[str] | None = None, *, with_tls: bool = True) -> bytes:
    record: dict[str, Any] = {"sandbox_id": SANDBOX, "found": True, "generation": 1, "epoch": 2}
    record["rules"] = [A, B] if rules is None else rules
    if with_tls:
        record["tls"] = tls
    return json.dumps({"issued_at": NOW, "policies": [record]}).encode()


def _v2(epoch: int = 1) -> EgressCredential:
    return EgressCredential(SANDBOX, 2, (), epoch, ISSUED, ISSUED + timedelta(days=1))


# ---- the request goes to the v2 route, signed over the v2 path ------------------------------


async def test_the_client_posts_to_the_v2_route_with_a_mac_over_the_v2_path(
    route: tuple[Route, PolicyClient],
) -> None:
    fake, client = route
    fake.set([A], None)

    await client.lookup(SANDBOX)

    (request,) = fake.sent
    assert str(request.url) == f"http://policy.test{V2_PATH}"
    header = request.headers["X-Sandfort-Egress-Auth"]
    key = wire.request_key(SECRET)
    assert wire.verify_request(key, header, request.content, NOW, path=V2_PATH)
    assert not wire.verify_request(key, header, request.content, NOW)  # the v1 default path
    message = f"POST\n{V2_PATH}\n{NOW}\n{hashlib.sha256(request.content).hexdigest()}"
    assert header == f"t={NOW},s={_b64(hmac.new(K_REQ, message.encode(), 'sha256').digest())}"


async def test_an_unsigned_404_from_an_api_without_the_v2_route_is_unavailable(
    route: tuple[Route, PolicyClient],
) -> None:
    fake, client = route
    fake.unsigned_status = 404

    with pytest.raises(PolicyUnavailable):
        await client.lookup(SANDBOX)
    with pytest.raises(Deny) as raised:
        await adm.current_entry(client, SANDBOX)
    assert (raised.value.status, raised.value.detail) == (503, adm.POLICY_UNAVAILABLE)


# ---- parsing tls in a signed answer ---------------------------------------------------------


@pytest.mark.parametrize("with_tls", [False, True], ids=["missing", "null"])
def test_a_missing_or_null_tls_parses_as_none(with_tls: bool) -> None:
    _, records = wire.parse_policy_response(_body(None, with_tls=with_tls))

    assert records[SANDBOX].tls is None
    assert records[SANDBOX].rules == (A, B)


def test_an_empty_tls_list_is_an_empty_tuple_not_none() -> None:
    _, records = wire.parse_policy_response(_body([]))

    assert records[SANDBOX].tls == ()
    assert records[SANDBOX].tls is not None


def test_a_tls_list_parses_into_tls_hosts() -> None:
    tls = [
        {"host": A, "methods": ["GET", "POST"], "path_prefixes": ["/v1/"]},
        {"host": B, "methods": None, "path_prefixes": None},
    ]
    _, records = wire.parse_policy_response(_body(tls))

    assert records[SANDBOX].tls == (
        wire.TlsHost(A, ("GET", "POST"), ("/v1/",)),
        wire.TlsHost(B, None, None),
    )


MALFORMED_TLS = [
    pytest.param("a.example.com", id="a string"),
    pytest.param({"host": A}, id="an object"),
    pytest.param([A], id="a list of strings"),
    pytest.param([{"methods": ["GET"]}], id="no host"),
    pytest.param([{"host": 7}], id="a number host"),
    pytest.param([{"host": "c.example.com"}], id="a host not in the rules"),
    pytest.param([{"host": "A.example.com"}], id="an upper-case host"),
    pytest.param([{"host": "192.0.2.1"}], id="an IP host"),
    pytest.param([{"host": ".example.org"}], id="a domain host"),
    pytest.param([{"host": A}, {"host": A}], id="a repeated host"),
    pytest.param([{"host": A, "methods": "GET"}], id="methods as a string"),
    pytest.param([{"host": A, "methods": [1]}], id="a number method"),
    pytest.param([{"host": A, "methods": []}], id="no methods"),
    pytest.param([{"host": A, "methods": ["get"]}], id="a lower-case method"),
    pytest.param([{"host": A, "path_prefixes": "/v1/"}], id="prefixes as a string"),
    pytest.param([{"host": A, "path_prefixes": ["v1/"]}], id="a prefix without a slash"),
    pytest.param([{"host": A, "path_prefixes": ["/a b"]}], id="a prefix with a space"),
    pytest.param([{"host": A, "bindings": []}], id="an unknown key"),
]


@pytest.mark.parametrize("tls", MALFORMED_TLS)
def test_malformed_tls_in_a_signed_answer_marks_only_that_record_malformed(tls: Any) -> None:
    rules = [A, B, "A.example.com", "192.0.2.1", ".example.org"]
    _, records = wire.parse_policy_response(_body(tls, rules))

    assert records[SANDBOX].malformed is True and records[SANDBOX].tls is None


@pytest.mark.parametrize("tls", MALFORMED_TLS[:3] + MALFORMED_TLS[5:7] + MALFORMED_TLS[-1:])
async def test_malformed_tls_through_the_client_is_unavailable_never_no_tls(
    route: tuple[Route, PolicyClient], tls: Any
) -> None:
    fake, client = route
    fake.set([A, B, "A.example.com"], tls)

    with pytest.raises(PolicyUnavailable):
        await client.lookup(SANDBOX)
    cached = client.get_cached(SANDBOX)
    assert cached is not None and cached.malformed is True
    assert client.last_success_at(SANDBOX) is None  # the sweep's staleness close still applies
    with pytest.raises(PolicyUnavailable):  # a fresh malformed entry never satisfies a lookup
        await client.lookup(SANDBOX)
    assert len(fake.sent) == 1


async def test_a_malformed_record_is_unavailable_even_when_its_answer_is_not_fresh_on_arrival(
    route: tuple[Route, PolicyClient],
) -> None:
    fake, _ = route
    fake.set([A, B], [{"host": A, "bindings": []}])
    stale = PolicyClient(  # cache_s 0: no entry is ever fresh, so a lookup returns its own fetch
        "http://policy.test",
        SECRET,
        cache_s=0.0,
        timeout_s=2.0,
        max_stale_s=60.0,
        transport=httpx.MockTransport(fake.handler),
        clock=lambda: fake.now,
        now=lambda: NOW,
    )
    try:
        with pytest.raises(PolicyUnavailable):  # the fetched malformed entry is never handed out
            await stale.lookup(SANDBOX)
        fake.set([A, B], None)
        assert (await stale.lookup(SANDBOX)).rules == (A, B)  # a sound record still is
    finally:
        await stale.aclose()


# ---- the cache entry ------------------------------------------------------------------------


def test_policy_entry_gains_tls_and_keeps_its_positional_fields() -> None:
    entry = PolicyEntry(True, 4, 1, (A,), 0.0)

    assert entry.tls is None
    assert (entry.found, entry.generation, entry.epoch, entry.rules) == (True, 4, 1, (A,))
    assert entry.requested_at == 0.0
    marked = PolicyEntry(True, 4, 1, (A,), 0.0, (wire.TlsHost(A),))
    assert marked.terminates("A.Example.com.") and not marked.terminates(B)
    assert not entry.terminates(A)


async def test_the_client_stores_the_tls_hosts_of_the_record(
    route: tuple[Route, PolicyClient],
) -> None:
    fake, client = route
    fake.set([A, B], [{"host": A, "methods": None, "path_prefixes": None}], epoch=3)

    entry = await client.lookup(SANDBOX)

    assert entry == PolicyEntry(True, 1, 3, (A, B), 0.0, (wire.TlsHost(A),))


# ---- admission: plain hosts tunnel, TLS hosts are refused before any dial --------------------


class Steps:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def take_slot(self) -> None:
        self.calls.append("slot")

    async def dial(self) -> tuple[Any, list[Any]]:
        self.calls.append("dial")
        return (object(), _Writer()), [CONNECTED]


class _Writer:  # the upstream writer: admission only asks it for the connected address
    def get_extra_info(self, name: str, default: object = None) -> object:
        return (str(CONNECTED), 443) if name == "peername" else default


async def _admit(
    client: PolicyClient,
    host: str,
    seen: adm.Seen,
    steps: Steps,
    cred: EgressCredential | None = None,
) -> Any:
    return await adm.admit_target(
        cred or _v2(), seen, policy=client, tunnels=TunnelRegistry(), host=host, address=None,
        port=443, take_slot=steps.take_slot, dial=steps.dial,
    )  # fmt: skip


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


# ---- end to end against the api's v2 route --------------------------------------------------


async def test_the_client_reads_tls_from_the_real_v2_route(make_app: AppFactory) -> None:  # noqa: F811
    app, _, key, with_tls = await seed(make_app)
    plain = (await post_create(app, key, name="plain", egress_allowlist=ALLOWLIST)).json()
    client = PolicyClient(
        "http://policy.test",
        API_SECRET,
        cache_s=5.0,
        timeout_s=5.0,
        max_stale_s=60.0,
        transport=httpx.ASGITransport(app=app),
    )
    try:
        tls_entry = await client.lookup(with_tls)
        plain_entry = await client.lookup(plain["data"]["id"])
    finally:
        await client.aclose()

    assert tls_entry.rules == tuple(ALLOWLIST)
    assert tls_entry.tls == (wire.TlsHost("api.example.com", ("GET", "POST"), ("/v1/",)),)
    assert tls_entry.terminates("api.example.com") and not tls_entry.terminates("git.example.com")
    assert plain_entry.rules == tuple(ALLOWLIST) and plain_entry.tls is None


# ---- size pins ------------------------------------------------------------------------------


@pytest.mark.parametrize("name", EGRESS_MODULES)
def test_every_touched_egress_module_stays_under_400_lines(name: str) -> None:
    assert len((EGRESS_DIR / name).read_text(encoding="utf-8").splitlines()) < 400


def test_the_proxy_module_is_not_grown() -> None:
    assert len((EGRESS_DIR / "proxy.py").read_text(encoding="utf-8").splitlines()) <= 380

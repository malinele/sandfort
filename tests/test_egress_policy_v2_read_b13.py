"""B13 phase 1d (round 114): the egress proxy reads the v2 policy route and knows the TLS hosts.

docs/credential-injection-design.md sections 4.4 and 11. The proxy's ``PolicyClient`` asks
``/internal/egress/v2/policies`` (request MAC over the v2 path), and each record may carry
``tls``: ``null`` for a sandbox created without ``egress_tls``, otherwise the hosts the proxy is
meant to terminate. Until the TLS bridge exists (1f), a CONNECT to such a host is refused with a
403 before any dial, while the plain allowlisted hosts of the same sandbox tunnel as before.
Malformed ``tls`` in a signed answer and an unsigned 404 are ``PolicyUnavailable`` (503).
Hermetic: httpx.MockTransport, fake clocks; MACs are recomputed here from the documented labels.

This module holds the policy route reads, the wire parsing of ``tls`` and the cache entry. The
proxy side (admission, tunnels, review fixes, size pins) is in
``tests/test_egress_policy_v2_read_proxy_b13.py`` and the real route in
``tests/test_egress_policy_v2_read_e2e_b13.py``. Shared helpers are in
``tests/egress_policy_v2_support.py``.
"""

import hashlib
import hmac
from typing import Any

import httpx
import pytest
import tests.egress_policy_v2_support as support
from tests.egress_policy_v2_support import (
    K_REQ,
    NOW,
    SANDBOX,
    SECRET,
    V2_PATH,
    A,
    B,
    Route,
    _b64,
    _body,
)

import sandfort.egress.admission as adm
import sandfort.egress.policy_wire as wire
from sandfort.egress.policy_client import PolicyClient, PolicyEntry, PolicyUnavailable
from sandfort.egress.relay import Deny

route = support.route  # the fixture lives in the support module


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


# ---- the support module points at the right files -------------------------------------------


def test_the_support_docstring_places_the_cache_entry_in_this_module() -> None:
    doc = " ".join((support.__doc__ or "").split())

    proxy_part = doc.split("test_egress_policy_v2_read_proxy_b13.py")[1].split("and ``tests/")[0]
    assert "cache" not in proxy_part
    assert "the cache entry" in doc.split("test_egress_policy_v2_read_proxy_b13.py")[0]

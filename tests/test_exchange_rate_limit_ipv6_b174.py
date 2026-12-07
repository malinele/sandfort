"""B174: the sign-on exchange limiter keys an IPv6 client on its /64, like the console bucket.

``ExchangeRateLimitMiddleware`` used the raw peer host, so a client that rotates addresses inside
its routed /64 got a fresh burst per address. The key now comes from ``peer_bucket_key``
(``src/sandfort/api/peer_key.py``): IPv6 counts as its /64, an IPv4-mapped IPv6 address as its
IPv4 address, IPv4 and a text that is not an address as themselves, and a missing peer keeps the
shared ``unknown`` bucket.
"""

import httpx
import pytest
from fastapi import FastAPI

from sandfort.api.middleware.rate_limit import (
    EXCHANGE_BURST,
    EXCHANGE_PATH,
    UNKNOWN_PEER,
    RateDecision,
    install_exchange_rate_limit,
)
from sandfort.api.peer_key import IPV6_BUCKET_PREFIX, peer_bucket_key
from sandfort.api.routes.console import peer_bucket_key as console_peer_bucket_key

ALLOWED = RateDecision(allowed=True)


class RecordingLimiter:
    """Allows everything and remembers the key of each request."""

    def __init__(self) -> None:
        self.keys: list[str] = []

    async def acquire(self, key_id: str) -> RateDecision:
        self.keys.append(key_id)
        return ALLOWED


def _app(limiter: RecordingLimiter | None = None) -> FastAPI:
    app = FastAPI()

    @app.post(EXCHANGE_PATH)
    async def exchange() -> dict[str, bool]:
        return {"ok": True}

    if limiter is None:
        install_exchange_rate_limit(app)
    else:
        install_exchange_rate_limit(app, limiter)
    return app


def _client(app: FastAPI, peer: str) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=app, client=(peer, 4000))
    return httpx.AsyncClient(transport=transport, base_url="http://test")


async def _burst(app: FastAPI, peer: str, count: int) -> list[int]:
    async with _client(app, peer) as http:
        return [(await http.post(EXCHANGE_PATH)).status_code for _ in range(count)]


async def test_the_key_of_an_ipv6_peer_is_its_slash_64() -> None:
    limiter = RecordingLimiter()
    async with _client(_app(limiter), "2001:db8:1:2::abcd") as http:
        await http.post(EXCHANGE_PATH)

    assert limiter.keys == [peer_bucket_key("2001:db8:1:2::abcd")]
    assert limiter.keys == ["2001:db8:1:2::/64"]


async def test_the_key_of_an_ipv4_peer_stays_the_address() -> None:
    limiter = RecordingLimiter()
    async with _client(_app(limiter), "203.0.113.7") as http:
        await http.post(EXCHANGE_PATH)

    assert limiter.keys == ["203.0.113.7"]


async def test_an_ipv4_mapped_peer_keys_like_its_ipv4_address() -> None:
    limiter = RecordingLimiter()
    async with _client(_app(limiter), "::ffff:198.51.100.9") as http:
        await http.post(EXCHANGE_PATH)

    assert limiter.keys == ["198.51.100.9"]


async def test_a_peer_that_does_not_parse_keeps_its_own_text() -> None:
    limiter = RecordingLimiter()
    async with _client(_app(limiter), "testclient") as http:
        await http.post(EXCHANGE_PATH)

    assert limiter.keys == ["testclient"]


async def test_a_request_without_a_peer_uses_the_unknown_bucket() -> None:
    limiter = RecordingLimiter()
    app = _app(limiter)
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "path": EXCHANGE_PATH,
        "raw_path": EXCHANGE_PATH.encode(),
        "query_string": b"",
        "headers": [],
        "client": None,
        "server": ("test", 80),
        "scheme": "http",
        "root_path": "",
    }
    messages: list[dict[str, object]] = []

    async def receive() -> dict[str, object]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, object]) -> None:
        messages.append(message)

    await app(scope, receive, send)  # type: ignore[arg-type]

    assert limiter.keys == [UNKNOWN_PEER]


async def test_addresses_inside_one_slash_64_share_one_bucket() -> None:
    app = _app()
    first = await _burst(app, "2001:db8:5:6::1", EXCHANGE_BURST)
    rotated = await _burst(app, "2001:db8:5:6:ffff:ffff:ffff:ffff", 1)

    assert first == [200] * EXCHANGE_BURST
    assert rotated == [429]


async def test_two_slash_64_prefixes_do_not_share_a_bucket() -> None:
    app = _app()
    await _burst(app, "2001:db8:5:6::1", EXCHANGE_BURST)
    elsewhere = await _burst(app, "2001:db8:5:7::1", 1)

    assert elsewhere == [200]


async def test_two_ipv4_addresses_do_not_share_a_bucket() -> None:
    app = _app()
    await _burst(app, "198.51.100.9", EXCHANGE_BURST)
    neighbour = await _burst(app, "198.51.100.10", 1)
    same = await _burst(app, "198.51.100.9", 1)

    assert neighbour == [200]
    assert same == [429]


async def test_a_refused_exchange_still_answers_429_with_retry_after() -> None:
    app = _app()
    async with _client(app, "2001:db8:9:9::1") as http:
        for _ in range(EXCHANGE_BURST):
            await http.post(EXCHANGE_PATH)
        refused = await http.post(EXCHANGE_PATH)

    assert refused.status_code == 429
    assert int(refused.headers["retry-after"]) >= 1
    assert refused.json()["error"]["code"] == "RATE_LIMITED"


def test_the_console_and_the_exchange_limiter_share_one_key_function() -> None:
    assert console_peer_bucket_key is peer_bucket_key
    assert IPV6_BUCKET_PREFIX == 64


@pytest.mark.parametrize(
    ("host", "key"),
    [
        ("2001:DB8:1:2::1", "2001:db8:1:2::/64"),
        ("fe80::1%eth0", "fe80::/64"),
        ("203.0.113.7", "203.0.113.7"),
    ],
)
def test_peer_bucket_key_values(host: str, key: str) -> None:
    assert peer_bucket_key(host) == key


# Review of lane R118-D: prefixes that carry an IPv4 address key on that IPv4 address (or, for
# the local-use translation prefix whose layout is not fixed, on the exact address).


@pytest.mark.parametrize(
    ("host", "key"),
    [
        # NAT64 well-known prefix 64:ff9b::/96, the IPv4 address is the last 32 bits
        ("64:ff9b::cb00:7107", "203.0.113.7"),
        ("64:ff9b::c633:6409", "198.51.100.9"),
        # 6to4 2002::/16, the IPv4 address is in bits 16 to 48, whatever the subnet and host bits
        ("2002:cb00:7107:1::1", "203.0.113.7"),
        ("2002:cb00:7107:2::1", "203.0.113.7"),
        # Teredo 2001::/32, the client IPv4 address is the obfuscated last 32 bits
        ("2001:0:4136:e378:8000:63bf:3fff:fdd2", "192.0.2.45"),
        # local-use translation prefix 64:ff9b:1::/48, the layout depends on the prefix length
        ("64:ff9b:1::cb00:7107", "64:ff9b:1::cb00:7107"),
        ("64:ff9b:1::c633:6409", "64:ff9b:1::c633:6409"),
        # next to the translation prefixes, native IPv6 still counts as its /64
        ("64:ff9a::1", "64:ff9a::/64"),
        ("2001:db8::1", "2001:db8::/64"),
    ],
)
def test_peer_bucket_key_of_prefixes_that_embed_an_ipv4_address(host: str, key: str) -> None:
    assert peer_bucket_key(host) == key


async def test_two_nat64_clients_do_not_share_a_bucket() -> None:
    app = _app()
    first = await _burst(app, "64:ff9b::cb00:7107", EXCHANGE_BURST + 1)
    other = await _burst(app, "64:ff9b::c633:6409", 1)

    assert first[-1] == 429
    assert other == [200]


async def test_a_6to4_host_cannot_use_a_burst_per_subnet() -> None:
    app = _app()
    first = await _burst(app, "2002:cb00:7107:1::1", EXCHANGE_BURST)
    second_subnet = await _burst(app, "2002:cb00:7107:2::1", 1)
    third_subnet = await _burst(app, "2002:cb00:7107:3::1", 1)

    assert first == [200] * EXCHANGE_BURST
    assert second_subnet == [429]
    assert third_subnet == [429]


async def test_a_6to4_host_shares_the_bucket_of_its_ipv4_address() -> None:
    app = _app()
    await _burst(app, "203.0.113.7", EXCHANGE_BURST)
    via_6to4 = await _burst(app, "2002:cb00:7107::1", 1)

    assert via_6to4 == [429]

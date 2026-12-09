"""B190: the auth failure limiter keys an IPv6 client on its /64, like the exchange limiter.

``AuthFailureLimitMiddleware`` used the raw peer host, so a client that rotates addresses inside
its routed /64 got a fresh failure budget per address. The key now comes from ``peer_bucket_key``
(``src/sandfort/api/peer_key.py``): IPv6 counts as its /64, an IPv6 address that carries an IPv4
address (IPv4-mapped, 6to4, Teredo, NAT64) as that IPv4 address, IPv4 and a text that is not an
address as themselves, and a request without a peer keeps the shared ``unknown`` key.
"""

import re
from pathlib import Path

import httpx
import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from sandfort.api.middleware.auth_failure_limit import (
    AUTH_FAILURE_LIMITER_ATTR,
    AuthFailureLimiter,
    AuthFailureLimitMiddleware,
)
from sandfort.api.middleware.rate_limit import UNKNOWN_PEER
from sandfort.api.peer_key import peer_bucket_key
from sandfort.clock import FrozenClock
from test_api_keys import T0

LIMIT = 3
PROBE = "/probe"
SCHEME = "Bear" + "er"  # built from parts so no line looks like a real credential
VALUE = SCHEME + " " + "x" * 8
CREDENTIAL = {"Authorization": VALUE}


class RecordingLimiter(AuthFailureLimiter):
    """The real limiter that also remembers the key of every check and failure."""

    def __init__(self) -> None:
        super().__init__(FrozenClock(T0), limit_per_minute=LIMIT)
        self.checked: list[str] = []

    def check(self, address: str):  # type: ignore[no-untyped-def]
        self.checked.append(address)
        return super().check(address)


def _app(limiter: AuthFailureLimiter | None = None) -> Starlette:
    async def deny(request: Request) -> JSONResponse:
        return JSONResponse({"denied": True}, status_code=401)

    app = Starlette(routes=[Route(PROBE, deny)])
    app.add_middleware(AuthFailureLimitMiddleware, exempt_forwarded_hops=False)
    setattr(
        app.state,
        AUTH_FAILURE_LIMITER_ATTR,
        limiter or AuthFailureLimiter(FrozenClock(T0), limit_per_minute=LIMIT),
    )
    return app


def _client(app: Starlette, peer: str) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=app, client=(peer, 4000))
    return httpx.AsyncClient(transport=transport, base_url="http://test")


async def _requests(app: Starlette, peer: str, count: int) -> list[int]:
    async with _client(app, peer) as http:
        return [(await http.get(PROBE, headers=CREDENTIAL)).status_code for _ in range(count)]


async def test_addresses_inside_one_slash_64_share_one_failure_budget() -> None:
    app = _app()
    first = await _requests(app, "2001:db8:5:6::1", LIMIT)
    rotated = await _requests(app, "2001:db8:5:6:ffff:ffff:ffff:ffff", 1)

    assert first == [401] * LIMIT
    assert rotated == [429]


async def test_two_slash_64_prefixes_do_not_share_a_failure_budget() -> None:
    app = _app()
    await _requests(app, "2001:db8:5:6::1", LIMIT)
    elsewhere = await _requests(app, "2001:db8:5:7::1", 1)

    assert elsewhere == [401]


async def test_two_ipv4_addresses_do_not_share_a_failure_budget() -> None:
    app = _app()
    await _requests(app, "198.51.100.9", LIMIT)
    neighbour = await _requests(app, "198.51.100.10", 1)
    same = await _requests(app, "198.51.100.9", 1)

    assert neighbour == [401]
    assert same == [429]


async def test_an_ipv4_mapped_peer_shares_the_budget_of_its_ipv4_address() -> None:
    app = _app()
    await _requests(app, "198.51.100.9", LIMIT)
    mapped = await _requests(app, "::ffff:198.51.100.9", 1)

    assert mapped == [429]


async def test_the_key_checked_for_an_ipv6_peer_is_its_slash_64() -> None:
    limiter = RecordingLimiter()
    await _requests(_app(limiter), "2001:db8:1:2::abcd", 1)

    assert limiter.checked == [peer_bucket_key("2001:db8:1:2::abcd")]
    assert limiter.checked == ["2001:db8:1:2::/64"]


async def test_the_key_checked_for_an_ipv4_peer_stays_the_address() -> None:
    limiter = RecordingLimiter()
    await _requests(_app(limiter), "203.0.113.7", 1)

    assert limiter.checked == ["203.0.113.7"]


async def test_a_peer_that_does_not_parse_keeps_its_own_text() -> None:
    limiter = RecordingLimiter()
    await _requests(_app(limiter), "testclient", 1)

    assert limiter.checked == ["testclient"]


async def test_a_blocked_slash_64_answers_429_with_retry_after() -> None:
    app = _app()
    await _requests(app, "2001:db8:9:9::1", LIMIT)
    async with _client(app, "2001:db8:9:9::2") as http:
        refused = await http.get(PROBE, headers=CREDENTIAL)

    assert refused.status_code == 429
    assert int(refused.headers["retry-after"]) >= 1
    assert refused.json()["error"]["code"] == "RATE_LIMITED"


async def test_a_request_without_a_peer_keeps_the_shared_unknown_key() -> None:
    limiter = RecordingLimiter()
    app = _app(limiter)
    statuses: list[int] = []

    async def send(message: dict[str, object]) -> None:
        if message["type"] == "http.response.start":
            assert isinstance(message["status"], int)
            statuses.append(message["status"])

    async def receive() -> dict[str, object]:
        return {"type": "http.request", "body": b"", "more_body": False}

    for _ in range(LIMIT + 1):
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "GET",
            "path": PROBE,
            "raw_path": PROBE.encode(),
            "query_string": b"",
            "headers": [(b"authorization", VALUE.encode())],
            "client": None,
            "server": ("test", 80),
            "scheme": "http",
            "root_path": "",
            "app": app,
        }
        await app(scope, receive, send)  # type: ignore[arg-type]

    assert limiter.checked == [UNKNOWN_PEER] * (LIMIT + 1)
    assert statuses == [401] * LIMIT + [429]


# Each row: an IPv6 peer that carries 198.51.100.9 in a form peer_bucket_key reads back.
CARRIED_IPV4 = [
    pytest.param("2002:c633:6409::1", id="6to4"),
    pytest.param("2002:c633:6409:7:a:b:c:d", id="6to4-other-subnet"),
    pytest.param("2001:0:4136:e378:8000:63bf:39cc:9bf6", id="teredo"),
    pytest.param("64:ff9b::c633:6409", id="nat64-well-known"),
]


@pytest.mark.parametrize("peer", CARRIED_IPV4)
async def test_an_ipv6_peer_that_carries_an_ipv4_address_shares_its_budget(peer: str) -> None:
    app = _app()
    await _requests(app, "198.51.100.9", LIMIT)

    assert await _requests(app, peer, 1) == [429]


@pytest.mark.parametrize("peer", CARRIED_IPV4)
async def test_the_budget_spent_by_a_carried_ipv4_peer_blocks_its_ipv4_address(peer: str) -> None:
    app = _app()
    await _requests(app, peer, LIMIT)

    assert await _requests(app, "198.51.100.9", 1) == [429]


async def test_the_local_use_nat64_prefix_keeps_one_budget_per_exact_address() -> None:
    app = _app()
    await _requests(app, "64:ff9b:1::c633:6409", LIMIT)

    assert await _requests(app, "64:ff9b:1::c633:640a", 1) == [401]
    assert await _requests(app, "64:ff9b:1::c633:6409", 1) == [429]


OPERATIONS = Path(__file__).resolve().parents[1] / "docs" / "operations.md"
ENV_ROW_START = "| `SANDFORT_AUTH_FAILURE_LIMIT_PER_MINUTE` |"


def _env_table_row() -> str:
    rows = [ln for ln in OPERATIONS.read_text().splitlines() if ln.startswith(ENV_ROW_START)]
    assert len(rows) == 1, "the env table must hold exactly one row for the limit"
    return re.sub(r"\s+", " ", rows[0])


def test_the_env_table_row_says_an_ipv6_client_counts_as_its_slash_64() -> None:
    row = _env_table_row()

    assert "/64" in row
    assert "IPv4 address" in row
    assert "Behind a TLS-terminating proxy" in row


def test_the_env_table_row_warns_that_a_shared_slash_64_is_refused_together() -> None:
    row = _env_table_row()

    assert "refuses valid keys too" in row
    assert "clients share a /64" in row


def test_the_env_table_row_names_the_local_use_prefix_that_keeps_its_exact_address() -> None:
    row = _env_table_row()

    assert "64:ff9b:1::/48" in row
    assert "exact address" in row

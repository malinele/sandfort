"""B149 and B152: every header of ``GET /console`` is pinned, and the page has a per-address limit.

B149: the policy directives, ``x-frame-options``, ``x-robots-tag`` and the cache headers are
asserted by name, so a refactor that drops one fails here. B152: the route needs no key, so a
small token bucket per connection peer address (never a forwarded header) bounds it.
"""

import re
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from alembic import command
from alembic.config import Config

from sandfort.api.app import create_app
from sandfort.api.routes.console import CONSOLE_BURST, CONSOLE_LIMITED_MESSAGE, peer_bucket_key
from sandfort.config import Settings

ROOT = Path(__file__).resolve().parents[1]
CONSOLE = "/console"
NONCE = r"'nonce-[\w-]+'"

Make = Callable[..., httpx.AsyncClient]


@pytest.fixture
async def make_client(tmp_path: Path) -> AsyncIterator[Make]:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'console.db'}"
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    apps: list[Any] = []

    def build(
        *, peer: str = "203.0.113.7", app: Any = None, **overrides: Any
    ) -> httpx.AsyncClient:
        if app is None:
            settings = Settings(
                driver="fake", database_url=url, api_key_pepper="test-pepper", **overrides
            )
            app = create_app(settings)
            apps.append(app)
        transport = httpx.ASGITransport(app=app, client=(peer, 4000))
        return httpx.AsyncClient(transport=transport, base_url="http://test")

    build.apps = apps  # type: ignore[attr-defined]
    try:
        yield build
    finally:
        for app in apps:
            await app.state.engine.dispose()


async def test_every_policy_directive_is_pinned_by_name(make_client: Make) -> None:
    async with make_client() as http:
        response = await http.get(CONSOLE)

    directives = response.headers["content-security-policy"].split("; ")
    assert len(directives) == 8
    assert directives[0] == "default-src 'none'"
    assert re.fullmatch(rf"script-src {NONCE}", directives[1])
    assert re.fullmatch(rf"style-src {NONCE}", directives[2])
    assert directives[3:] == [
        "connect-src 'self'",
        "base-uri 'none'",
        "form-action 'none'",
        "frame-ancestors 'none'",
        "require-trusted-types-for 'script'",
    ]


async def test_the_policy_nonce_is_the_same_in_script_and_style(make_client: Make) -> None:
    async with make_client() as http:
        response = await http.get(CONSOLE)

    policy = response.headers["content-security-policy"]
    script = re.search(r"script-src 'nonce-([\w-]+)'", policy)
    style = re.search(r"style-src 'nonce-([\w-]+)'", policy)
    assert script is not None
    assert style is not None
    assert script.group(1) == style.group(1)
    assert f'<style nonce="{style.group(1)}">' in response.text


async def test_frame_robots_and_cache_headers_are_pinned(make_client: Make) -> None:
    async with make_client() as http:
        response = await http.get(CONSOLE)

    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["x-robots-tag"] == "noindex"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["referrer-policy"] == "no-referrer"


async def test_the_page_stops_burst_requests_per_address(make_client: Make) -> None:
    async with make_client() as http:
        statuses = [(await http.get(CONSOLE)).status_code for _ in range(CONSOLE_BURST)]
        refused = await http.get(CONSOLE)

    assert statuses == [200] * CONSOLE_BURST
    assert refused.status_code == 429
    assert refused.json()["error"]["code"] == "RATE_LIMITED"
    assert refused.json()["error"]["message"] == CONSOLE_LIMITED_MESSAGE
    assert int(refused.headers["retry-after"]) >= 1


async def test_the_limit_is_per_peer_address(make_client: Make) -> None:
    async with make_client(peer="198.51.100.1") as first:
        for _ in range(CONSOLE_BURST):
            await first.get(CONSOLE)
        blocked = await first.get(CONSOLE)
    async with make_client(peer="198.51.100.2") as second:
        other = await second.get(CONSOLE)

    assert blocked.status_code == 429
    assert other.status_code == 200


async def test_a_forwarded_header_does_not_choose_the_bucket(make_client: Make) -> None:
    async with make_client(peer="198.51.100.3") as http:
        for index in range(CONSOLE_BURST):
            await http.get(CONSOLE, headers={"x-forwarded-for": f"10.0.0.{index}"})
        blocked = await http.get(CONSOLE, headers={"x-forwarded-for": "10.9.9.9"})

    assert blocked.status_code == 429


async def test_the_limit_is_off_when_rate_limiting_is_off(make_client: Make) -> None:
    async with make_client(rate_limit_enabled=False) as http:
        statuses = {(await http.get(CONSOLE)).status_code for _ in range(CONSOLE_BURST + 5)}

    assert statuses == {200}


async def test_a_refused_page_request_carries_no_page(make_client: Make) -> None:
    async with make_client() as http:
        for _ in range(CONSOLE_BURST):
            await http.get(CONSOLE)
        refused = await http.get(CONSOLE)

    assert refused.status_code == 429
    assert "<script" not in refused.text


@pytest.mark.parametrize(
    ("first", "second"),
    [
        ("2001:db8:1:2::1", "2001:db8:1:2:ffff:ffff:ffff:ffff"),
        ("2001:DB8:1:2::1", "2001:db8:1:2:0:0:0:9"),
        ("::ffff:198.51.100.9", "198.51.100.9"),
        ("fe80::1%eth0", "fe80::2"),
    ],
)
def test_addresses_of_one_host_share_a_bucket_key(first: str, second: str) -> None:
    assert peer_bucket_key(first) == peer_bucket_key(second)


@pytest.mark.parametrize(
    ("first", "second"),
    [
        ("2001:db8:1:2::1", "2001:db8:1:3::1"),
        ("198.51.100.9", "198.51.100.10"),
        ("198.51.100.9", "2001:db8::9"),
    ],
)
def test_addresses_of_different_hosts_get_different_keys(first: str, second: str) -> None:
    assert peer_bucket_key(first) != peer_bucket_key(second)


def test_a_peer_that_does_not_parse_keeps_its_own_key() -> None:
    assert peer_bucket_key("not-an-address") == "not-an-address"
    assert peer_bucket_key("testclient") != peer_bucket_key("other")


async def test_rotating_addresses_inside_one_ipv6_prefix_share_one_bucket(
    make_client: Make,
) -> None:
    async with make_client(peer="2001:db8:5:6::1") as first:
        for _ in range(CONSOLE_BURST):
            await first.get(CONSOLE)
        app = make_client.apps[-1]  # type: ignore[attr-defined]
        async with make_client(peer="2001:db8:5:6::abcd", app=app) as rotated:
            blocked = await rotated.get(CONSOLE)
        async with make_client(peer="2001:db8:5:7::1", app=app) as elsewhere:
            other = await elsewhere.get(CONSOLE)

    assert blocked.status_code == 429
    assert other.status_code == 200

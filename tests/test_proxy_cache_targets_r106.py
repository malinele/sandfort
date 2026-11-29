"""Rounds 104 and 106: every proxied answer that no cache may keep drops the cache-targeted headers.

The live beta behind nginx kept ``cdn-cache-control: max-age=600`` and ``surrogate-control:
max-age=600`` on the answer to a URL that carried the preview token (2026-11-28). A CDN that
reads a targeted field ignores ``Cache-Control``. Round 106 widens the set to every name that
ends in ``-cache-control`` other than ``cache-control`` itself (``CDN-Cache-Control``, its
vendor forms, ``Akamai-Cache-Control``), plus ``Surrogate-Control`` and ``Edge-Control``. The
token URL answer drops the same set as the private rule, keeps ``no-store`` and
``strict-origin``, and leaves ``Vary`` as the app sent it. A public sandbox still passes these
headers unchanged. ``X-Accel-*`` is dropped earlier, from every answer, all but
``X-Accel-Buffering: no`` (``test_proxy_edge_control_r106``). The private rule that rebuilds
``Cache-Control`` itself is pinned in ``test_proxy_cache_r103``. The expected values come from
the task decisions, not from running the code.
"""

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from tests.test_proxy import PORT, TOKEN_PARAM, World, call, host_for

from sandfort.proxy.caching import answer_cache_headers
from sandfort.proxy.tokens import TOKEN_HEADER

ROOT = Path(__file__).resolve().parents[1]
HTML = (b"content-type", b"text/html")
APP_CACHE = (b"cache-control", b"public, max-age=600")
TARGETED = (
    (b"CDN-Cache-Control", b"max-age=600"),
    (b"Cloudflare-CDN-Cache-Control", b"max-age=600"),
    (b"Akamai-Cache-Control", b"max-age=600"),
    (b"Fastly-Cache-Control", b"max-age=600"),
    (b"Surrogate-Control", b"max-age=600"),
    (b"Edge-Control", b"cache-maxage=600s"),
)
TARGETED_NAMES = {key.lower() for key, _ in TARGETED}


def values(headers: list[tuple[bytes, bytes]], name: bytes) -> list[bytes]:
    return [value for key, value in headers if key.lower() == name]


def names(headers: list[tuple[bytes, bytes]]) -> set[bytes]:
    return {key.lower() for key, _ in headers}


# -- the pure rule ------------------------------------------------------------------------


@pytest.mark.parametrize("private", [True, False])
def test_a_token_url_answer_drops_every_cache_targeted_header(private: bool) -> None:
    sent = [HTML, APP_CACHE, *TARGETED, (b"referrer-policy", b"origin")]

    result = answer_cache_headers(sent, private=private, token_url=True)

    assert names(result) & TARGETED_NAMES == set()
    assert values(result, b"cache-control") == [b"no-store"]
    assert values(result, b"referrer-policy") == [b"strict-origin"]
    assert values(result, b"content-type") == [b"text/html"]


def test_a_token_url_answer_keeps_vary_as_the_app_sent_it() -> None:
    sent = [HTML, (b"Vary", b"Accept-Encoding"), *TARGETED]

    with_vary = answer_cache_headers(sent, private=True, token_url=True)
    without_vary = answer_cache_headers([HTML], private=True, token_url=True)

    assert values(with_vary, b"vary") == [b"Accept-Encoding"]
    assert "vary" not in {key.decode() for key in names(without_vary)}


def test_a_token_url_answer_keeps_other_headers_in_their_order() -> None:
    sent = [HTML, (b"set-cookie", b"a=1"), *TARGETED, (b"x-app", b"1"), (b"set-cookie", b"b=2")]

    result = answer_cache_headers(sent, private=True, token_url=True)

    assert result[:4] == [HTML, (b"set-cookie", b"a=1"), (b"x-app", b"1"), (b"set-cookie", b"b=2")]


@pytest.mark.parametrize(
    "name",
    [b"AKAMAI-CACHE-CONTROL", b"edge-control", b"EDGE-CONTROL", b"surrogate-CONTROL"]
    + [b"X-Vendor-CDN-Cache-Control", b"a-cache-control", b"X-Cache-Control"],
)
@pytest.mark.parametrize("token_url", [False, True])
def test_a_private_or_token_url_answer_drops_a_targeted_name_in_any_case(
    name: bytes, token_url: bool
) -> None:
    sent = [HTML, APP_CACHE, (name, b"max-age=600")]

    result = answer_cache_headers(sent, private=True, token_url=token_url)

    assert name.lower() not in names(result)
    assert names(result) <= {b"content-type", b"cache-control", b"vary", b"referrer-policy"}


@pytest.mark.parametrize(
    "name",
    [b"X-Cache-Control-Note", b"Cache-Controls", b"Xcache-Control"]
    + [b"edge-control-hint", b"x-edge-control", b"x-cache"],
)
@pytest.mark.parametrize("token_url", [False, True])
def test_a_name_that_only_resembles_a_targeted_one_is_kept(name: bytes, token_url: bool) -> None:
    result = answer_cache_headers([HTML, (name, b"1")], private=True, token_url=token_url)

    assert values(result, name.lower()) == [b"1"]


def test_a_private_answer_drops_every_cache_targeted_header() -> None:
    result = answer_cache_headers([HTML, *TARGETED], private=True, token_url=False)

    assert names(result) == {b"content-type", b"cache-control", b"vary"}


def test_a_public_answer_keeps_the_cache_targeted_headers() -> None:
    sent = [HTML, APP_CACHE, *TARGETED]

    assert answer_cache_headers(sent, private=False, token_url=False) == sent


# -- through the proxy --------------------------------------------------------------------


class TargetingApp:
    """ASGI upstream that asks every cache, each CDN included, to keep the answer."""

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        assert scope["type"] == "http"
        headers = [HTML, APP_CACHE, (b"vary", b"Accept-Encoding"), *TARGETED]
        await send({"type": "http.response.start", "status": 200, "headers": headers})
        await send({"type": "http.response.body", "body": b"ok"})


@pytest.fixture
def world() -> World:
    return World()


@pytest.fixture
async def targeting() -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=TargetingApp())) as client:
        yield client


def targeted_in(response: httpx.Response) -> set[str]:
    return {name.decode() for name in TARGETED_NAMES} & set(response.headers.keys())


@pytest.mark.parametrize("public", [False, True])
async def test_the_query_token_answer_loses_the_targeted_headers(
    world: World, targeting: httpx.AsyncClient, public: bool
) -> None:
    sandbox = await world.add(public=public)
    token = await world.tokens.mint(world.org_id, sandbox.id, PORT)

    response = await call(
        world.proxy(targeting), "GET", host_for(sandbox.id), f"/?{TOKEN_PARAM}={token}"
    )

    assert response.status_code == 200, response.text
    assert targeted_in(response) == set()
    assert response.headers.get_list("cache-control") == ["no-store"]
    assert response.headers.get_list("referrer-policy") == ["strict-origin"]
    assert response.headers.get_list("vary") == ["Accept-Encoding"]


async def test_the_header_grant_answer_loses_the_targeted_headers(
    world: World, targeting: httpx.AsyncClient
) -> None:
    sandbox = await world.add(public=False)
    token = await world.tokens.mint(world.org_id, sandbox.id, PORT)

    response = await call(
        world.proxy(targeting), "GET", host_for(sandbox.id), headers={TOKEN_HEADER: token}
    )

    assert response.status_code == 200, response.text
    assert targeted_in(response) == set()
    assert response.headers.get_list("cache-control") == ["private, max-age=600"]


async def test_a_public_answer_without_a_token_keeps_the_app_headers(
    world: World, targeting: httpx.AsyncClient
) -> None:
    sandbox = await world.add(public=True)

    response = await call(world.proxy(targeting), "GET", host_for(sandbox.id))

    assert response.status_code == 200, response.text
    assert response.headers.get_list("akamai-cache-control") == ["max-age=600"]
    assert response.headers.get_list("edge-control") == ["cache-maxage=600s"]
    assert response.headers.get_list("surrogate-control") == ["max-age=600"]


def test_the_files_stay_small() -> None:
    for path in (ROOT / "src" / "sandfort" / "proxy" / "caching.py", Path(__file__)):
        lines = path.read_text().splitlines()
        assert len(lines) < 400, path
        assert all(len(line) <= 100 for line in lines), path

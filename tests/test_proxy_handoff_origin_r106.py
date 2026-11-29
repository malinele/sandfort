"""Round 106: the handoff POST and cookie auth accept only one serialized, same-scheme Origin.

A live check on 2026-11-28 got 204 and the cookie for ``Origin: http://<host>``,
``Origin: ws://<host>``, an Origin with a path, and a duplicated Origin (evil first, good last).
The Origin must now be exactly one ``scheme://host[:port]`` with the scheme the preview is
served on (``public_preview_url`` when set, else the request scheme), and host and port equal
to ``Host`` (case-insensitive, the scheme's default port the same as none).
"""

from collections.abc import AsyncIterator, Sequence
from dataclasses import replace
from typing import Any

import httpx
import pytest
from tests.test_proxy import COOKIE_NAME, DOMAIN, PORT, SETTINGS, EchoApp, World, host_for

from sandfort.config import Settings

PATH = "/__sandfort/preview"
FORM = "application/x-www-form-urlencoded"
HTTPS = replace(SETTINGS, public_preview_url=f"https://{DOMAIN}")
HTTPS_8443 = replace(SETTINGS, public_preview_url=f"https://{DOMAIN}:8443")
CROSS_SITE_MESSAGE = "cross-site preview request refused"

type HeaderList = Sequence[tuple[str, str]]


@pytest.fixture
def echo() -> EchoApp:
    return EchoApp()


@pytest.fixture
async def upstream(echo: EchoApp) -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=echo)) as client:
        yield client


async def send(
    app: Any, method: str, path: str, headers: HeaderList, *, scheme: str = "http", body: str = ""
) -> httpx.Response:
    """One request with exactly ``headers``, duplicates kept in order (Host included)."""
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url=f"{scheme}://proxy.test") as client:
        return await client.request(method, path, headers=list(headers), content=body)


async def handoff(
    settings: Settings,
    upstream: httpx.AsyncClient,
    origins: Sequence[str],
    *,
    host_suffix: str = "",
    scheme: str = "http",
) -> tuple[httpx.Response, str]:
    """POST a fresh private sandbox's token with ``origins`` and return ``(response, token)``.

    ``{host}`` in an origin is the bare preview host, and ``host_suffix`` goes on ``Host`` only.
    """
    world = World(settings=settings)
    sandbox = await world.add(public=False)
    token = await world.tokens.mint(world.org_id, sandbox.id, PORT)
    host = host_for(sandbox.id)
    headers = [("host", host + host_suffix), *(("origin", o.format(host=host)) for o in origins)]
    headers += [("sec-fetch-site", "same-origin"), ("content-type", FORM)]
    body = f"sandfort_preview_token={token}"
    response = await send(world.proxy(upstream), "POST", PATH, headers, scheme=scheme, body=body)
    return response, token


def assert_refused(response: httpx.Response) -> None:
    assert response.status_code == 401, response.text
    assert response.json()["error"]["message"] == CROSS_SITE_MESSAGE
    assert "set-cookie" not in response.headers


def assert_granted(response: httpx.Response, token: str) -> None:
    assert response.status_code == 204, response.text
    assert response.headers.get_list("set-cookie") == [
        f"{COOKIE_NAME}={token}; Path=/; Secure; HttpOnly; SameSite=Lax"
    ]


@pytest.mark.parametrize(
    "origins",
    [
        pytest.param(["http://{host}"], id="http-scheme-on-https-preview"),
        pytest.param(["ws://{host}"], id="ws-scheme"),
        pytest.param(["wss://{host}"], id="wss-scheme"),
        pytest.param(["{host}"], id="no-scheme"),
        pytest.param(["https://{host}/evil"], id="path"),
        pytest.param(["https://{host}/"], id="trailing-slash"),
        pytest.param(["https://{host}?x=1"], id="query"),
        pytest.param(["https://{host}#x"], id="fragment"),
        pytest.param(["https://user@{host}"], id="userinfo"),
        pytest.param(["https://user:pw@{host}"], id="userinfo-password"),
        pytest.param(["https://{host}:"], id="empty-port"),
        pytest.param(["https://{host}:8443"], id="other-port"),
        pytest.param(["https://{host}:abc"], id="non-numeric-port"),
        pytest.param(["https://{host}:0443"], id="leading-zero-port"),
        pytest.param(["https://{host}.evil.example"], id="suffix-host"),
        pytest.param(["https://evil.example", "https://{host}"], id="duplicate-evil-first"),
        pytest.param(["https://{host}", "https://evil.example"], id="duplicate-evil-last"),
        pytest.param(["https://{host}", "https://{host}"], id="duplicate-identical"),
        pytest.param([""], id="empty"),
    ],
)
async def test_handoff_post_refuses_each_malformed_or_foreign_origin(
    upstream: httpx.AsyncClient, echo: EchoApp, origins: list[str]
) -> None:
    refused, _ = await handoff(HTTPS, upstream, origins)

    assert_refused(refused)
    assert echo.calls == 0


@pytest.mark.parametrize(
    ("origin", "host_suffix"),
    [
        pytest.param("https://{host}", "", id="no-port-anywhere"),
        pytest.param("https://{host}:443", "", id="origin-names-the-default-port"),
        pytest.param("https://{host}", ":443", id="host-names-the-default-port"),
        pytest.param("https://{host}:443", ":443", id="both-name-the-default-port"),
    ],
)
async def test_handoff_post_accepts_the_preview_origin_with_or_without_the_default_port(
    upstream: httpx.AsyncClient, origin: str, host_suffix: str
) -> None:
    granted, token = await handoff(HTTPS, upstream, [origin], host_suffix=host_suffix)

    assert_granted(granted, token)


async def test_handoff_post_compares_host_and_scheme_case_insensitively(
    upstream: httpx.AsyncClient,
) -> None:
    world = World(settings=HTTPS)
    sandbox = await world.add(public=False)
    token = await world.tokens.mint(world.org_id, sandbox.id, PORT)
    host = host_for(sandbox.id)
    headers = [("host", host), ("origin", f"HTTPS://{host.upper()}"), ("content-type", FORM)]
    body = f"sandfort_preview_token={token}"

    granted = await send(world.proxy(upstream), "POST", PATH, headers, body=body)

    assert_granted(granted, token)


async def test_a_public_origin_with_a_port_needs_that_port(upstream: httpx.AsyncClient) -> None:
    granted, token = await handoff(
        HTTPS_8443, upstream, ["https://{host}:8443"], host_suffix=":8443"
    )
    default_port, _ = await handoff(HTTPS_8443, upstream, ["https://{host}"], host_suffix=":8443")

    assert_granted(granted, token)
    assert_refused(default_port)


@pytest.mark.parametrize(
    ("scheme", "accepted", "refused"),
    [("http", "http", "https"), ("https", "https", "http")],
)
async def test_without_a_public_origin_the_request_scheme_decides(
    upstream: httpx.AsyncClient, scheme: str, accepted: str, refused: str
) -> None:
    ok, token = await handoff(SETTINGS, upstream, [f"{accepted}://{{host}}"], scheme=scheme)
    denied, _ = await handoff(SETTINGS, upstream, [f"{refused}://{{host}}"], scheme=scheme)

    assert_granted(ok, token)
    assert_refused(denied)


async def test_an_http_default_port_equals_no_port(upstream: httpx.AsyncClient) -> None:
    granted, token = await handoff(SETTINGS, upstream, ["http://{host}:80"])

    assert_granted(granted, token)


async def test_a_duplicated_cross_site_fetch_metadata_header_is_refused(
    upstream: httpx.AsyncClient,
) -> None:
    world = World(settings=HTTPS)
    sandbox = await world.add(public=False)
    token = await world.tokens.mint(world.org_id, sandbox.id, PORT)
    host = host_for(sandbox.id)
    headers = [("host", host), ("origin", f"https://{host}"), ("sec-fetch-site", "cross-site")]
    headers += [("sec-fetch-site", "same-origin"), ("content-type", FORM)]
    body = f"sandfort_preview_token={token}"

    refused = await send(world.proxy(upstream), "POST", PATH, headers, body=body)

    assert_refused(refused)


@pytest.mark.parametrize(
    "origins",
    [
        pytest.param(["https://{host}"], id="other-scheme"),
        pytest.param(["http://{host}/x"], id="path"),
        pytest.param(["http://evil.example", "http://{host}"], id="duplicate"),
    ],
)
async def test_cookie_auth_refuses_the_same_origin_forms(
    upstream: httpx.AsyncClient, echo: EchoApp, origins: list[str]
) -> None:
    world = World()
    sandbox = await world.add(public=False)
    token = await world.tokens.mint(world.org_id, sandbox.id, PORT)
    host = host_for(sandbox.id)
    headers = [("host", host), ("cookie", f"{COOKIE_NAME}={token}")]
    headers += [("origin", origin.format(host=host)) for origin in origins]

    refused = await send(world.proxy(upstream), "GET", "/p", headers)

    assert refused.status_code == 401
    assert echo.calls == 0


async def test_cookie_auth_accepts_the_same_origin_on_an_https_preview(
    upstream: httpx.AsyncClient,
) -> None:
    world = World(settings=HTTPS)
    sandbox = await world.add(public=False)
    token = await world.tokens.mint(world.org_id, sandbox.id, PORT)
    host = host_for(sandbox.id)
    headers = [("host", host), ("cookie", f"{COOKIE_NAME}={token}"), ("origin", f"https://{host}")]

    opened = await send(world.proxy(upstream), "GET", "/p", headers)

    assert opened.status_code == 200, opened.text

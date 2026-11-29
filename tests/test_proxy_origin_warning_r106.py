"""Round 106 review: one warning when an https Origin is refused on an http served scheme.

Behind a TLS-terminating edge without ``SANDFORT_PUBLIC_PREVIEW_URL`` the proxy expects an
``http`` Origin, so every handoff and cookie request of a browser on ``https`` is refused. The
operator gets one warning per process on the ``sandfort.proxy.origins`` logger that names the
setting, when the only reason for the refusal is that scheme: the Origin is ``https`` on the
same host and port. A cross-site Origin is refused without that warning. The expected values
come from the review finding, not from running the code.
"""

from collections.abc import AsyncIterator

import httpx
import pytest
from tests.test_proxy import COOKIE_NAME, PORT, SETTINGS, EchoApp, World, call, host_for
from tests.test_proxy_handoff_origin_r106 import assert_refused, handoff

from sandfort.proxy import origins

LOGGER = "sandfort.proxy.origins"
SETTING = "SANDFORT_PUBLIC_PREVIEW_URL"


@pytest.fixture(autouse=True)
def fresh_process(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(origins, "_scheme_warning_sent", False)


@pytest.fixture
async def upstream() -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=EchoApp())) as client:
        yield client


def warnings(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [
        record.getMessage()
        for record in caplog.records
        if record.name == LOGGER and record.levelname == "WARNING"
    ]


async def cookie_request(upstream: httpx.AsyncClient, origin: str) -> httpx.Response:
    world = World(settings=SETTINGS)
    sandbox = await world.add(public=False)
    token = await world.tokens.mint(world.org_id, sandbox.id, PORT)
    host = host_for(sandbox.id)
    headers = {"cookie": f"{COOKIE_NAME}={token}", "origin": origin.format(host=host)}
    return await call(world.proxy(upstream), "GET", host, "/p", headers=headers)


async def test_an_https_origin_on_an_http_served_handoff_warns_once(
    upstream: httpx.AsyncClient, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level("WARNING", logger=LOGGER)

    first, _ = await handoff(SETTINGS, upstream, ["https://{host}"])
    second, _ = await handoff(SETTINGS, upstream, ["https://{host}"])
    cookie = await cookie_request(upstream, "https://{host}")

    assert_refused(first)
    assert_refused(second)
    assert cookie.status_code == 401
    found = warnings(caplog)
    assert len(found) == 1, found
    assert SETTING in found[0]


async def test_a_cookie_request_warns_too(
    upstream: httpx.AsyncClient, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level("WARNING", logger=LOGGER)

    response = await cookie_request(upstream, "https://{host}")

    assert response.status_code == 401
    assert len(warnings(caplog)) == 1


@pytest.mark.parametrize(
    "origin",
    [
        "https://evil.example",
        "https://{host}:8443",  # another port
        "http://evil.example",
        "https://{host}/path",
    ],
)
async def test_a_cross_site_origin_is_refused_without_the_warning(
    upstream: httpx.AsyncClient, caplog: pytest.LogCaptureFixture, origin: str
) -> None:
    caplog.set_level("WARNING", logger=LOGGER)

    response, _ = await handoff(SETTINGS, upstream, [origin])
    cookie = await cookie_request(upstream, origin)

    assert_refused(response)
    assert cookie.status_code == 401
    assert warnings(caplog) == []


async def test_a_cross_site_fetch_with_an_https_origin_does_not_warn(
    upstream: httpx.AsyncClient, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level("WARNING", logger=LOGGER)
    world = World(settings=SETTINGS)
    sandbox = await world.add(public=False)
    token = await world.tokens.mint(world.org_id, sandbox.id, PORT)
    host = host_for(sandbox.id)
    headers = {
        "cookie": f"{COOKIE_NAME}={token}",
        "origin": f"https://{host}",
        "sec-fetch-site": "cross-site",
    }

    response = await call(world.proxy(upstream), "GET", host, "/p", headers=headers)

    assert response.status_code == 401
    assert warnings(caplog) == []


async def test_an_http_origin_on_an_http_served_scheme_passes_without_a_warning(
    upstream: httpx.AsyncClient, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level("WARNING", logger=LOGGER)

    response = await cookie_request(upstream, "http://{host}")

    assert response.status_code == 200, response.text
    assert warnings(caplog) == []

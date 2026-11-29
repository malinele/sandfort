"""Round 106 review: an answer to a URL with a query look-alike follows the token URL rule.

The forwarded query loses every look-alike of ``TOKEN_PARAM`` (another ASCII letter case, a
percent escaped letter, the name after a ``;``), but the browser URL still carries it, and with
it maybe a real token. So the answer gets what the answer to a token URL gets, on a public
sandbox too: ``Cache-Control: no-store``, ``Referrer-Policy: strict-origin`` and no
cache-targeted header. Only the exact query token earns the cookie, and a public sandbox grants
none. A name that only folds to the token name outside ASCII (the Kelvin sign) is no look-alike,
so that answer keeps the app's cache headers. The expected values come from the review finding,
not from running the code.
"""

from collections.abc import AsyncIterator

import httpx
import pytest
from tests.test_proxy import TOKEN_PARAM, World, call, host_for
from tests.test_proxy_cache_targets_r106 import TargetingApp, targeted_in

P = TOKEN_PARAM
V = "lookAlikeAnswer_0123456789"
LOOK_ALIKES = [
    pytest.param(f"Sandfort_Preview_Token={V}", id="title-case"),
    pytest.param(f"SANDFORT_PREVIEW_TOKEN={V}", id="upper-case"),
    pytest.param(f"a=1;{P}={V}", id="exact-name-after-a-semicolon"),
    pytest.param(f"%53andfort_preview_token={V}", id="percent-escaped-upper-letter"),
    pytest.param(f"a=1;SANDFORT%5FPREVIEW%5FTOKEN={V}", id="semicolon-upper-escaped"),
    pytest.param(f"k=1&{P.upper()}={V}&x=2", id="upper-case-in-the-middle"),
]


@pytest.fixture
def world() -> World:
    return World()


@pytest.fixture
async def targeting() -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=TargetingApp())) as client:
        yield client


async def public_get(world: World, client: httpx.AsyncClient, query: str) -> httpx.Response:
    sandbox = await world.add(public=True)

    response = await call(world.proxy(client), "GET", host_for(sandbox.id), f"/?{query}")

    assert response.status_code == 200, response.text
    return response


@pytest.mark.parametrize("query", LOOK_ALIKES)
async def test_a_look_alike_answer_is_no_store_with_strict_origin(
    world: World, targeting: httpx.AsyncClient, query: str
) -> None:
    response = await public_get(world, targeting, query)

    assert response.headers.get_list("cache-control") == ["no-store"]
    assert response.headers.get_list("referrer-policy") == ["strict-origin"]
    assert targeted_in(response) == set()
    assert response.headers.get_list("vary") == ["Accept-Encoding"]
    assert "set-cookie" not in response.headers


async def test_a_kelvin_sign_name_answer_keeps_the_app_cache_headers(
    world: World, targeting: httpx.AsyncClient
) -> None:
    response = await public_get(world, targeting, f"sandfort_preview_to%E2%84%AAen={V}")

    assert response.headers.get_list("cache-control") == ["public, max-age=600"]
    assert response.headers.get_list("surrogate-control") == ["max-age=600"]
    assert "referrer-policy" not in response.headers

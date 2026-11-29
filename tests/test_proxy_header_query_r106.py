"""Round 106 review: a header that holds a bare query string loses the token too.

nginx can pass ``$args`` on in a header, so a forwarded value may be ``keep=1&<param>=V`` or
just ``<param>=V``, with no ``?`` in front. A token parameter now also starts at the start of
the value, after whitespace and after a ``,``, and after a percent encoded ``?``, ``&`` or
``;`` (``%3F``, ``%26``, ``%3B`` in either hex case). The start of the value counts like a
``?``: an ``&`` or ``;`` right after the stripped parameter goes with it. A value without a
look-alike reaches the app byte for byte.

A later review widened the starts: a parameter starts wherever no name character comes right
before it, so after a quote, brace, bracket, parenthesis or ``|`` too, and ``%3D`` counts as
the ``=`` after the name. A parameter reached through an encoded separator also stops at an
encoded ``&`` or ``;``, so a percent encoded URL (``urllib.parse.quote``) loses the token and
keeps its other parameters. The expected values come from the review findings, not from
running the code.
"""

import json
from collections.abc import AsyncIterator
from urllib.parse import quote

import httpx
import pytest
from tests.test_proxy import EchoApp, World, call, host_for

from sandfort.proxy.hygiene import strip_header_token
from sandfort.proxy.tokens import TOKEN_PARAM

P = TOKEN_PARAM
V = "bareQueryValue_0123456789-abc"
URL_KEEP_FIRST = f"https://h.test/p?keep=1&{P}={V}&x=2"
URL_TOKEN_FIRST = f"https://h.test/p?{P}={V}&x=2"
URL_TOKEN_ONLY = f"https://h.test/p?{P}={V}"
PATH_SEMICOLONS = f"/p?a=1;{P}={V};b=2"
EDGE_HEADER = "x-original-args"  # what an edge sets from nginx $args

STRIPPED = [
    pytest.param(f"{P}={V}", "", id="the-whole-value"),
    pytest.param(f"keep=1&{P}={V}", "keep=1", id="after-an-ampersand"),
    pytest.param(f"{P}={V}&keep=1", "keep=1", id="at-the-start-before-an-ampersand"),
    pytest.param(f"{P}={V};keep=1", "keep=1", id="at-the-start-before-a-semicolon"),
    pytest.param(f"{P.upper()}={V}&keep=1", "keep=1", id="at-the-start-upper-case"),
    pytest.param(f"{P}=one&{P}=two&k=v", "k=v", id="repeated-at-the-start"),
    pytest.param(f"a=1,{P}={V}", "a=1", id="after-a-comma"),
    pytest.param(f"a=1, {P}={V}", "a=1,", id="after-a-comma-and-a-space"),
    pytest.param(f"a=1 {P}={V} b=2", "a=1 b=2", id="between-spaces"),
    pytest.param(f"a=1\t{P}={V}", "a=1", id="after-a-tab"),
    pytest.param(f"/p%3F{P}={V}", "/p", id="after-an-encoded-question-mark"),
    pytest.param(f"/p%3f{P}={V}&keep=1", "/p%3fkeep=1", id="encoded-question-mark-lower"),
    pytest.param(f"/p?keep=1%26{P}={V}", "/p?keep=1", id="after-an-encoded-ampersand"),
    pytest.param(f"/p?keep=1%3b{P}={V}", "/p?keep=1", id="after-an-encoded-semicolon"),
    pytest.param(f"/p?keep=1%3B{P.title()}={V}#f", "/p?keep=1#f", id="encoded-semicolon-title"),
    pytest.param(
        quote(URL_KEEP_FIRST, safe=""),
        "https%3A%2F%2Fh.test%2Fp%3Fkeep%3D1%26x%3D2",
        id="quoted-url-token-in-the-middle",
    ),
    pytest.param(
        quote(URL_KEEP_FIRST),
        "https%3A//h.test/p%3Fkeep%3D1%26x%3D2",
        id="quoted-url-slashes-kept",
    ),
    pytest.param(
        quote(URL_TOKEN_FIRST, safe=""), "https%3A%2F%2Fh.test%2Fp%3Fx%3D2", id="quoted-url-first"
    ),
    pytest.param(quote(URL_TOKEN_ONLY, safe=""), "https%3A%2F%2Fh.test%2Fp", id="quoted-url-only"),
    pytest.param(quote(URL_TOKEN_ONLY), "https%3A//h.test/p", id="quoted-url-only-slashes-kept"),
    pytest.param(
        quote(PATH_SEMICOLONS, safe=""), "%2Fp%3Fa%3D1%3Bb%3D2", id="quoted-path-semicolons"
    ),
    pytest.param(f"%2fp%3f{P}%3d{V}%26x%3d2", "%2fp%3fx%3d2", id="quoted-lower-hex"),
    pytest.param(f"/p?{P}%3D{V}&k=1", "/p?k=1", id="encoded-equals-after-a-mark"),
    pytest.param(f"{P}%3d{V}", "", id="encoded-equals-the-whole-value"),
    pytest.param(f'"{P}={V}"', '""', id="double-quoted"),
    pytest.param(f"'/p?{P}={V}'", "'/p'", id="single-quoted-url"),
    pytest.param(f'{{"args":"{P}={V}&k=1"}}', '{"args":"k=1"}', id="json-bare-query"),
    pytest.param(f'{{"url":"/p?keep=1&{P}={V}"}}', '{"url":"/p?keep=1"}', id="json-url"),
    pytest.param(f"({P}={V}&k=1)", "(k=1)", id="after-a-parenthesis"),
    pytest.param(f"[{P}={V}&k=1]", "[k=1]", id="after-a-bracket"),
    pytest.param(f"{{{P}={V}&k=1}}", "{k=1}", id="after-a-brace"),
    pytest.param(f"a|{P}={V}", "a|", id="after-a-pipe"),
]
UNCHANGED = [
    pytest.param("keep=1&x=2", id="a-plain-query"),
    pytest.param("a=1, b=2", id="a-list"),
    pytest.param("/p%3Fq=1%26r=2%3Bs=3", id="encoded-separators"),
    pytest.param(f"my_{P}={V}", id="a-longer-name"),
    pytest.param(f"x{P}={V}&k=1", id="a-prefixed-name"),
    pytest.param(f"/p%3F{P}x={V}", id="an-encoded-mark-before-a-longer-name"),
    pytest.param(f"/p%3F{P}x%3D{V}", id="an-encoded-mark-before-a-longer-name-encoded-equals"),
    pytest.param(f"my_{P}%3D{V}", id="a-longer-name-encoded-equals"),
    pytest.param(f"a-{P}={V}", id="after-a-hyphen"),
    pytest.param(f"a.{P}={V}", id="after-a-dot"),
    pytest.param(f"a~{P}={V}", id="after-a-tilde"),
    pytest.param(f"%41{P}={V}", id="after-an-escape"),
    pytest.param(f"a=1&%{P}={V}", id="after-a-bare-percent"),  # the name is %sandfort_...
    pytest.param(f"{P}%3E{V}", id="another-escape-after-the-name"),
    pytest.param(f"q={P}", id="the-name-as-a-value"),
    pytest.param("text/html;q=0.9, */*;q=0.8", id="accept"),
]


@pytest.fixture
def world() -> World:
    return World()


@pytest.fixture
def echo() -> EchoApp:
    return EchoApp()


@pytest.fixture
async def upstream(echo: EchoApp) -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=echo)) as client:
        yield client


async def forwarded(world: World, upstream: httpx.AsyncClient, value: str) -> dict[str, str]:
    """The headers the echo app received for one request with ``EDGE_HEADER: value``."""
    sandbox = await world.add(public=True)
    proxy, host = world.proxy(upstream), host_for(sandbox.id)

    response = await call(proxy, "GET", host, "/p", headers={EDGE_HEADER: value})

    assert response.status_code == 200, response.text
    headers: dict[str, str] = response.json()["headers"]
    return headers


@pytest.mark.parametrize(("value", "expected"), STRIPPED)
async def test_the_app_never_sees_the_token_of_a_bare_query_header(
    world: World, upstream: httpx.AsyncClient, value: str, expected: str
) -> None:
    headers = await forwarded(world, upstream, value)

    assert V not in json.dumps(headers)
    assert headers[EDGE_HEADER] == expected


@pytest.mark.parametrize("value", UNCHANGED)
async def test_a_header_without_a_look_alike_reaches_the_app_unchanged(
    world: World, upstream: httpx.AsyncClient, value: str
) -> None:
    headers = await forwarded(world, upstream, value)

    assert headers[EDGE_HEADER] == value


@pytest.mark.parametrize(("value", "expected"), STRIPPED)
def test_strip_header_token_on_a_bare_query(value: str, expected: str) -> None:
    assert strip_header_token(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        pytest.param(f" {P}={V}", "", id="a-leading-space-goes-with-it"),
        pytest.param(f"{P}={V}&", "", id="a-trailing-ampersand-goes-with-it"),
        pytest.param(f"{P}={V}%26k=1", "", id="an-encoded-ampersand-is-no-value-stop"),
        pytest.param(f"%3F{P}={V}", "", id="an-encoded-mark-left-with-nothing-goes"),
    ],
)
def test_strip_header_token_edges_of_the_new_starts(value: str, expected: str) -> None:
    assert strip_header_token(value) == expected

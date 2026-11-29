"""Fix D: look-alike token carriers are stripped before forwarding but never authenticate.

Only the canonical query name and the canonical ``__Host-`` cookie authenticate, with the
precedence header, query, cookie. A parameter whose name matches ``TOKEN_PARAM`` in another
ASCII letter case or percent escaped, one after a ``;``, and a cookie whose trimmed name matches
the cookie or the bare parameter in any ASCII case are all taken out of what reaches the sandbox
app. A name that only matches through a non-ASCII case fold (the Kelvin sign folds to ``k``) is
no look-alike: it goes on unchanged on the query side and the header side alike. A request
header whose name is ``TOKEN_HEADER`` after ASCII lower casing with ``_`` read as ``-``, or
ends in ``-sandfort-preview-token``, is never forwarded and never authenticates.
"""

import json
from collections.abc import AsyncIterator

import httpx
import pytest
from tests.test_proxy import PORT, EchoApp, World, call, error_code, host_for

from sandfort.proxy.hygiene import is_credential_header, strip_header_token, strip_referer_token
from sandfort.proxy.tokens import (
    COOKIE_NAME,
    TOKEN_HEADER,
    TOKEN_PARAM,
    has_query_token,
    split_cookie_token,
    split_query_token,
)

P = TOKEN_PARAM
V = "lookAlikeValue_0123456789"
KELVIN_ESCAPED = "sandfort_preview_to%E2%84%AAen"  # U+212A KELVIN SIGN, str.lower() gives "k"
KELVIN_LITERAL = "sandfort_preview_toKen"

QUERY_VARIANTS = [
    pytest.param(f"Sandfort_Preview_Token={V}", id="title-case"),
    pytest.param(f"SANDFORT_PREVIEW_TOKEN={V}", id="upper-case"),
    pytest.param(f"a=1;{P}={V}", id="after-a-semicolon"),
    pytest.param(f"%53andfort_preview_token={V}", id="percent-escaped-upper-letter"),
    pytest.param(f"a=1;SANDFORT%5FPREVIEW%5FTOKEN={V}", id="semicolon-upper-escaped"),
]
COOKIE_VARIANTS = [
    pytest.param(f"{COOKIE_NAME} ={V}", id="trailing-space"),
    pytest.param(f"__host-{P}={V}", id="lower-case-prefix"),
    pytest.param(f"{COOKIE_NAME.upper()}={V}", id="upper-case"),
    pytest.param(f"SANDFORT_PREVIEW_TOKEN={V}", id="bare-upper-case"),
    pytest.param(f" {P} ={V}", id="bare-padded"),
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


# -- query ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        pytest.param(f"Sandfort_Preview_Token={V}&a=1", b"a=1", id="title-case"),
        pytest.param(f"SANDFORT_PREVIEW_TOKEN={V}", b"", id="upper-case"),
        pytest.param(f"a=1;{P}={V}", b"a=1", id="after-a-semicolon"),
        pytest.param(f"{P.upper()}={V};b=2&c=3", b"b=2&c=3", id="before-a-semicolon"),
        pytest.param(f"%53andfort_preview_token={V}&b=2", b"b=2", id="escaped-upper-letter"),
        pytest.param(f"a=1;;{P.title()}={V}&b=2", b"a=1&b=2", id="empty-piece-goes"),
    ],
)
def test_query_look_alikes_are_stripped_and_never_returned_as_the_token(
    query: str, expected: bytes
) -> None:
    assert split_query_token(query.encode()) == (None, expected)


def test_query_canonical_token_still_wins_and_look_alikes_go_too() -> None:
    query = f"{P}=T0K&a=1;Sandfort_Preview_Token=U&{P.upper()}=W&b=2"

    assert split_query_token(query.encode()) == ("T0K", b"a=1&b=2")


def test_query_canonical_value_keeps_its_semicolon_for_auth() -> None:
    token, kept = split_query_token(f"{P}=abc;x=1".encode())

    assert token == "abc;x=1"  # what authenticates is unchanged
    assert kept == b"x=1"


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("a=1&b=2;c=3", b"a=1&b=2;c=3"),
        ("x=a%3Bb;y", b"x=a%3Bb;y"),
        ("q=Sandfort_Preview_Token", b"q=Sandfort_Preview_Token"),
        (
            f"{KELVIN_ESCAPED}={V}&a=1",
            b"sandfort_preview_to%E2%84%AAen=lookAlikeValue_0123456789&a=1",
        ),
        (
            f"a=1;{KELVIN_ESCAPED}={V}",
            b"a=1;sandfort_preview_to%E2%84%AAen=lookAlikeValue_0123456789",
        ),
    ],
)
def test_query_without_a_look_alike_is_unchanged(query: str, expected: bytes) -> None:
    assert split_query_token(query.encode()) == (None, expected)


@pytest.mark.parametrize(
    ("query", "expected"),
    [("a=1&&b=2", b"a=1&b=2"), ("&a=1&", b"a=1"), ("&&", b""), (f"a=1&&{P.upper()}=x", b"a=1")],
)
def test_query_drops_empty_ampersand_parts_with_or_without_a_look_alike(
    query: str, expected: bytes
) -> None:
    assert split_query_token(query.encode()) == (None, expected)


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        pytest.param(f"{P}={V}", True, id="canonical"),
        pytest.param(f"a=1&Sandfort_Preview_Token={V}", True, id="title-case-alone"),
        pytest.param(f"a=1;{P}={V}", True, id="exact-name-after-a-semicolon-alone"),
        pytest.param(f"a=1;{KELVIN_ESCAPED}={V}", False, id="kelvin-sign"),
        pytest.param("a=1&b=2;c=3", False, id="clean"),
        pytest.param(f"q={P}", False, id="name-as-a-value"),
    ],
)
def test_has_query_token(query: str, expected: bool) -> None:
    assert has_query_token(query.encode()) is expected


# -- cookies --------------------------------------------------------------------------------


@pytest.mark.parametrize("cookie", COOKIE_VARIANTS)
def test_cookie_look_alikes_are_dropped_and_never_returned_as_the_token(cookie: str) -> None:
    assert split_cookie_token([f"theme=dark; {cookie}; a=1"]) == (None, "theme=dark; a=1")


def test_canonical_cookie_still_authenticates_beside_look_alikes() -> None:
    cookies = [f"{COOKIE_NAME} =evil; {COOKIE_NAME}=T0K", f"__host-{P}=evil2; theme=dark"]

    assert split_cookie_token(cookies) == ("T0K", "theme=dark")


def test_a_cookie_named_with_the_kelvin_sign_is_no_look_alike() -> None:
    cookie = f"__Host-{KELVIN_LITERAL}={V}"

    assert split_cookie_token([f"theme=dark; {cookie}"]) == (None, f"theme=dark; {cookie}")


# -- headers --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        pytest.param(f"/a?a=1;{P}={V}", "/a?a=1", id="after-a-semicolon"),
        pytest.param(f"/a?{P}={V};b=2", "/a?b=2", id="before-a-semicolon"),
        pytest.param(f"/a?x=1;{P.upper()}={V}&k=2", "/a?x=1&k=2", id="semicolon-upper"),
        pytest.param(f"/a?%53andfort_preview_token={V}", "/a", id="escaped-upper-letter"),
        pytest.param(f"/a?SANDFORT%5FPREVIEW%5FTOKEN={V}&k=1", "/a?k=1", id="escaped-upper"),
        pytest.param("text/html;q=0.9, */*;q=0.8", "text/html;q=0.9, */*;q=0.8", id="accept"),
    ],
)
def test_header_look_alikes_are_stripped(value: str, expected: str) -> None:
    assert strip_header_token(value) == expected


@pytest.mark.parametrize("name", [KELVIN_ESCAPED, KELVIN_LITERAL])
def test_a_header_name_with_the_kelvin_sign_is_no_look_alike(name: str) -> None:
    value = f"/p?{name}={V}&k=1"

    assert strip_header_token(value) == value


@pytest.mark.parametrize(
    "query",
    [
        pytest.param(f"Sandfort_Preview_Token={V}&a=1", id="title-case-only"),
        pytest.param(f"a=1;{P}={V}", id="exact-name-after-a-semicolon-only"),
    ],
)
def test_referer_with_a_single_look_alike_is_stripped(query: str) -> None:
    assert strip_referer_token(f"http://h.test/p?{query}#f") == "http://h.test/p?a=1#f"


# -- through the proxy ----------------------------------------------------------------------


async def _forward_with_edge_copies(
    world: World, upstream: httpx.AsyncClient, query: str
) -> tuple[str, dict[str, str], str]:
    """``(forwarded query, forwarded headers, token)`` for ``/p?keep=1&<query>``."""
    sandbox = await world.add(public=False)
    host = host_for(sandbox.id)
    token = await world.tokens.mint(world.org_id, sandbox.id, PORT)
    target = f"/p?keep=1&{query}"
    headers = {
        "cookie": f"{COOKIE_NAME}={token}",
        "x-url": f"https://{host}{target}",
        "x-pathname": target,
    }
    response = await call(world.proxy(upstream), "GET", host, target, headers=headers)
    assert response.status_code == 200, response.text
    echoed = response.json()
    assert token not in json.dumps(echoed)
    return echoed["query"], echoed["headers"], host


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        pytest.param(f"Sandfort_Preview_Token={V}", "keep=1", id="title-case"),
        pytest.param(f"SANDFORT_PREVIEW_TOKEN={V}", "keep=1", id="upper-case"),
        pytest.param(f"a=1;{P}={V}", "keep=1&a=1", id="after-a-semicolon"),
        pytest.param(f"%53andfort_preview_token={V}", "keep=1", id="percent-escaped-upper-letter"),
        pytest.param(f"a=1;SANDFORT%5FPREVIEW%5FTOKEN={V}", "keep=1&a=1", id="semicolon-upper"),
    ],
)
async def test_app_never_sees_a_query_look_alike_or_its_edge_copy(
    world: World, upstream: httpx.AsyncClient, query: str, expected: str
) -> None:
    forwarded, headers, host = await _forward_with_edge_copies(world, upstream, query)

    assert forwarded == expected
    assert headers["x-url"] == f"https://{host}/p?{forwarded}"  # same as the query
    assert headers["x-pathname"] == f"/p?{forwarded}"


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        pytest.param(f"a=1&SANDFORT_PREVIEW_TOKEN={V};b=2", "keep=1&a=1&b=2", id="middle"),
        pytest.param(f"a=1;;SANDFORT_PREVIEW_TOKEN={V}", "keep=1&a=1", id="after-empty"),
        pytest.param(f"SANDFORT_PREVIEW_TOKEN={V};;b=2", "keep=1&b=2", id="before-empty"),
    ],
)
async def test_semicolon_regrouping_may_differ_but_no_edge_copy_keeps_the_value(
    world: World, upstream: httpx.AsyncClient, query: str, expected: str
) -> None:
    forwarded, headers, _ = await _forward_with_edge_copies(world, upstream, query)

    assert forwarded == expected
    for name in ("x-url", "x-pathname"):
        assert V not in headers[name]
        assert "SANDFORT_PREVIEW_TOKEN" not in headers[name]
        assert all(piece in headers[name] for piece in expected.replace("&", " ").split())


@pytest.mark.parametrize(
    "query", ["a=1;;b=2", "x=;", "q=a;b;", "style=color:red;font-size:1px", "a=1&b=2;c=3"]
)
async def test_a_semicolon_query_without_a_look_alike_reaches_the_app_byte_for_byte(
    world: World, upstream: httpx.AsyncClient, query: str
) -> None:
    forwarded, headers, host = await _forward_with_edge_copies(world, upstream, query)

    assert forwarded == f"keep=1&{query}"
    assert headers["x-url"] == f"https://{host}/p?keep=1&{query}"
    assert headers["x-pathname"] == f"/p?keep=1&{query}"


async def test_a_kelvin_sign_name_reaches_the_app_unchanged_in_query_and_headers(
    world: World, upstream: httpx.AsyncClient
) -> None:
    query = f"{KELVIN_ESCAPED}={V}&k=1"

    forwarded, headers, host = await _forward_with_edge_copies(world, upstream, query)

    assert forwarded == f"keep=1&{query}"
    assert headers["x-url"] == f"https://{host}/p?{forwarded}"
    assert headers["x-pathname"] == f"/p?{forwarded}"


HEADER_NAME_LOOK_ALIKES = [
    "sandfort_preview_token",
    "SANDFORT_PREVIEW_TOKEN",
    "Sandfort-Preview_Token",
    "x-sandfort-preview-token",
    "X_Sandfort_Preview_Token",
    "x-forwarded-sandfort-preview-token",
]
HEADER_NAMES_KEPT = [
    "sandfort-preview-tokens",
    "xsandfort-preview-token",
    "sandfort-preview",
    "x-sandfort-preview-token-hint",
    "sandfort-preview-token-id",
]


@pytest.mark.parametrize("name", HEADER_NAME_LOOK_ALIKES + [TOKEN_HEADER, TOKEN_HEADER.upper()])
def test_a_token_header_look_alike_name_is_a_credential_header(name: str) -> None:
    assert is_credential_header(name.encode())


@pytest.mark.parametrize("name", HEADER_NAMES_KEPT)
def test_a_name_that_only_contains_the_token_header_name_is_not(name: str) -> None:
    assert not is_credential_header(name.encode())


async def test_app_never_sees_a_request_header_with_a_look_alike_name(
    world: World, upstream: httpx.AsyncClient
) -> None:
    sandbox = await world.add(public=False)
    token = await world.tokens.mint(world.org_id, sandbox.id, PORT)
    look_alikes = {name: token for name in HEADER_NAME_LOOK_ALIKES}
    kept = {name: "1" for name in HEADER_NAMES_KEPT}
    headers = {TOKEN_HEADER: token, **look_alikes, **kept}

    response = await call(world.proxy(upstream), "GET", host_for(sandbox.id), headers=headers)

    assert response.status_code == 200, response.text
    echoed = response.json()["headers"]
    assert token not in json.dumps(echoed)
    assert {name: echoed.get(name) for name in HEADER_NAMES_KEPT} == kept


async def test_a_valid_token_in_a_look_alike_header_name_does_not_authenticate(
    world: World, upstream: httpx.AsyncClient, echo: EchoApp
) -> None:
    sandbox = await world.add(public=False)
    token = await world.tokens.mint(world.org_id, sandbox.id, PORT)
    headers = {name: token for name in HEADER_NAME_LOOK_ALIKES}

    response = await call(world.proxy(upstream), "GET", host_for(sandbox.id), headers=headers)

    assert response.status_code == 401
    assert echo.calls == 0


@pytest.mark.parametrize("cookie", COOKIE_VARIANTS)
async def test_app_never_sees_a_cookie_look_alike(
    world: World, upstream: httpx.AsyncClient, cookie: str
) -> None:
    sandbox = await world.add(public=False)
    token = await world.tokens.mint(world.org_id, sandbox.id, PORT)
    headers = {"cookie": f"theme=dark; {cookie}; {COOKIE_NAME}={token}"}

    response = await call(world.proxy(upstream), "GET", host_for(sandbox.id), headers=headers)

    assert response.status_code == 200, response.text
    assert response.json()["headers"]["cookie"] == "theme=dark"


@pytest.mark.parametrize(
    "query", [*QUERY_VARIANTS, pytest.param(f"{KELVIN_ESCAPED}={V}", id="kelvin-sign")]
)
async def test_a_valid_token_in_a_query_look_alike_does_not_authenticate(
    world: World, upstream: httpx.AsyncClient, echo: EchoApp, query: str
) -> None:
    sandbox = await world.add(public=False)
    token = await world.tokens.mint(world.org_id, sandbox.id, PORT)
    path = "/p?" + query.replace(V, token)

    response = await call(world.proxy(upstream), "GET", host_for(sandbox.id), path)

    assert response.status_code == 401
    assert error_code(response) == "UNAUTHORIZED"
    assert echo.calls == 0


@pytest.mark.parametrize("cookie", COOKIE_VARIANTS)
async def test_a_valid_token_in_a_cookie_look_alike_does_not_authenticate(
    world: World, upstream: httpx.AsyncClient, echo: EchoApp, cookie: str
) -> None:
    sandbox = await world.add(public=False)
    token = await world.tokens.mint(world.org_id, sandbox.id, PORT)
    headers = {"cookie": cookie.replace(V, token)}

    response = await call(world.proxy(upstream), "GET", host_for(sandbox.id), headers=headers)

    assert response.status_code == 401
    assert echo.calls == 0

"""B50, the three round 106 residuals of the preview proxy.

1. An upstream ``Set-Cookie`` named like the proxy's token cookie (``__Host-`` + the parameter
   name) never reaches the client. The proxy's own cookie is the only one with that name.
2. A look-alike token inside a header survives when the header holds Go-escaped JSON (``&``
   written as ``\\u0026``) or a doubly encoded URL (``?`` as ``%253F``, ``&`` as ``%2526``).
3. The self-host guide names the edge line ``proxy_ignore_headers`` for ``X-Accel-*``.
"""

from pathlib import Path

import httpx
import pytest

from sandfort.proxy.hygiene import strip_header_token
from sandfort.proxy.responses import response_headers
from sandfort.proxy.tokens import COOKIE_NAME, TOKEN_PARAM, token_cookie

P = TOKEN_PARAM
V = "residualValue_0123456789-abc"
OPERATIONS = Path(__file__).resolve().parent.parent / "docs" / "operations.md"


def upstream(*headers: tuple[str, str]) -> httpx.Response:
    return httpx.Response(200, headers=list(headers))


def through(sent: bytes) -> list[bytes]:
    """The ``Set-Cookie`` values that reach the client for one upstream value (raw bytes)."""
    response = httpx.Response(200, headers=[(b"set-cookie", sent)])
    return set_cookies(response_headers(response, None))


def set_cookies(headers: list[tuple[bytes, bytes]]) -> list[bytes]:
    return [value for key, value in headers if key == b"set-cookie"]


# --- (2) the upstream token cookie name ---------------------------------------------------


def test_an_upstream_set_cookie_with_the_token_cookie_name_is_dropped() -> None:
    response = upstream(("set-cookie", f"{COOKIE_NAME}=; Path=/; Max-Age=0"), ("x-app", "1"))

    headers = response_headers(response, None)

    assert set_cookies(headers) == []
    assert (b"x-app", b"1") in headers


@pytest.mark.parametrize(
    "sent",
    [
        f"{COOKIE_NAME.upper()}=x",
        f"{COOKIE_NAME.lower()}=x; Path=/",
        f"  {COOKIE_NAME} = x",
        f"{COOKIE_NAME}",
        f"={COOKIE_NAME}=x",
        f" = {COOKIE_NAME.upper()}=x; Path=/",
        "=__Host-anything=x",
        f"{COOKIE_NAME}; Path=/",
        f"{COOKIE_NAME}; Path=/; Secure",
        f"  {COOKIE_NAME.upper()} ;Path=/",
    ],
    ids=[
        "upper",
        "lower",
        "padded",
        "no-value",
        "nameless",
        "nameless-padded",
        "nameless-host",
        "no-value-with-attributes",
        "no-value-with-two-attributes",
        "padded-no-value-with-attributes",
    ],
)
def test_the_token_cookie_name_is_dropped_in_any_ascii_case_and_padding(sent: str) -> None:
    assert set_cookies(response_headers(upstream(("set-cookie", sent)), None)) == []


def test_other_upstream_cookies_stay_with_their_domain_removed() -> None:
    response = upstream(
        ("set-cookie", f"{COOKIE_NAME}=x"),
        ("set-cookie", "sid=1; Domain=evil.example; Path=/"),
        ("set-cookie", f"{COOKIE_NAME}-other=2"),
        ("set-cookie", f"x{COOKIE_NAME}=3"),
    )

    headers = response_headers(response, None)

    assert set_cookies(headers) == [
        b"sid=1; Path=/",
        f"{COOKIE_NAME}-other=2".encode(),
        f"x{COOKIE_NAME}=3".encode(),
    ]


@pytest.mark.parametrize(
    "sent",
    [
        "=abc=x",
        "=plain",
        "=__Hostile=x",
        "=__Host=x",
        "= __Hostile=x; Path=/",
        "=__Hos-t=x",
        "=x__Host-a=1",
    ],
)
def test_a_nameless_cookie_that_is_not_the_token_cookie_is_kept(sent: str) -> None:
    kept = set_cookies(response_headers(upstream(("set-cookie", sent)), None))

    assert kept == [sent.encode()]


def test_a_nameless_cookie_value_with_the_host_prefix_is_dropped_in_any_ascii_case() -> None:
    sent = ["=__host-a=1", "=__HOST-a=1", "= __Host-a=1; Path=/"]

    for value in sent:
        assert set_cookies(response_headers(upstream(("set-cookie", value)), None)) == []


def test_a_cookie_name_with_a_kelvin_sign_in_place_of_k_is_kept() -> None:
    # U+212A (Kelvin sign) lower-cases to ASCII "k" in Unicode, not in the ASCII-only fold.
    lookalike = COOKIE_NAME.replace("k", "\u212a")
    assert lookalike != COOKIE_NAME
    sent = f"{lookalike}=x; Path=/".encode()

    assert through(sent) == [sent]


@pytest.mark.parametrize("prefix", ["__Host-", "__HOST-"])
def test_a_nameless_host_prefixed_value_with_a_non_ascii_tail_is_dropped(prefix: str) -> None:
    """The prefix is matched in ASCII case folding even when the rest is not ASCII."""
    sent = f"={prefix}a=\u00e9".encode("latin-1")

    assert through(sent) == []


def test_the_proxy_cookie_is_the_only_one_with_the_token_name() -> None:
    cookie = token_cookie(V)
    assert cookie is not None
    response = upstream(("set-cookie", f"{COOKIE_NAME}=planted; Path=/"))

    headers = response_headers(response, cookie)

    assert set_cookies(headers) == [cookie.encode("latin-1")]


# --- (3) Go-escaped JSON and doubly encoded URLs --------------------------------------------

AMP = "\\u0026"  # what Go's encoding/json writes for "&"
STRIPPED = [
    pytest.param(f'{{"u":"/p?k=1{AMP}{P}={V}"}}', '{"u":"/p?k=1"}', id="go-json-after-amp"),
    pytest.param(
        f'{{"u":"/p?k=1{AMP}{P}={V}{AMP}j=2"}}', '{"u":"/p?k=1\\u0026j=2"}', id="go-json-middle"
    ),
    pytest.param(
        f'{{"u":"/p?{P}={V}{AMP}j=2"}}', '{"u":"/p?j=2"}', id="go-json-first-after-question"
    ),
    pytest.param(
        f'{{"u":"/p?k=1{AMP}{P.upper()}={V}"}}', '{"u":"/p?k=1"}', id="go-json-upper-case-name"
    ),
    pytest.param(f"/p%253F{P}={V}", "/p", id="double-encoded-question-mark"),
    pytest.param(f"/p%253f{P}={V}%2526j%253D2", "/p%253fj%253D2", id="double-encoded-lower-hex"),
    pytest.param(f"/p%253Fk%253D1%2526{P}%253D{V}", "/p%253Fk%253D1", id="double-encoded-all"),
    pytest.param(f"/p%253Fk=1%2526{P}={V}%2526j=2", "/p%253Fk=1%2526j=2", id="double-amp-middle"),
    pytest.param(f"a%253B{P}={V}", "a", id="double-encoded-semicolon"),
    pytest.param(f"a%253B{P}={V}%253Bj=2", "a%253Bj=2", id="double-encoded-semicolon-then-more"),
    # A query start in front of the parameter stays and takes the place of the joiner after it.
    pytest.param(f"/p%253F{P}={V}%253Bj=2", "/p%253Fj=2", id="double-encoded-semicolon-joiner"),
    pytest.param(f"/p%253F{P}={V}%253bj=2", "/p%253Fj=2", id="double-encoded-lower-hex-joiner"),
    pytest.param(f"/p%253F{P.replace('_', '%255F')}={V}", "/p", id="double-encoded-underscore"),
    pytest.param(f"/p%253F{P.replace('s', '%2573')}%253D{V}", "/p", id="double-encoded-letter"),
]


@pytest.mark.parametrize(("value", "expected"), STRIPPED)
def test_a_look_alike_behind_go_json_or_a_double_encoding_is_stripped(
    value: str, expected: str
) -> None:
    assert strip_header_token(value) == expected
    assert V not in strip_header_token(value)


@pytest.mark.parametrize(
    "value",
    [
        f"{AMP}k=1",
        "/p%253Fk=1",
        "/p%2526j=2",
        "a=b\\u0026c=d",
        f"x{P}x=1{AMP}k=1",
        f"%253F{P}x=1",
    ],
)
def test_values_without_a_look_alike_stay_byte_exact(value: str) -> None:
    assert strip_header_token(value) == value


def test_a_json_amp_ends_the_value_of_a_literal_parameter() -> None:
    value = f'{{"u":"/p?{P}={V}{AMP}keep=1"}}'

    assert strip_header_token(value) == '{"u":"/p?keep=1"}'


# --- (1) the self-host guide ---------------------------------------------------------------


def test_the_operations_guide_names_the_edge_line_for_x_accel_headers() -> None:
    text = OPERATIONS.read_text()

    assert "proxy_ignore_headers" in text
    assert "proxy_ignore_headers X-Accel-Redirect" in text

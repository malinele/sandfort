"""Fix D: an access log line never shows the value of a look-alike preview token.

``redact_query_token`` (behind the uvicorn log filter) redacts every parameter that
``split_query_token`` strips: the token name in any ASCII letter case, literal or percent
escaped, after an ``&`` or a ``;``. A name that only folds to it through a non-ASCII character
is not stripped, does not authenticate, and is not redacted either.
"""

import logging

import pytest
from uvicorn.protocols.utils import get_path_with_query_string

from sandfort.proxy.hygiene import REDACTED, TokenRedactingFilter, redact_query_token
from sandfort.proxy.tokens import TOKEN_PARAM

P = TOKEN_PARAM
V = "lookAlikeValue_0123456789"
KELVIN_ESCAPED = "sandfort_preview_to%E2%84%AAen"  # U+212A KELVIN SIGN
HTTP_FORMAT = '%s - "%s %s HTTP/%s" %d'


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        pytest.param(
            f"Sandfort_Preview_Token={V}&a=1", f"Sandfort_Preview_Token={REDACTED}&a=1", id="title"
        ),
        pytest.param(f"a=1;{P}={V}", f"a=1;{P}={REDACTED}", id="after-a-semicolon"),
        pytest.param(
            f"{P.upper()}={V};b=2", f"{P.upper()}={REDACTED};b=2", id="upper-before-a-semicolon"
        ),
        pytest.param(
            f"%53andfort_preview_token={V}",
            f"%53andfort_preview_token={REDACTED}",
            id="escaped-upper-letter",
        ),
        pytest.param(
            f"a=1&SANDFORT%5FPREVIEW%5FTOKEN={V}",
            f"a=1&SANDFORT%5FPREVIEW%5FTOKEN={REDACTED}",
            id="escaped-upper",
        ),
        pytest.param(f"a=1;;{P}={V}&b=2", f"a=1;;{P}={REDACTED}&b=2", id="empty-piece-kept"),
    ],
)
def test_look_alike_values_are_redacted_and_the_rest_is_kept(query: str, expected: str) -> None:
    assert redact_query_token(query) == expected


@pytest.mark.parametrize(
    "query", ["a=1&b=2;c=3", f"q={P}", f"{KELVIN_ESCAPED}={V}&a=1", "a=1;;b", ""]
)
def test_a_query_without_a_look_alike_is_left_byte_exact(query: str) -> None:
    assert redact_query_token(query) == query


def test_the_connect_token_is_still_redacted_after_a_semicolon() -> None:
    assert redact_query_token("a=1;token=SECRET1") == f"a=1;token={REDACTED}"


@pytest.mark.parametrize(
    "query",
    [
        f"keep=1&Sandfort_Preview_Token={V}",
        f"keep=1;{P}={V}",
        f"keep=1&SANDFORT%5FPREVIEW%5FTOKEN={V}",
    ],
)
def test_an_access_line_with_a_look_alike_is_logged_redacted(query: str) -> None:
    path = get_path_with_query_string(
        {"path": "/p", "raw_path": b"/p", "query_string": query.encode()}
    )
    args = ("10.0.0.1:5", "GET", path, "1.1", 200)
    line = logging.LogRecord("uvicorn.access", logging.INFO, __file__, 1, HTTP_FORMAT, args, None)

    assert TokenRedactingFilter().filter(line) is True

    message = line.getMessage()
    assert V not in message
    assert REDACTED in message
    assert "keep=1" in message

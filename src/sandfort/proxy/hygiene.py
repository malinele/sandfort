"""Preview token hygiene: keep the ``TOKEN_PARAM`` value out of logs, Referer and caches.

The proxy strips the token from the forwarded query, but the first request still carries it in
its URL. ``TokenRedactingFilter`` rewrites uvicorn's access and websocket log lines so the value
reads ``REDACTED``. ``strip_referer_token`` cuts the parameter from one URL, such as a
``Referer``, and ``strip_header_token`` does the same for any header value, wherever the
parameter sits in it. The proxy runs only the latter, on every forwarded request header
(a ``Referer`` included), so an edge's ``X-Url``, ``X-Pathname`` or a header holding a bare
query string (nginx ``$args``) cannot carry the token to the app. ``CREDENTIAL_HEADERS`` (the
``TOKEN_HEADER`` a script sends) are read by the proxy and never forwarded at all, and neither
is a look-alike name (``is_credential_header``). ``PROXY_RESPONSE_HEADERS`` go on
every response the proxy builds itself, and
``with_token_response_headers`` puts ``TOKEN_RESPONSE_HEADERS`` on the response to a
token-bearing URL. That one says ``strict-origin``, not ``no-referrer``: under ``no-referrer``
a browser sends ``Origin: null`` on a form POST, and the cookie check refuses that.
"""

import logging
import re
from typing import Final
from urllib.parse import unquote_plus

from sandfort.proxy.tokens import (
    TOKEN_HEADER,
    TOKEN_PARAM,
    ascii_lower,
    has_query_token,
    split_query_token,
)

REDACTED: Final = "REDACTED"
CREDENTIAL_HEADERS: Final = frozenset({TOKEN_HEADER})  # lower case request header names
_CREDENTIAL_SUFFIX: Final = ("-" + TOKEN_HEADER).encode()  # X-Sandfort-Preview-Token and kin
# uvicorn logs HTTP requests on uvicorn.access and websocket handshakes on uvicorn.error.
REDACTED_LOGGERS: Final = ("uvicorn.access", "uvicorn.error")
# The single use pty connect token of GET /terminal and of the API's pty websocket
# (terminal.REQUIRED_PARAMS). The filter redacts it in log lines only, never in a request.
CONNECT_TOKEN_PARAM: Final = "token"
_SECRET_PARAMS: Final = frozenset({TOKEN_PARAM, CONNECT_TOKEN_PARAM})
NO_REFERRER: Final = (b"referrer-policy", b"no-referrer")
STRICT_ORIGIN: Final = (b"referrer-policy", b"strict-origin")
NO_STORE: Final = (b"cache-control", b"no-store")
PROXY_RESPONSE_HEADERS: Final = (NO_REFERRER, NO_STORE)
TOKEN_RESPONSE_HEADERS: Final = (STRICT_ORIGIN, NO_STORE)
_REPLACED_ON_TOKEN: Final = frozenset({NO_REFERRER[0], NO_STORE[0]})
_QUERY: Final = re.compile(r"\?([^\s\"]*)")
_LOG_PIECE: Final = re.compile(r"([&;])")  # a capturing split keeps each separator


def _char_forms(char: str) -> str:
    """``char`` literally or as the percent escape of its lower or upper case letter, also
    when that escape is percent encoded again (``%255F`` for ``_``)."""
    escapes = sorted({f"%{ord(form):02x}" for form in (char, char.upper())})
    encoded_again = [f"%25{escape[1:]}" for escape in escapes]
    return "(?:" + "|".join([re.escape(char), *escapes, *encoded_again]) + ")"


# Like split_query_token, a header strips every name that decodes to TOKEN_PARAM in any ASCII
# letter case (IGNORECASE also covers either hex case). That strips more than auth accepts,
# which is safe. ASCII keeps IGNORECASE from folding a non-ASCII letter, such as the Kelvin
# sign, to an ASCII one, which the query side does not do either. A parameter starts where no
# name character (_NAME_CHAR) comes right before it, so at the start of the value and after
# ? & ; , whitespace, a quote, a brace, a bracket, a parenthesis or |, and it starts after a
# percent encoded ?, & or ; (%3F %26 %3B, or %253F %2526 %253B or the six characters of a Go
# JSON ``&``). The name is followed by = or %3D (or %253D). Its value stops at
# & ; # whitespace , " and ', and also at %26 and %3B when the parameter was reached through an
# encoded separator, the way a percent encoded URL separates its parameters.
_NAME_CHAR: Final = r"A-Za-z0-9_.~%-"
_HEADER_TOKEN_NAME: Final = "".join(_char_forms(char) for char in TOKEN_PARAM)
# B50: a Go ``encoding/json`` string writes ``&`` as the six characters ``\u0026``, and a URL that
# was percent encoded twice writes ``?``, ``&``, ``;`` and ``=`` as %253F, %2526, %253B and
# %253D, and its name characters may be encoded twice too (%255F). Both count as separators
# like the single encoded ones, and a value stops at either kind of encoded ``&``.
_JSON_AMP: Final = r"\\u0026"
_VALUE_CHAR: Final = rf"(?:(?!{_JSON_AMP})[^&;#\s,\"'])"
_HEADER_TOKEN: Final[re.Pattern[str]] = re.compile(
    rf"(?:(?P<enc>%3f|%26|%3b|%253f|%2526|%253b|{_JSON_AMP})"
    rf"|(?P<sep>[?&;,\s]?)(?<![{_NAME_CHAR}]))"
    + _HEADER_TOKEN_NAME
    + rf"(?:=|%3d|%253d)(?(enc)(?:(?!%26|%3b|%2526|%253b){_VALUE_CHAR})*|{_VALUE_CHAR}*)",
    re.IGNORECASE | re.ASCII,
)
_ENCODED_EQUALS: Final = ("%3d", "%253d")
# A separator that keeps its place when the parameter after it goes: the start of the value
# (or any other place with no separator, such as after a quote) and a literal or encoded ``?``.
# The joiner that followed the parameter goes instead: a literal ``&`` or ``;``, or an encoded
# one, which only a parameter reached through an encoded separator leaves in front.
_QUERY_STARTS: Final = frozenset({"", "?", "%3f", "%253f"})
_JOINER: Final = re.compile(rf"[&;]|%26|%3b|%2526|%253b|{_JSON_AMP}", re.IGNORECASE)

type Headers = list[tuple[bytes, bytes]]


def _redact_piece(piece: str) -> str:
    name = piece.partition("=")[0]
    secret = ascii_lower(unquote_plus(name)) in _SECRET_PARAMS
    return f"{name}={REDACTED}" if secret else piece


def redact_query_token(query: str) -> str:
    """``query`` with each secret parameter's value replaced by ``REDACTED``, the rest as is.

    A secret parameter is one whose decoded name is in ``_SECRET_PARAMS`` in any ASCII letter
    case, after an ``&`` or a ``;``. That covers every look-alike ``split_query_token`` strips,
    so a log line never shows a look-alike's value. Separators and other pieces stay as they
    are.
    """
    return "".join(_redact_piece(piece) for piece in _LOG_PIECE.split(query))


def redact_path(value: str) -> str:
    """A log argument with everything after its first ``?`` passed through the redaction."""
    head, mark, query = value.partition("?")
    return f"{head}{mark}{redact_query_token(query)}" if mark else value


def _redact_arg(arg: object) -> object:
    return redact_path(arg) if isinstance(arg, str) else arg


def _redact_match(found: re.Match[str]) -> str:
    return "?" + redact_query_token(found[1])


def strip_referer_token(referer: str) -> str:
    """A ``Referer`` value without ``TOKEN_PARAM``. A ``?`` left with nothing is dropped."""
    head, mark, rest = referer.partition("?")
    if not mark:
        return referer
    query, hash_mark, fragment = rest.partition("#")
    raw = query.encode("latin-1")
    if not has_query_token(raw):
        return referer  # no token and no look-alike: the value goes on byte exact
    _, kept = split_query_token(raw)
    tail = "?" + kept.decode("latin-1") if kept else ""
    return f"{head}{tail}{hash_mark}{fragment}"


def _drop_one(value: str) -> str | None:
    """``value`` without its first token parameter, or ``None`` when it has none.

    A query start (``_QUERY_STARTS``) that would be left in front of another parameter stays,
    taking the place of the joiner after the parameter, and a ``?`` left with nothing after it
    goes, so the URL stays well formed. Any other separator goes with the parameter.
    """
    found = _HEADER_TOKEN.search(value)
    if found is None:
        return None
    head, rest = value[: found.start()], value[found.end() :]
    sep = found["enc"] or found["sep"]
    joiner = _JOINER.match(rest)
    if sep.lower() in _QUERY_STARTS and joiner is not None:
        return head + sep + rest[joiner.end() :]
    return head + rest


def strip_header_token(value: str) -> str:
    """The header value without any ``TOKEN_PARAM`` parameter, byte exact when it has none.

    Removes every parameter named ``TOKEN_PARAM`` in any ASCII letter case, literal or
    percent encoded, with ``=`` or ``%3D`` after the name, wherever no name character comes
    right before it (the start of the value, any ``?``, ``&``, ``;``, ``,``, whitespace, quote,
    brace, bracket, parenthesis or ``|``, including after a ``#``), or after a percent encoded
    ``?``, ``&`` or ``;`` (also encoded twice, or ``&`` written as a Go JSON escape). So an edge's
    ``X-Url``, a bare ``$args`` copy, a percent encoded URL
    or a JSON value loses every look-alike name the forwarded query loses, with its value up to
    the first stop character (a token-shaped value has none). An encoded ``&`` or ``;`` stops
    the value only of a parameter reached through an encoded separator. Elsewhere it is no
    stop, so it can go too, which is safe. What is left can differ: only the matched separator,
    name and value go here, while the query side also regroups ``;`` pieces and drops empty
    ones. Every pass shortens the value, so the loop ends, and a header value is a few KiB at
    most.
    """
    if "=" not in value and not any(form in value.lower() for form in _ENCODED_EQUALS):
        return value
    while (stripped := _drop_one(value)) is not None:
        value = stripped
    return value


def is_credential_header(name: bytes) -> bool:
    """Whether a request header ``name`` carries the token or looks like it may, never forwarded.

    That is ``TOKEN_HEADER`` itself, after ASCII lower casing and ``_`` read as ``-`` (servers
    such as CGI turn one into the other), and any name that ends in ``-`` plus it.
    """
    folded = name.lower().replace(b"_", b"-")  # bytes.lower folds ASCII letters only
    return folded.decode("latin-1") in CREDENTIAL_HEADERS or folded.endswith(_CREDENTIAL_SUFFIX)


def with_token_response_headers(headers: Headers) -> Headers:
    """``headers`` with ``Referrer-Policy`` and ``Cache-Control`` set to the token pair."""
    kept = [(key, value) for key, value in headers if key.lower() not in _REPLACED_ON_TOKEN]
    return [*kept, *TOKEN_RESPONSE_HEADERS]


class TokenRedactingFilter(logging.Filter):
    """Redacts secret query values in a record and keeps the shape of its args.

    uvicorn's ``AccessFormatter`` unpacks exactly five args, so each ``str`` arg is redacted
    in place and ``msg`` stays the format string. Only a record without args gets its ``msg``
    rewritten. A dict arg is left alone. The filter never drops a record and never formats one.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and args:
            record.args = tuple(_redact_arg(arg) for arg in args)
        elif not args and isinstance(record.msg, str):
            record.msg = _QUERY.sub(_redact_match, record.msg)
        return True


def install_log_redaction() -> None:
    """Add one ``TokenRedactingFilter`` to each of ``REDACTED_LOGGERS``, at most once."""
    for name in REDACTED_LOGGERS:
        target = logging.getLogger(name)
        if not any(isinstance(found, TokenRedactingFilter) for found in target.filters):
            target.addFilter(TokenRedactingFilter())

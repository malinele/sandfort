"""Request paths the preview proxy refuses, and the upstream URL it builds from a safe one.

Every check runs before any upstream connection and answers 400 ``VALIDATION_ERROR``.

* The target must be a path: ``raw_path`` and ``path`` start with ``/`` and the raw path holds
  no ``?`` or ``#``. h11 accepts a target such as ``@evil.example/x``, ``0/x`` or ``*``, and
  pasted after ``host:port`` it would change the host or port the proxy connects to.
* No ``.`` or ``..`` segment, percent-decoded, split on ``/`` and ``\\`` and with ``;params``
  dropped: httpx removes them while it builds the URL and an app server may resolve encoded
  ones, so ``/__sandfort/./preview`` would reach the app as ``HANDOFF_PATH`` with the token in
  its body. Browsers remove dot segments, encoded ones too, before a request is sent, but not
  ``..;``, which Tomcat or Spring style routers resolve as ``..``.
* No path whose first segment is ``__sandfort``, compared case-insensitively after empty
  segments are collapsed and ``;params`` dropped. ``HANDOFF_PATH`` is answered by the proxy
  before this check, so ``//__sandfort/preview``, ``/__sandfort/preview/`` or
  ``/__SANDFORT/preview`` never reach an app router that would treat them as that path.

The checks read the server's decoded ``path`` and the forwarded ``raw_path``, decoded here, so
a server whose two values disagree cannot slip either one past them. ``upstream_url`` builds
the URL from its parts, so the path can never become the authority, and then checks that the
URL text names the sandbox endpoint and that its path is not reserved.
"""

import re
from typing import Final
from urllib.parse import unquote, urlsplit

import httpx
from starlette.types import Scope

from sandfort.proxy.answers import _Rejected

CODE: Final = "VALIDATION_ERROR"
RESERVED_SEGMENT: Final = "__sandfort"
DOT_SEGMENTS: Final = frozenset({".", ".."})
SEPARATORS: Final = re.compile(r"[/\\]")  # a backslash is a separator for some app servers
NOT_IN_RAW_PATH: Final = (b"?", b"#")
DEFAULT_PORT: Final = 80  # of both schemes the proxy dials, http and ws
TARGET_MESSAGE: Final = "a preview request target must be a path that starts with '/'"
DOT_SEGMENT_MESSAGE: Final = "a preview path may not have a '.' or '..' segment"
RESERVED_MESSAGE: Final = "paths under /__sandfort/ are reserved for the preview proxy"
URL_MESSAGE: Final = "the preview path does not make a valid upstream URL"


def _raw_path(scope: Scope) -> bytes:
    raw: bytes | None = scope.get("raw_path")
    return str(scope.get("path") or "").encode() if raw is None else raw


def decoded_paths(scope: Scope) -> tuple[str, str]:
    """The server's percent-decoded path and the forwarded raw path decoded here."""
    return str(scope.get("path") or ""), unquote(_raw_path(scope).decode("latin-1"))


def is_reserved(path: str) -> bool:
    """Whether the first non-empty segment, without ``;params`` and in any case, is reserved."""
    segments = (part.partition(";")[0] for part in SEPARATORS.split(path))
    first = next((segment for segment in segments if segment), "")
    return first.lower() == RESERVED_SEGMENT


def _has_dot_segment(path: str) -> bool:
    """Whether a segment, without ``;params`` (a Tomcat-style ``..;``), is ``.`` or ``..``."""
    return any(part.partition(";")[0] in DOT_SEGMENTS for part in SEPARATORS.split(path))


def refuse_unsafe_path(scope: Scope) -> None:
    """Raise the 400 ``_Rejected`` for a target that is not a safe path to forward."""
    raw, path = _raw_path(scope), str(scope.get("path") or "")
    if not (raw.startswith(b"/") and path.startswith("/")):
        raise _Rejected(400, CODE, TARGET_MESSAGE)
    if any(mark in raw for mark in NOT_IN_RAW_PATH):
        raise _Rejected(400, CODE, TARGET_MESSAGE)
    decoded = decoded_paths(scope)
    if any(_has_dot_segment(each) for each in decoded):
        raise _Rejected(400, CODE, DOT_SEGMENT_MESSAGE)
    if any(is_reserved(each) for each in decoded):
        raise _Rejected(400, CODE, RESERVED_MESSAGE)


def same_authority(url: str, host: str, port: int) -> bool:
    """Whether httpx and ``urlsplit`` (the websockets client's parser) both read the endpoint.

    The default port is 80 for both schemes the proxy dials, http and ws.
    """
    wanted = (httpx.URL(scheme="http", host=host).host, port)
    parsed, split = httpx.URL(url), urlsplit(url)
    read = {
        (parsed.host, parsed.port or DEFAULT_PORT),
        (split.hostname, split.port or DEFAULT_PORT),
    }
    return read == {wanted}


def upstream_url(scheme: str, host: str, port: int, scope: Scope, query: bytes) -> str:
    """The URL of the sandbox endpoint for this request, built from its parts.

    A path httpx cannot carry (a control byte, say) answers 400 instead of a 500. As a second
    line, the built URL must name the endpoint and its normalised path must not be reserved.
    """
    target = _raw_path(scope) + (b"?" + query if query else b"")
    try:
        url = httpx.URL(scheme=scheme, host=host, port=port, raw_path=target)
    except (httpx.InvalidURL, UnicodeError) as exc:
        raise _Rejected(400, CODE, URL_MESSAGE) from exc
    text = str(url)
    if not same_authority(text, host, port) or is_reserved(url.path):
        raise _Rejected(400, CODE, URL_MESSAGE)
    return text

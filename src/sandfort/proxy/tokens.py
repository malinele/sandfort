"""Preview tokens: multi-use, time-limited grants bound to an org, sandbox and port.

Unlike connect tokens (single use), a preview token is validated but never consumed:
it stays valid until it expires. ``InMemoryPreviewTokenStore`` is the single-process
implementation and keeps only a SHA-256 digest of each token. The proxy reads a token from
the ``TOKEN_HEADER`` request header, the ``TOKEN_PARAM`` query parameter or the
``COOKIE_NAME`` cookie, in that order of precedence, and from the form body of a ``POST`` to
``HANDOFF_PATH``. The ``split_*`` helpers take it out of what is forwarded to the sandbox.
"""

import hashlib
import re
import secrets
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Protocol
from urllib.parse import unquote_plus

from sandfort.clock import Clock, SystemClock
from sandfort.errors import Unauthorized
from sandfort.proxy.origins import same_origin
from sandfort.proxy.routing import MAX_PORT, MIN_PORT

DEFAULT_TTL = timedelta(hours=1)
TOKEN_BYTES = 32
TOKEN_PARAM = "sandfort_preview_token"  # query parameter name
TOKEN_HEADER = "sandfort-preview-token"  # request header name, lower case, never forwarded
HANDOFF_PATH = "/__sandfort/preview"  # reserved on preview hosts, answered by the proxy (B27)
# __Host- makes browsers accept the cookie only with Secure, Path=/ and no Domain, so a sibling
# host on the parent domain cannot overwrite it; an unprefixed cookie of that name is ignored.
COOKIE_NAME = f"__Host-{TOKEN_PARAM}"
_HOST_PREFIX = "__host-"
# Cookie names (trimmed, ASCII lower case) that are dropped before forwarding. Only COOKIE_NAME,
# named exactly, authenticates.
_COOKIE_LOOK_ALIKES = frozenset({COOKIE_NAME.lower(), TOKEN_PARAM})
_QUERY_PIECE_SEPARATOR = re.compile(rb"[&;]")  # for stripping only, auth splits on & alone
MAX_TOKEN_LENGTH = 128
_TOKEN_SHAPE = re.compile(rf"[A-Za-z0-9_-]{{1,{MAX_TOKEN_LENGTH}}}")
_SAME_SITE_VALUES = frozenset({"same-origin", "none"})


@dataclass(frozen=True, slots=True)
class PreviewGrant:
    org_id: str
    sandbox_id: str
    port: int
    expires_at: datetime


class PreviewTokenInvalid(Unauthorized):
    """The token is missing, unknown, expired or bound to another sandbox or port."""


class PreviewTokenStore(Protocol):
    async def mint(
        self, org_id: str, sandbox_id: str, port: int, ttl: timedelta = DEFAULT_TTL
    ) -> str:
        """Create an opaque token bound to the grant, valid for ``ttl``."""
        ...

    async def redeem(self, token: str) -> PreviewGrant:
        """Validate without consuming; raise ``PreviewTokenInvalid`` if unknown or expired."""
        ...


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class InMemoryPreviewTokenStore:
    def __init__(self, clock: Clock | None = None) -> None:
        self._clock: Clock = clock or SystemClock()
        self._entries: dict[str, PreviewGrant] = {}

    async def mint(
        self, org_id: str, sandbox_id: str, port: int, ttl: timedelta = DEFAULT_TTL
    ) -> str:
        if not MIN_PORT <= port <= MAX_PORT:
            raise ValueError(f"preview port must be {MIN_PORT}..{MAX_PORT}: {port}")
        if ttl <= timedelta(0):
            raise ValueError("preview token ttl must be positive")
        token = secrets.token_urlsafe(TOKEN_BYTES)
        expires_at = self._clock.now() + ttl
        grant = PreviewGrant(org_id=org_id, sandbox_id=sandbox_id, port=port, expires_at=expires_at)
        self._entries[_digest(token)] = grant
        return token

    async def redeem(self, token: str) -> PreviewGrant:
        key = _digest(token)
        grant = self._entries.get(key)
        if grant is None:
            raise PreviewTokenInvalid("preview token is invalid")
        if self._clock.now() >= grant.expires_at:
            del self._entries[key]
            raise PreviewTokenInvalid("preview token has expired")
        return grant


_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def ascii_lower(name: str) -> str:
    """``name`` with only its ASCII letters lower cased.

    ``str.lower`` folds some non-ASCII letters to ASCII ones (the Kelvin sign to ``k``), which
    the header side, an edge or an app would not do. This fold never makes a non-ASCII name
    equal an ASCII one, and it still folds the ASCII letters of a name that also holds
    non-ASCII ones (a `__HOST-` prefix before a non-ASCII tail).
    """
    return name.translate(_ASCII_LOWER)


def is_token_look_alike(name: str) -> bool:
    """Whether the decoded parameter ``name`` is ``TOKEN_PARAM`` in some ASCII letter case."""
    return ascii_lower(name) == TOKEN_PARAM


def _query_name(part: bytes) -> str:
    return unquote_plus(part.partition(b"=")[0].decode("latin-1"))


def has_query_token(query: bytes) -> bool:
    """Whether ``split_query_token`` would strip anything: the token or a look-alike of it."""
    pieces = _QUERY_PIECE_SEPARATOR.split(query)
    return any(is_token_look_alike(_query_name(piece)) for piece in pieces)


def _strip_query_part(part: bytes) -> bytes:
    """One ``&`` part without its look-alike token pieces, byte exact when it has none.

    A ``;`` separates pieces here, for stripping only. Pieces left empty go with the token.
    """
    pieces = part.split(b";")
    kept = [piece for piece in pieces if not is_token_look_alike(_query_name(piece))]
    if len(kept) == len(pieces):
        return part
    return b";".join(piece for piece in kept if piece)


def split_query_token(query: bytes) -> tuple[str | None, bytes]:
    """``(preview token, raw query string without it)``. Other parameters stay byte-exact.

    Only an ``&`` separated parameter whose decoded name is exactly ``TOKEN_PARAM`` gives the
    token. The forwarded query loses more: every parameter whose decoded name matches it in any
    ASCII letter case, after an ``&`` or a ``;``. None of those look-alikes authenticates.
    """
    token: str | None = None
    kept: list[bytes] = []
    for part in query.split(b"&"):
        if _query_name(part) == TOKEN_PARAM:
            token = unquote_plus(part.partition(b"=")[2].decode("latin-1"))
        if stripped := _strip_query_part(part):
            kept.append(stripped)
    return token, b"&".join(kept)


def _look_alike_cookie(name: str) -> bool:
    return ascii_lower(name.strip()) in _COOKIE_LOOK_ALIKES


def split_cookie_token(cookie_headers: Iterable[str]) -> tuple[str | None, str | None]:
    """``(preview token cookie, the other cookies as one Cookie header or None)``.

    Only the ``__Host-`` prefixed cookie, named exactly, counts as a token. A cookie whose
    trimmed name matches it or the plain ``TOKEN_PARAM`` in any ASCII letter case could have
    been set by a sibling host or a crafted request: it is ignored and, like the real one,
    never forwarded to the sandbox.
    """
    token: str | None = None
    kept: list[str] = []
    for header in cookie_headers:
        for item in (piece.strip() for piece in header.split(";")):
            name, _, value = item.partition("=")
            if name == COOKIE_NAME:
                token = value
            elif item and not _look_alike_cookie(name):
                kept.append(item)
    return token, "; ".join(kept) or None


def token_cookie(token: str, *, secure: bool = True) -> str | None:
    """``Set-Cookie`` value that keeps a query token for later requests.

    The cookie is ``__Host-`` prefixed: ``Path=/``, no ``Domain`` and always ``Secure``, since
    browsers drop the prefix otherwise. ``secure`` is accepted for callers that derive it from
    the ASGI scheme, which is wrong behind a TLS-terminating proxy; it cannot turn Secure off.
    ``None`` unless the token is url-safe base64 of at most ``MAX_TOKEN_LENGTH`` characters,
    so a crafted token can never inject cookie attributes.
    """
    if not _TOKEN_SHAPE.fullmatch(token):
        return None
    del secure
    return f"{COOKIE_NAME}={token}; Path=/; Secure; HttpOnly; SameSite=Lax"


def is_token_set_cookie(set_cookie: bytes) -> bool:
    """Whether an upstream ``Set-Cookie`` value names the token cookie (``COOKIE_NAME``).

    The name is compared trimmed and in ASCII letter case folded, like the cookie side of
    ``split_cookie_token``. A nameless cookie (``=__Host-...=x``) whose value starts with the
    ``__Host-`` prefix counts too, because a browser that stores it sends the value back as a
    cookie of that name. The proxy's own cookie is the only one that may carry that name, so an
    app's ``Set-Cookie`` header cannot plant or clear a viewer's preview token.
    """
    name, _, value = set_cookie.partition(b";")[0].decode("latin-1").partition("=")
    name, value = ascii_lower(name.strip()), ascii_lower(value.strip())
    if not name:
        return value.startswith(_HOST_PREFIX)
    return name == COOKIE_NAME.lower()


def strip_cookie_domain(set_cookie: bytes) -> bytes:
    """An upstream ``Set-Cookie`` value without its ``Domain`` attribute; the rest is kept."""
    parts = set_cookie.split(b";")
    kept = [p for i, p in enumerate(parts) if i == 0 or _attribute_name(p) != b"domain"]
    return b";".join(kept)


def _attribute_name(part: bytes) -> bytes:
    return part.partition(b"=")[0].strip().lower()


def fetch_metadata_consistent(headers: Iterable[tuple[bytes, bytes]], *, scheme: str) -> bool:
    """Whether ``Origin`` and ``Sec-Fetch-Site`` fit a same-origin or direct request.

    Every ``Sec-Fetch-Site`` value must be ``same-origin`` or ``none``. ``Origin`` may be absent,
    or else sent exactly once as the serialized origin ``scheme://<Host>`` (``origins``), where
    ``scheme`` is the one the preview is served on and ``Host`` is the first one, as routed.
    A request with neither header passes.
    """
    values: dict[bytes, list[str]] = {}
    for key, value in headers:
        values.setdefault(key.lower(), []).append(value.decode("latin-1").strip())
    sites = values.get(b"sec-fetch-site", [])
    if any(site.lower() not in _SAME_SITE_VALUES for site in sites):
        return False
    origins = values.get(b"origin", [])
    if not origins:
        return True
    host = values.get(b"host", [""])[0]
    return len(origins) == 1 and same_origin(origins[0], host, scheme)


async def authorize_preview(
    store: PreviewTokenStore,
    *,
    sandbox_id: str,
    port: int,
    public: bool,
    token: str | None,
) -> PreviewGrant | None:
    """Decide access to ``port`` of ``sandbox_id``.

    Public sandboxes bypass tokens and return ``None`` (any token is ignored). Private
    sandboxes need a token bound to exactly this sandbox and port; otherwise
    ``PreviewTokenInvalid`` is raised.
    """
    if public:
        return None
    if not token:
        raise PreviewTokenInvalid("preview token is required")
    grant = await store.redeem(token)
    if grant.sandbox_id != sandbox_id or grant.port != port:
        raise PreviewTokenInvalid("preview token is not valid for this sandbox and port")
    return grant

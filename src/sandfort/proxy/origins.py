"""The Origin check of cookie-authenticated preview requests and of the handoff POST.

An ``Origin`` is accepted only as a serialized origin, ``scheme://host[:port]`` with no
userinfo, path, query or fragment, whose scheme is the one the preview is served on and whose
host and port equal the request ``Host``. Hosts compare case-insensitively and the scheme's
default port counts the same as no port. A port is decimal in 1..65535 with no leading zero,
the form a browser serializes, on both the ``Origin`` and the ``Host`` side.

``warn_https_origin_on_http`` logs one warning per process when a request was refused only
because the preview is served on ``http`` while the browser sent the same origin on ``https``,
the sign of a TLS edge in front of a proxy without ``SANDFORT_PUBLIC_PREVIEW_URL``.
"""

import logging
from typing import Final

logger = logging.getLogger(__name__)

MAX_TCP_PORT: Final = 65535
DEFAULT_PORTS: Final = {"http": 80, "https": 443}
_TLS_SCOPE_SCHEMES: Final = frozenset({"https", "wss"})
_NOT_IN_AUTHORITY: Final = frozenset("/?#@\\[]")  # a path, query, fragment, userinfo or IPv6


def served_scheme(public_preview_url: str, scope_scheme: str | None) -> str:
    """``http`` or ``https``: the scheme a browser sees the preview on.

    ``public_preview_url`` (validated as an http or https origin at load time) wins, since a
    TLS-terminating edge in front of the proxy makes the ASGI scheme ``http``. Without it the
    request scheme decides, a websocket's ``ws`` or ``wss`` counting as its page's scheme.
    """
    if public_preview_url:
        return public_preview_url.partition("://")[0].lower()
    return "https" if scope_scheme in _TLS_SCOPE_SCHEMES else "http"


def same_origin(origin: str, host: str, scheme: str) -> bool:
    """Whether ``origin`` is exactly the serialized origin ``scheme://<host>``."""
    named_scheme, sep, authority = origin.partition("://")
    if not sep or scheme not in DEFAULT_PORTS or named_scheme.lower() != scheme:
        return False
    origin_authority = _authority(authority, scheme)
    return origin_authority is not None and origin_authority == _authority(host, scheme)


def _authority(authority: str, scheme: str) -> tuple[str, int] | None:
    """``(lower-cased host, port)`` with the default port filled in, or ``None`` if malformed."""
    if not authority or any(ch in _NOT_IN_AUTHORITY or ch.isspace() for ch in authority):
        return None
    name, has_port, port = authority.partition(":")
    if not name:
        return None
    if not has_port:
        return name.lower(), DEFAULT_PORTS[scheme]
    if not (port.isascii() and port.isdigit()) or port.startswith("0"):
        return None  # a serialized port has no leading zero, and port 0 is never served
    number = int(port)
    return (name.lower(), number) if number <= MAX_TCP_PORT else None


SCHEME_MISMATCH_WARNING: Final = (
    "refused a preview request whose Origin is https on the same host and port while the "
    "preview is served on http: behind a TLS edge, set SANDFORT_PUBLIC_PREVIEW_URL to the "
    "https origin of the preview domain (logged once per process)"
)
_scheme_warning_sent = False  # one warning per process


def warn_https_origin_on_http() -> None:
    """Log ``SCHEME_MISMATCH_WARNING`` on this module's logger, the first call only."""
    global _scheme_warning_sent
    if _scheme_warning_sent:
        return
    _scheme_warning_sent = True
    logger.warning(SCHEME_MISMATCH_WARNING)

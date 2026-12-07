"""What the HTTP layer of a terminated tunnel forwards (B13 phase 1g.2, pure helpers, no awaits).

``sandfort.egress.http_bridge`` uses these on top of ``http_rules.check_request``:
- ``forward_problem`` refuses what a host could read differently from the check:
  - a body on GET, HEAD or OPTIONS (any letter case), that is a ``Transfer-Encoding`` or a
    ``Content-Length`` other than 0. A host that ignores the body length there (the CL.0 and
    TE.0 desync class) would read the body as a second request that no rule saw (400,
    ``http_framing``). A body on another method is forwarded, so a host endpoint that ignores
    the framing of a POST, PUT, PATCH or DELETE body can still read it as a request.
  - a header that replaces the host (``Forwarded``, ``X-Forwarded-Host``) always, because the
    Host check applies with or without a rule (403, ``name_mismatch``).
  - a header that replaces the method when the rule lists methods (403, ``http_method``), and
    one that replaces the path when it lists path prefixes (403, ``http_path``). A method or
    path named in the query or the body (``_method=DELETE``) is up to the host and unchecked.
- ``kept`` drops the hop-by-hop headers, ``closes`` and ``read_until_close`` say whether an
  answer ends the host's connection.
- ``closed_cleanly`` tells a TLS close_notify from a bare TCP FIN once the host's stream ended,
  so a close-delimited body cut on path is never passed on as complete.
"""

import asyncio
import ssl
from collections.abc import Iterable
from http import HTTPStatus

import h11

from sandfort.egress.http_rules import REASON_FRAMING, REASON_METHOD, REASON_NAME, REASON_PATH
from sandfort.egress.policy_wire import TlsHost

HOP_BY_HOP = frozenset(
    {
        b"connection",
        b"keep-alive",
        b"proxy-connection",
        b"proxy-authenticate",
        b"proxy-authorization",
        b"te",
        b"trailer",
        b"upgrade",
    }
)
REQUEST_DROPPED = HOP_BY_HOP | {b"host"}
CLOSE = (b"connection", b"close")
BODILESS_METHODS = frozenset({b"GET", b"HEAD", b"OPTIONS"})
HOST_OVERRIDES = frozenset({b"forwarded", b"x-forwarded-host"})
METHOD_OVERRIDES = frozenset({b"x-http-method-override", b"x-http-method", b"x-method-override"})
PATH_OVERRIDES = frozenset({b"x-original-url", b"x-rewrite-url"})
_NO_BODY_STATUSES = frozenset({HTTPStatus.NO_CONTENT, HTTPStatus.NOT_MODIFIED})

type Headers = list[tuple[bytes, bytes]]


def kept(headers: Iterable[tuple[bytes, bytes]], dropped: frozenset[bytes]) -> Headers:
    return [(name, value) for name, value in headers if name not in dropped]


def head_size(first: bytes, headers: Iterable[tuple[bytes, bytes]]) -> int:
    """At most the head's size on the wire: h11 caps only a head still arriving, not a whole one."""
    return len(first) + sum(len(name) + len(value) + 4 for name, value in headers)


def _has_body(headers: Iterable[tuple[bytes, bytes]]) -> bool:
    """A ``Transfer-Encoding``, or a ``Content-Length`` other than 0 (``00`` is 0)."""
    return any(
        name == b"transfer-encoding" or (name == b"content-length" and value.strip(b"0"))
        for name, value in headers
    )


def forward_problem(method: bytes, headers: Headers, rule: TlsHost) -> str | None:
    """The ``http_rules`` reason that refuses a request ``check_request`` passed, else None."""
    names = {name for name, _ in headers}  # h11 lower-cases header names
    if method.upper() in BODILESS_METHODS and _has_body(headers):
        return REASON_FRAMING
    if names & HOST_OVERRIDES:
        return REASON_NAME
    if rule.methods is not None and names & METHOD_OVERRIDES:
        return REASON_METHOD
    if rule.path_prefixes is not None and names & PATH_OVERRIDES:
        return REASON_PATH
    return None


def closes(response: h11.Response) -> bool:
    """Whether the host ends its connection after ``response`` (HTTP/1.0 or ``close``)."""
    if response.http_version != b"1.1":
        return True
    values = [value for name, value in response.headers if name == b"connection"]
    return any(token.strip().lower() == b"close" for v in values for token in v.split(b","))


def read_until_close(method: bytes, response: h11.Response) -> bool:
    """Whether the body of ``response`` ends only when the host closes (no length, no chunks)."""
    if method == b"HEAD" or response.status_code in _NO_BODY_STATUSES:
        return False
    names = {name for name, _ in response.headers}
    return not names & {b"content-length", b"transfer-encoding"}


def closed_cleanly(writer: asyncio.StreamWriter) -> bool:
    """After the stream ended: True only when the host sent its TLS close_notify.

    asyncio reports a bare TCP FIN like a close_notify. Its SSL object tells them apart: after
    a close_notify a read raises ``SSLZeroReturnError``, after a bare FIN it wants more data.
    """
    ssl_object = writer.get_extra_info("ssl_object")
    if not isinstance(ssl_object, ssl.SSLObject):
        return False
    try:
        ssl_object.read(1)
    except ssl.SSLZeroReturnError:
        return True
    except (ssl.SSLError, ValueError):  # ragged EOF (wants more data) or a torn-down object
        return False
    return False  # data after the end of the stream: not a clean end either

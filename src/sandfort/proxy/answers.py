"""Answers the preview proxy sends itself, instead of an upstream's, and request header reads.

``_Rejected`` is raised while a request is routed or handed off, before anything is sent.
``_reject`` sends it as the JSON error envelope with ``PROXY_RESPONSE_HEADERS``, as a denial
response on a websocket handshake that supports one, or else as a websocket close code.
``refuse_cross_site`` raises the 401 of an ambient (cookie or handoff) request whose fetch
metadata does not fit a same-origin request on the scheme the preview is served on.
"""

import json
from dataclasses import dataclass

from starlette.types import Scope, Send

from sandfort.api.envelope import fail
from sandfort.proxy.hygiene import PROXY_RESPONSE_HEADERS
from sandfort.proxy.limits import PreviewBusy
from sandfort.proxy.origins import served_scheme, warn_https_origin_on_http
from sandfort.proxy.streaming import WS_INTERNAL_ERROR
from sandfort.proxy.tokens import PreviewTokenInvalid, fetch_metadata_consistent

WS_POLICY_VIOLATION = 1008
CROSS_SITE_MESSAGE = "cross-site preview request refused"


@dataclass(eq=False)  # exceptions keep identity semantics (and stay hashable)
class _Rejected(Exception):  # a request the proxy answers itself, instead of the upstream
    status: int
    code: str
    message: str
    headers: tuple[tuple[bytes, bytes], ...] = ()  # extra response headers


def _headers(scope: Scope) -> list[tuple[bytes, bytes]]:
    raw: list[tuple[bytes, bytes]] = scope.get("headers") or []
    return raw


def _header(scope: Scope, name: bytes) -> str | None:
    values = (value.decode("latin-1") for key, value in _headers(scope) if key.lower() == name)
    return next(values, None)


def refuse_cross_site(scope: Scope, public_preview_url: str, *, need_origin: bool = False) -> None:
    """Raise the 401 ``_Rejected`` unless ``fetch_metadata_consistent`` holds for the request.

    The expected ``Origin`` scheme is ``served_scheme``: the one of ``public_preview_url`` when
    set, else the request's. ``need_origin`` also refuses a request without an ``Origin``. A
    refusal that ``https`` would have passed logs the once per process scheme warning.
    """
    scheme = served_scheme(public_preview_url, scope.get("scheme"))
    if need_origin and _header(scope, b"origin") is None:
        raise _Rejected(401, PreviewTokenInvalid.code, CROSS_SITE_MESSAGE)
    if not fetch_metadata_consistent(_headers(scope), scheme=scheme):
        if scheme == "http" and fetch_metadata_consistent(_headers(scope), scheme="https"):
            warn_https_origin_on_http()
        raise _Rejected(401, PreviewTokenInvalid.code, CROSS_SITE_MESSAGE)


async def _reject(scope: Scope, send: Send, rejected: _Rejected | PreviewBusy) -> None:
    body = json.dumps(fail(rejected.code, rejected.message).model_dump(mode="json")).encode()
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", b"%d" % len(body)),
        *PROXY_RESPONSE_HEADERS,
        *rejected.headers,
    ]
    start = {"status": rejected.status, "headers": headers}
    if scope["type"] == "http":
        await send({"type": "http.response.start", **start})
        await send({"type": "http.response.body", "body": body})
    elif "websocket.http.response" in (scope.get("extensions") or {}):
        await send({"type": "websocket.http.response.start", **start})
        await send({"type": "websocket.http.response.body", "body": body})
    else:
        code = WS_INTERNAL_ERROR if rejected.status >= 500 else WS_POLICY_VIOLATION
        await send({"type": "websocket.close", "code": code})

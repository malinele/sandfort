"""B66: refuse an encoded slash or backslash in a ``/v1`` path before routing.

A reverse proxy and the app can disagree on whether ``%2F`` is a path separator. No route here
takes a path-typed parameter, so such a request never matched a route and answered 404. The
guard answers it with 400 ``VALIDATION_ERROR`` instead, before routing and authentication, so
nothing is audited. It looks at the raw (still percent-encoded) path only: the query string is
not part of the path, and every prefix other than ``/v1/`` (the console, SCIM, ``/metrics``,
``/robots.txt``) is left alone. The 400 is built with the shared error builder and sits inside
the security-headers middleware, so it carries the fixed headers and the request id.

The same disagreement exists in two decoded forms, so they are refused too: a literal backslash
in the decoded path (a proxy that reads it as a separator) and a decoded ``.`` or ``..`` segment
(``%2E%2E``, which a proxy may resolve while this app routes it as an ordinary parameter).

A websocket handshake is refused the same way: with the ASGI denial-response extension it gets
the 400 envelope, else it is closed with the policy-violation code.
"""

import re

from starlette.types import ASGIApp, Receive, Scope, Send

from sandfort.api.errors import REQUEST_ID_ATTR, error_response
from sandfort.errors import ValidationFailed

ENCODED_PATH_MESSAGE = "encoded slash or backslash in the path is not allowed"
DOT_SEGMENT_MESSAGE = "dot segment in the path is not allowed"
GUARDED_PREFIX = "/v1/"
ENCODED_SEPARATOR = re.compile(rb"%(?:2f|5c)", re.IGNORECASE)
BACKSLASH = "\\"
DOT_SEGMENTS = frozenset({".", ".."})
WS_POLICY_VIOLATION = 1008
WS_DENIAL_EXTENSION = "websocket.http.response"


def refusal_message(scope: Scope) -> str | None:
    """The 400 message for a ``/v1/`` path that holds a separator in disguise, else ``None``."""
    path: str = scope["path"]
    if not path.startswith(GUARDED_PREFIX):
        return None
    if any(segment in DOT_SEGMENTS for segment in path.split("/")):
        return DOT_SEGMENT_MESSAGE
    if BACKSLASH in path:
        return ENCODED_PATH_MESSAGE
    raw_path: bytes | None = scope.get("raw_path")
    if raw_path is not None and ENCODED_SEPARATOR.search(raw_path.split(b"?", 1)[0]):
        return ENCODED_PATH_MESSAGE
    return None


class EncodedPathGuardMiddleware:
    """Answers 400 ``VALIDATION_ERROR`` for an encoded slash or backslash in a ``/v1`` path."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        message = refusal_message(scope) if scope["type"] in ("http", "websocket") else None
        if message is None:
            await self.app(scope, receive, send)
            return
        if scope["type"] == "websocket" and WS_DENIAL_EXTENSION not in scope.get("extensions", {}):
            # Closed before accept: the server turns it into a handshake rejection.
            await send({"type": "websocket.close", "code": WS_POLICY_VIOLATION})
            return
        request_id = scope.get("state", {}).get(REQUEST_ID_ATTR)
        refusal = ValidationFailed(message)
        await error_response(refusal, request_id=request_id)(scope, receive, send)

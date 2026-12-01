"""The headers of a proxied preview answer: what the sandbox app sent, minus what the proxy owns.

The app's hop-by-hop headers, the ``X-Accel-*`` ones nginx acts on (``streaming.edge_control``)
and the ``Domain`` of its cookies never reach the client, and neither does a ``Set-Cookie``
that uses the token cookie name (B50): only the proxy sets that one. Neither do its ``Server``
and ``Date`` (B45): the server in front of the proxy, uvicorn, puts its own pair on every HTTP
answer, so relaying the app's copy would show each name twice. The proxy sets neither header
itself, so the answer has exactly one ``Date`` also when the app sent none.
"""

import httpx

from sandfort.proxy import streaming
from sandfort.proxy.streaming import HOP_BY_HOP, _connection_listed
from sandfort.proxy.tokens import is_token_set_cookie, strip_cookie_domain

SERVER_OWNED = frozenset({"server", "date"})


def response_headers(response: httpx.Response, cookie: str | None) -> list[tuple[bytes, bytes]]:
    """The app's answer headers that go to the client, plus ``cookie`` as ``Set-Cookie``."""
    skipped = HOP_BY_HOP | SERVER_OWNED | _connection_listed(response.headers.get("connection"))
    headers = [
        (key, strip_cookie_domain(value) if key.lower() == b"set-cookie" else value)
        for key, value in response.headers.raw
        if key.decode("latin-1").lower() not in skipped
        and not streaming.edge_control(key, value)
        and not (key.lower() == b"set-cookie" and is_token_set_cookie(value))
    ]
    if cookie is not None:
        headers.append((b"set-cookie", cookie.encode("latin-1")))
    return headers

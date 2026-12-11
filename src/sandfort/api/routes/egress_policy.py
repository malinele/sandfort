"""``POST /internal/egress/v1/policies``: the policy channel the egress proxy reads.

Internal and out of the public spec (``include_in_schema=False``). The route does its own MAC
authentication under keys derived from ``SANDFORT_EGRESS_SECRET`` and uses no api-key
dependency: a missing or bad request MAC, a stale timestamp or an empty secret answers an
unsigned 401. Only a 200 carries ``X-Sandfort-Egress-Signature``, a MAC bound to the request
body hash and the response body, whose ``issued_at`` equals the signature timestamp. The hop is
plain HTTP on the private network: the MACs give integrity and freshness, not confidentiality.
The route is mounted only when ``SANDFORT_EGRESS_POLICY_ROUTE_ENABLED`` is set and the egress
secret is configured (``sandfort.api.app``), and it checks the header's form and freshness before
it reads the request body. The text guard does not read these two paths, and the route's own read
stops at 64 KiB: a declared length over it is an unsigned 413, so is a streamed body that crosses
it, and a read that stalls past 10 s is an unsigned 408 (B206). At most 16 reads run at once in
a process (the report route's limit), a request that finds no place is an unsigned 503, and the
request MAC is checked against the clock after the read. The body is
``{"nonce": ..., "sandbox_ids": [...]}``: the client draws a fresh nonce per request and the
response MAC covers the request body hash, so a captured 200 answers no later request. The wire
format lives in ``sandfort.egress.policy_wire``.

``POST /internal/egress/v2/policies`` is the same exchange under a request MAC that covers the v2
path. Its records also carry ``tls`` (the ``egress_tls`` rules, or null), while the v1 route
answers a sandbox that has ``egress_tls`` with an empty rule list (design 4.4). Proxies from
round 114 on (B13-1d) read the v2 route, older proxies read v1.
"""

import asyncio
import json
import re
import time
from collections.abc import Callable
from functools import partial
from typing import Any

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from starlette.requests import ClientDisconnect

from sandfort.api.deps import get_settings, get_uow
from sandfort.api.egress_report_guard import Places
from sandfort.domain.egress_summary import BODY_READ_LIMIT
from sandfort.domain.sandbox import Sandbox
from sandfort.egress.policy_wire import (
    AUTH_HEADER,
    MAX_NONCE_CHARS,
    MAX_POLICY_IDS,
    POLICY_PATH,
    POLICY_PATH_V2,
    SIGNATURE_HEADER,
    header_is_fresh,
    nonce_is_valid,
    request_key,
    response_key,
    sign_response,
    verify_request,
)
from sandfort.errors import Unprocessable
from sandfort.services.egress_policy import policy_record, policy_record_v2, read_policies

router = APIRouter(tags=["egress"])

# A legitimate body is about 10 KiB (a nonce and up to 256 ids). The read stops past 64 KiB.
MAX_BODY_BYTES = 64 * 1024
BODY_READ_TIMEOUT_S: float = 10
BODY_READ_PLACES = BODY_READ_LIMIT
_PLACES_ATTR = "egress_policy_body_reads"
_SANDBOX_ID = re.compile(r"[A-Za-z0-9_]{1,64}")

_BAD_BODY = (
    f'body must be {{"nonce": "<base64url, at most {MAX_NONCE_CHARS} characters>", '
    f'"sandbox_ids": [...]}} with 1 to {MAX_POLICY_IDS} sandbox ids'
)


def wall_seconds() -> int:
    """The api's wall clock in whole seconds (a module function so tests can move it)."""
    return int(time.time())


def _unauthorized() -> JSONResponse:
    return JSONResponse({"detail": "unauthorized"}, status_code=401)


def _busy() -> JSONResponse:
    return JSONResponse({"detail": "busy"}, status_code=503)


def _read_places(request: Request) -> Places:
    """The body read places of this app, made on first use (one set per app, like the report's)."""
    state = request.app.state
    places: Places | None = getattr(state, _PLACES_ATTR, None)
    if places is None:
        places = Places(BODY_READ_PLACES)
        setattr(state, _PLACES_ATTR, places)
    return places


def _refused(status: int) -> JSONResponse:
    detail = "request body is too large" if status == 413 else "request body read timed out"
    return JSONResponse({"detail": detail}, status_code=status)


async def _read_capped(request: Request) -> bytes | int:
    """The body, or the status that ends the read: 413 past the cap, 408 on a stall."""
    declared = request.headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > MAX_BODY_BYTES:
        return 413
    chunks: list[bytes] = []
    size = 0
    try:
        async with asyncio.timeout(BODY_READ_TIMEOUT_S):
            async for chunk in request.stream():
                size += len(chunk)
                if size > MAX_BODY_BYTES:
                    return 413
                chunks.append(chunk)
    except (TimeoutError, ClientDisconnect):
        return 408
    return b"".join(chunks)


def _sandbox_ids(body: bytes) -> list[str]:
    """The requested ids; ``Unprocessable`` unless the body is the documented object."""
    try:
        decoded = json.loads(body)
    except (ValueError, RecursionError):  # not JSON, or nested past the parser's depth
        raise Unprocessable(_BAD_BODY) from None
    if not isinstance(decoded, dict) or set(decoded) != {"sandbox_ids", "nonce"}:
        raise Unprocessable(_BAD_BODY)
    if not nonce_is_valid(decoded["nonce"]):
        raise Unprocessable(_BAD_BODY)
    ids = decoded["sandbox_ids"]
    if not isinstance(ids, list) or not 1 <= len(ids) <= MAX_POLICY_IDS:
        raise Unprocessable(_BAD_BODY)
    if not all(isinstance(item, str) and _SANDBOX_ID.fullmatch(item) for item in ids):
        raise Unprocessable(_BAD_BODY)
    return ids


async def _answer(
    request: Request, path: str, record: Callable[[str, Sandbox | None], dict[str, Any]]
) -> Response:
    secret = get_settings(request).egress_secret
    if not secret:
        return _unauthorized()
    if not header_is_fresh(request.headers.get(AUTH_HEADER), wall_seconds()):
        return _unauthorized()
    places = _read_places(request)
    if not places.try_take():
        return _busy()
    try:
        body = await _read_capped(request)
    finally:
        places.give_back()
    if isinstance(body, int):
        return _refused(body)
    now = wall_seconds()  # read again: a body can take up to BODY_READ_TIMEOUT_S to arrive
    if not verify_request(request_key(secret), request.headers.get(AUTH_HEADER), body, now, path):
        return _unauthorized()
    ids = _sandbox_ids(body)
    policies = await read_policies(partial(get_uow, request), ids, record)
    payload = json.dumps({"issued_at": now, "policies": policies}, separators=(",", ":")).encode()
    signature = sign_response(response_key(secret), body, payload, now)
    return Response(payload, media_type="application/json", headers={SIGNATURE_HEADER: signature})


@router.post(POLICY_PATH, include_in_schema=False)
async def egress_policies(request: Request) -> Response:
    """Answer the policies of the requested sandboxes, signed against the request body hash.

    An unsigned 401 for a missing secret, a missing, malformed or stale auth header or a bad
    request MAC (the header is checked before the body is read); 422 for a body that is not
    ``{"nonce", "sandbox_ids"}``; otherwise a 200 with ``X-Sandfort-Egress-Signature``. A
    sandbox with ``egress_tls`` is answered with no rules here.
    """
    return await _answer(request, POLICY_PATH, policy_record)


@router.post(POLICY_PATH_V2, include_in_schema=False)
async def egress_policies_v2(request: Request) -> Response:
    """The same exchange as the v1 route, with each record also carrying ``tls``.

    The request MAC covers the v2 path, so a v1 header opens only the v1 route.
    """
    return await _answer(request, POLICY_PATH_V2, policy_record_v2)

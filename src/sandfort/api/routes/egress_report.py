"""``POST /internal/egress/v1/reports``: the egress proxy's signed traffic reports (B5 phase 2b).

Internal and out of the public spec (``include_in_schema=False``), mounted only when the report
route is enabled and the egress secret is set (``sandfort.api.optional_routes``). The route does
its own MAC authentication under keys derived from the egress secret, in this order (design note
4.3):

1. ``verify_report_header`` on the header alone. Any failure is an unsigned 401 with no body
   byte read and no database access.
2. The MAC of a verified header is looked up in the per-process seen set. A hit is an unsigned
   401 with no body read; a miss remembers it.
3. A body read place (16 per process), or an unsigned 503.
4. A declared length over 256 KiB is a 413; the streamed read stops past 256 KiB (413) and after
   10 s (408).
5. The body must hash to the header's digest (unsigned 401), and the header must still be fresh
   by the clock read after the body arrived. That clock is ``received_at``.
6. The body read place goes back; an apply place (4 per process) is taken, or an unsigned 503.
7. A body the strict parse refuses gets the signed 422 reject, and a known instance named in it
   gets its loss interval extended. Otherwise the body is applied and answered with a signed ack.

A lock timeout or a database error is an unsigned 503 the proxy resends. Only a 200 or a 422
carries ``X-Sandfort-Egress-Signature``. The hop is plain HTTP on the private network: the MACs
give integrity and freshness, not confidentiality.
"""

import asyncio
import time
from datetime import UTC, datetime

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError
from starlette.requests import ClientDisconnect

from sandfort.api.deps import get_settings
from sandfort.api.egress_report_guard import ReportGuard, report_guard
from sandfort.api.wiring import SESSION_FACTORY_ATTR
from sandfort.config import Settings
from sandfort.db.repositories.egress_watermarks import EgressLockTimeout
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.egress.policy_wire import _b64decode
from sandfort.egress.report_ack import encode_report_ack, encode_report_reject, read_envelope
from sandfort.egress.report_wire import (
    AUTH_HEADER,
    MAX_BODY_BYTES,
    REPORT_PATH,
    SIGNATURE_HEADER,
    ReportWireError,
    body_matches,
    parse_report,
    report_request_key,
    report_response_key,
    sign_report_response,
    verify_report_header,
)
from sandfort.services.egress_reports import ApplyResult, ReportApplier, ReportApplyBusy

router = APIRouter(tags=["egress"])

BODY_READ_TIMEOUT_S: float = 10
_BUSY = (ReportApplyBusy, EgressLockTimeout, SQLAlchemyError)


def wall_seconds() -> int:
    """The api's wall clock in whole seconds (a module function so tests can move it)."""
    return int(time.time())


def _unsigned(guard: ReportGuard, status: int, detail: str) -> JSONResponse:
    guard.refused.note()
    return JSONResponse({"detail": detail}, status_code=status)


def _signed(secret: str, request_body: bytes, payload: bytes, status: int, now: int) -> Response:
    signature = sign_report_response(report_response_key(secret), request_body, payload, now)
    return Response(
        payload, status_code=status, media_type="application/json",
        headers={SIGNATURE_HEADER: signature},
    )


def _applier(request: Request, settings: Settings) -> ReportApplier:
    factory = getattr(request.app.state, SESSION_FACTORY_ATTR)
    return ReportApplier(lambda: UnitOfWork(factory), settings.egress_summary_window_s)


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


async def _verified_body(request: Request, guard: ReportGuard, digest: str) -> bytes | Response:
    """Steps 3 to 5 under a body read place, given back before this returns."""
    if not guard.body_reads.try_take():
        return _unsigned(guard, 503, "busy")
    try:
        body = await _read_capped(request)
    finally:
        guard.body_reads.give_back()
    if body == 413:
        return _unsigned(guard, 413, "request body is too large")
    if not isinstance(body, bytes):
        return _unsigned(guard, 408, "request body read timed out")
    if not body_matches(digest, body):
        return _unsigned(guard, 401, "unauthorized")
    return body


async def _refused_body(
    request: Request, guard: ReportGuard, settings: Settings, body: bytes, now: int
) -> Response:
    """Step 7, a verified body outside the shape: mark a known instance, answer the reject."""
    v, instance = read_envelope(body) or (None, None)
    if instance is not None:
        received_at = datetime.fromtimestamp(now, UTC)
        await _applier(request, settings).record_refused(instance, received_at)
    guard.rejected.note(f"{instance} v={v}")
    return _signed(settings.egress_secret, body, encode_report_reject(), 422, now)


def _note_result(guard: ReportGuard, result: ApplyResult) -> None:
    if result.ignored:
        guard.ignored.note_all(result.ignored)
    loss = result.stored_loss
    if loss is not None:
        guard.losses.note(
            f"{loss.instance} lost {loss.lost} unattributed {loss.unattributed}"
            f" from {loss.since.isoformat()} to {loss.until.isoformat()}"
        )


async def _apply(
    request: Request, guard: ReportGuard, settings: Settings, body: bytes, now: int
) -> Response:
    """Steps 6 and 7 under an apply place, given back however this ends."""
    if not guard.applies.try_take():
        return _unsigned(guard, 503, "busy")
    try:
        try:
            report = parse_report(body)
        except ReportWireError:
            return await _refused_body(request, guard, settings, body, now)
        result = await _applier(request, settings).apply(report, datetime.fromtimestamp(now, UTC))
    except _BUSY:
        return _unsigned(guard, 503, "busy")
    finally:
        guard.applies.give_back()
    _note_result(guard, result)
    payload = encode_report_ack(result.seq, result.applied, result.conflict)
    return _signed(settings.egress_secret, body, payload, 200, now)


@router.post(REPORT_PATH, include_in_schema=False)
async def egress_reports(request: Request) -> Response:
    """Apply one signed report and answer a signed ack, or a signed reject for a body outside the
    shape. Every other refusal is unsigned: 401 (header, replay, body hash, freshness), 408, 413
    and 503 (no place, a lock timeout or a database error)."""
    guard = report_guard(request.app)
    settings = get_settings(request)
    secret = settings.egress_secret
    header = request.headers.get(AUTH_HEADER)
    key = report_request_key(secret) if secret else b""
    digest = verify_report_header(key, header, wall_seconds()) if secret else None
    if digest is None or header is None:
        return _unsigned(guard, 401, "unauthorized")
    mac = _b64decode(header.rsplit(",s=", 1)[1])
    if mac is None or not guard.seen.admit(mac):
        return _unsigned(guard, 401, "unauthorized")
    body = await _verified_body(request, guard, digest)
    if isinstance(body, Response):
        return body
    now = wall_seconds()
    if verify_report_header(key, header, now) is None:  # fresh when the body had arrived too
        return _unsigned(guard, 401, "unauthorized")
    return await _apply(request, guard, settings, body, now)

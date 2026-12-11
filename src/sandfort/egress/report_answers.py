"""How the egress report client sends one body and reads the answer (B5 phase 4).

The answer is decided by its body alone, and only by a body whose ``X-Sandfort-Egress-Signature``
verifies for exactly the request body sent (``verify_report_response``). The http status is
outside the MAC, so it decides nothing: a signed ack sent with 422 is an ack, a signed reject sent
with 200 is a reject, and an unsigned or unverifiable 200 is sent again. A verified ack for
another seq, an answer over ``MAX_ANSWER_BYTES`` (read raw, never decompressed: the request asks
for ``Accept-Encoding: identity``), a timeout and a transport error are sent again as well. Of a
verified ack, ``conflict`` decides first, and ``applied`` is information only (a resend is
acknowledged with ``applied`` false). ``read_envelope`` is the api's reader and is never used
here.

Failures are logged at most once per ``FAILURE_LOG_INTERVAL_S`` with the status code or the error
class only, never with answer text.
"""

import asyncio
import enum
import logging
from collections.abc import Callable
from dataclasses import dataclass
from typing import Final

import httpx

from sandfort.egress.report_ack import MAX_ANSWER_BYTES, parse_report_ack, parse_report_reject
from sandfort.egress.report_wire import (
    AUTH_HEADER,
    SIGNATURE_HEADER,
    ReportWireError,
    sign_report_request,
    verify_report_response,
)

FAILURE_LOG_INTERVAL_S: Final = 60.0

_log = logging.getLogger("sandfort.egress")


class Outcome(enum.Enum):
    ACKED = "acked"
    CONFLICT = "conflict"
    REJECTED = "rejected"
    RETRY = "failed"


@dataclass(frozen=True, slots=True)
class Answer:
    """What came back: the status, the signature header and the raw body (``None`` if unusable)."""

    status: int | None
    signature: str | None
    body: bytes | None
    error: str | None = None


def decide(
    key: bytes, signature: str | None, request: bytes, body: bytes | None, seq: int, now: int
) -> Outcome:
    """The outcome of an answer to the request ``request`` sent under ``seq``."""
    if signature is None or body is None:
        return Outcome.RETRY
    if not verify_report_response(key, signature, request, body, now):
        return Outcome.RETRY
    try:
        ack = parse_report_ack(body)
    except ReportWireError:  # every parse failure of both parsers is a wire error
        try:
            parse_report_reject(body)
        except ReportWireError:
            return Outcome.RETRY
        return Outcome.REJECTED
    if ack.seq != seq:
        return Outcome.RETRY
    return Outcome.CONFLICT if ack.conflict else Outcome.ACKED


async def post_report(
    http: httpx.AsyncClient, url: str, key: bytes, body: bytes, now: int, timeout_s: float
) -> Answer:
    """POST one signed body and read at most ``MAX_ANSWER_BYTES`` of the raw answer.

    ``timeout_s`` bounds the whole send and the capped read together, not each socket operation,
    so an answer dripped a byte at a time ends at ``timeout_s`` as ``TimeoutError``.
    """
    headers = {
        "Content-Type": "application/json",
        "Accept-Encoding": "identity",
        AUTH_HEADER: sign_report_request(key, body, now),
    }
    try:
        async with asyncio.timeout(timeout_s):
            request = http.build_request(
                "POST", url, content=body, headers=headers, timeout=timeout_s
            )
            response = await http.send(request, stream=True)
            try:
                raw = await _read_capped(response)
            finally:
                await response.aclose()
    except (httpx.HTTPError, OSError, TimeoutError) as exc:
        return Answer(None, None, None, type(exc).__name__)
    if raw is None:
        return Answer(response.status_code, None, None, "oversized answer")
    return Answer(response.status_code, response.headers.get(SIGNATURE_HEADER), raw)


async def _read_capped(response: httpx.Response) -> bytes | None:
    """The raw answer bytes, ``None`` past ``MAX_ANSWER_BYTES`` (the read stops there)."""
    if response.is_stream_consumed:  # an in-memory transport built the answer whole
        content = response.content
        return content if len(content) <= MAX_ANSWER_BYTES else None
    raw = bytearray()
    async for chunk in response.aiter_raw():
        raw += chunk
        if len(raw) > MAX_ANSWER_BYTES:
            return None
    return bytes(raw)


class OncePer:
    """``due()`` is true at most once per ``FAILURE_LOG_INTERVAL_S`` of ``clock``."""

    def __init__(self, clock: Callable[[], float]) -> None:
        self._clock = clock
        self._last: float | None = None

    def due(self) -> bool:
        now = self._clock()
        if self._last is not None and now - self._last < FAILURE_LOG_INTERVAL_S:
            return False
        self._last = now
        return True


class FailureLog:
    """One warning line per interval while reports fail, naming the status or the error class."""

    def __init__(self, clock: Callable[[], float]) -> None:
        self._gate = OncePer(clock)

    def note(self, answer: Answer) -> None:
        if not self._gate.due():
            return
        cause = f"status {answer.status}" if answer.error is None else answer.error
        if answer.error is not None and answer.status is not None:
            cause = f"status {answer.status}, {answer.error}"
        _log.warning("egress report not acknowledged (%s), it is sent again", cause)

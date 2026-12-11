"""Answers, content digest and envelope read of the egress report route (B5, design note 4.1).

The route answers a MAC-verified report with one of two bodies, both signed with the report
response key and bound to the request body (``report_wire.sign_report_response``):

- the ack ``{"seq":n,"applied":bool,"conflict":bool}``, sent with 200;
- the reject ``{"rejected":true}``, sent with 422 for a verified body outside the wire shape.

The MAC does not cover the status code, so the client decides by the strictly parsed body alone.
Both parsers accept only the exact compact bytes the encoders write: no whitespace, no other key
order, no extra or missing key, a ``seq`` that is an integer from 1 to ``MAX_SEQ`` (never a bool
or a float) and booleans for the flags that are never both true. Anything else raises
``ReportWireError``. A client decides on ``conflict`` first, ``applied`` is information only.

``report_content_digest`` is the hex SHA-256 over the canonical body without ``nonce``,
``age_s`` and ``lost_age_s``: those three change on a resend, everything else is frozen at first
send, so the api can tell a resend from a conflict. ``read_envelope`` is a lenient read of ``v``
and ``instance`` from a verified body the strict parse refused, for a log line and a loss mark. It
never raises. Pure: no I/O, no settings.
"""

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Final

from sandfort.egress.report_wire import (
    _ID_PATTERN,
    MAX_BODY_BYTES,
    Report,
    ReportWireError,
    _compact,
    _payload,
    check_seq,
)

__all__ = [
    "ReportAck",
    "encode_report_ack",
    "encode_report_reject",
    "parse_report_ack",
    "parse_report_reject",
    "read_envelope",
    "report_content_digest",
]

MAX_ENVELOPE_V: Final = 999
MAX_ANSWER_BYTES: Final = 128  # the longest ack is far below this
RESEND_KEYS: Final = frozenset({"nonce", "age_s", "lost_age_s"})
_REJECT: Final = b'{"rejected":true}'
_ACK_KEYS: Final = ("seq", "applied", "conflict")


@dataclass(frozen=True, slots=True)
class ReportAck:
    """An acknowledgement of the body sent with ``seq``."""

    seq: int
    applied: bool
    conflict: bool


def encode_report_ack(seq: int, applied: bool, conflict: bool) -> bytes:
    """The compact ack body; ``ReportWireError`` for a seq or flag outside the shape.

    A seq starts at 1. ``applied`` and ``conflict`` are never both true: a conflict applies
    nothing (design note 4.4), so a route bug becomes an unsigned 500 instead of a signed answer.
    """
    check_seq(seq)
    if type(applied) is not bool or type(conflict) is not bool:
        raise ReportWireError("applied and conflict must be booleans")
    if applied and conflict:
        raise ReportWireError("an ack is never both applied and a conflict")
    return _compact({"seq": seq, "applied": applied, "conflict": conflict})


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ReportWireError("duplicate key in answer body")
    return dict(pairs)


def _answer(body: bytes) -> object:
    if len(body) > MAX_ANSWER_BYTES:
        raise ReportWireError("answer body is too long")
    try:
        return json.loads(body.decode("utf-8"), object_pairs_hook=_unique_pairs)
    except ReportWireError:
        raise
    except (ValueError, RecursionError):
        raise ReportWireError("answer body is not JSON") from None


def parse_report_ack(body: bytes) -> ReportAck:
    """The ack in ``body``; ``ReportWireError`` for anything but the exact compact ack."""
    decoded = _answer(body)
    if not isinstance(decoded, dict) or tuple(decoded) != _ACK_KEYS:
        raise ReportWireError("an ack has seq, applied and conflict only, in that order")
    seq, applied, conflict = decoded["seq"], decoded["applied"], decoded["conflict"]
    if encode_report_ack(seq, applied, conflict) != body:
        raise ReportWireError("an ack is compact JSON")
    return ReportAck(seq, applied, conflict)


def encode_report_reject() -> bytes:
    """The reject body, ``{"rejected":true}``."""
    return _REJECT


def parse_report_reject(body: bytes) -> None:
    """Return for the exact reject body; ``ReportWireError`` for anything else, an ack included."""
    if body != _REJECT:
        raise ReportWireError('a reject is exactly {"rejected":true}')


def report_content_digest(report: Report) -> str:
    """Hex SHA-256 of the canonical body without ``nonce``, ``age_s`` and ``lost_age_s``."""
    payload = {key: value for key, value in _payload(report).items() if key not in RESEND_KEYS}
    return hashlib.sha256(_compact(payload)).hexdigest()


def _small_version(value: object) -> int | None:
    return value if type(value) is int and 0 <= value <= MAX_ENVELOPE_V else None


def _instance(value: object) -> str | None:
    if isinstance(value, str) and _ID_PATTERN.fullmatch(value) is not None:
        return value
    return None


def read_envelope(raw: bytes) -> tuple[int | None, str | None] | None:
    """``(v, instance)`` of a JSON object body, each ``None`` when absent or out of shape.

    ``v`` only as an integer from 0 to 999, ``instance`` only when it matches the id pattern.
    ``None`` for a body that is not a JSON object. Never raises.
    """
    if len(raw) > MAX_BODY_BYTES:
        return None
    try:
        decoded = json.loads(raw)
    except Exception:  # RecursionError, huge integers (ValueError), bad bytes: never raise
        return None
    if not isinstance(decoded, dict):
        return None
    return _small_version(decoded.get("v")), _instance(decoded.get("instance"))

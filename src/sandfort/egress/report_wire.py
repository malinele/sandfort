"""Wire format of the internal egress report route (docs/egress-v2-design.md section 16.3, B5).

The proxy reports its per-sandbox decision counts to ``POST /internal/egress/v1/reports``. This
module holds only the pure part, so the report client and the server route import the same names:
the two MAC keys, the signing and verifying of both headers, and the encoder and parser of the
body. The answers (ack and reject), the content digest and the lenient envelope read live in
``report_ack``. Neither module does I/O or reads settings (the secret is an argument).

Authentication follows ``policy_wire`` with keys of their own, derived from the same secret by a
different label each, so a policy MAC never verifies as a report MAC and the reverse. The request
header ``X-Sandfort-Egress-Auth`` is ``t=<unix>,d=<hex sha256 of body>,s=<unpadded base64url>``
with the MAC over ``"POST\\n/internal/egress/v1/reports\\n<t>\\n<d>"``. It has one spelling:
``t`` is ``0`` or up to 15 digits without a leading zero, ``d`` lower-case hex, ``s`` exactly
``MAC_CHARS`` (43) characters, no whitespace around it, at most ``MAX_REQUEST_HEADER_CHARS`` (130)
characters, checked before any regex or decode. Because the header names the body digest,
``verify_report_header`` checks form, freshness and MAC without the body and
returns the digest, and the route reads the body only after that, then compares it with
``body_matches`` (constant time). ``verify_report_request`` is the two together. The response
header ``X-Sandfort-Egress-Signature`` is ``t=<unix>,s=<mac>`` over ``"<t>\\n<hex sha256 of
request body>\\n<hex sha256 of response body>"``, so a signed answer is bound to one request. Both
use the 30 s window of ``policy_wire.MAC_WINDOW_S``. The MACs give integrity and freshness, not
confidentiality. The ``verify_*`` functions and ``body_matches`` never raise.

The body is compact JSON with the keys ``v``, ``nonce``, ``instance``, ``seq``, ``final``,
``span_s``, ``age_s``, ``unattributed_lost``, ``lost_age_s`` and ``sandboxes``, in that order, and
each entry has ``sandbox_id``, ``allowed``, ``dropped``, ``denied`` and ``lost``. ``v`` is
``REPORT_VERSION`` (1). ``unattributed_lost`` counts decisions the proxy lost without a sandbox to
name. Per-entry ``dropped`` is a client that hung up before an answer, a decision, not a loss.
Per-entry ``lost`` counts decisions of that sandbox the proxy could not deliver, and an entry may
carry only ``lost``. ``lost_age_s`` is the time from the start of the oldest tally whose decisions
this body reports as lost to this send, 0 without loss.

``parse_report`` is strict. It raises ``ReportWireError`` for anything outside the shape and
limits: a body over ``MAX_BODY_BYTES``, invalid or nested-too-deep JSON, a duplicate object key,
an unknown or missing key, ``v`` other than 1, a ``seq`` outside ``1..MAX_SEQ``, more than
``MAX_ENTRIES`` sandbox entries, the same sandbox id twice, a count outside ``0..MAX_COUNT`` (a
bool or a float is not a count), a class name outside ``[a-z_]{1,32}``, more than
``MAX_CLASSES`` classes in one entry and denied counts of one entry that add up to more than
``MAX_COUNT``. The body must be UTF-8 (no BOM, no UTF-16 or UTF-32). Whether an unknown but
well-formed class name is summed into ``unknown`` is the route's decision, not the wire's.
"""

import hmac
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final

from sandfort.egress.policy_wire import (
    AUTH_HEADER,
    MAC_WINDOW_S,
    SIGNATURE_HEADER,
    _b64decode,
    _b64encode,
    _derive,
    _digest,
    _fresh_mac,
    _mac,
    nonce_is_valid,
)

__all__ = [
    "AUTH_HEADER",
    "MAC_WINDOW_S",
    "SIGNATURE_HEADER",
    "Report",
    "ReportEntry",
    "ReportWireError",
    "body_matches",
    "encode_report",
    "parse_report",
    "report_header_is_fresh",
    "report_request_key",
    "report_response_key",
    "sign_report_request",
    "sign_report_response",
    "verify_report_header",
    "verify_report_request",
    "verify_report_response",
]

REPORT_PATH: Final = "/internal/egress/v1/reports"
REQUEST_LABEL: Final = "sandfort/egress/report/request/v1"
RESPONSE_LABEL: Final = "sandfort/egress/report/response/v1"
REPORT_VERSION: Final = 1
MAX_ENTRIES: Final = 1024
MAX_BODY_BYTES: Final = 256 * 1024
MAX_COUNT: Final = 10**9
MAX_SEQ: Final = 2**62  # fits a signed 64-bit column
MAX_CLASSES: Final = 64  # reason classes in one sandbox entry, far above metrics.REASON_CLASSES
MAX_ID_CHARS: Final = 64
MAC_CHARS: Final = 43  # unpadded base64url of a 32-byte HMAC-SHA256, as _b64encode writes it
MAX_REQUEST_HEADER_CHARS: Final = len("t=") + 15 + len(",d=") + 64 + len(",s=") + MAC_CHARS

_CLASS_PATTERN = re.compile(r"[a-z_]{1,32}")
_ID_PATTERN = re.compile(rf"[A-Za-z0-9_-]{{1,{MAX_ID_CHARS}}}")
_REQUEST_HEADER = re.compile(
    rf"t=(0|[1-9][0-9]{{0,14}}),d=([0-9a-f]{{64}}),s=([A-Za-z0-9_-]{{{MAC_CHARS}}})"
)
_TOP_KEYS = frozenset(
    {"v", "nonce", "instance", "seq", "final", "span_s", "age_s", "unattributed_lost"}
    | {"lost_age_s", "sandboxes"}
)
_ENTRY_KEYS = frozenset({"sandbox_id", "allowed", "dropped", "denied", "lost"})


class ReportWireError(ValueError):
    """A report body outside the wire shape or limits."""


@dataclass(frozen=True, slots=True)
class ReportEntry:
    """Counts of one sandbox. ``denied`` maps a reason class to its count."""

    sandbox_id: str
    allowed: int
    dropped: int
    denied: Mapping[str, int]
    lost: int = 0


@dataclass(frozen=True, slots=True)
class Report:
    """One report body. ``span_s``, ``age_s`` and ``lost_age_s`` are whole seconds of the proxy
    monotonic clock. ``v`` is always ``REPORT_VERSION`` on the wire."""

    nonce: str
    instance: str
    seq: int
    final: bool
    span_s: int
    age_s: int
    unattributed_lost: int
    lost_age_s: int
    sandboxes: tuple[ReportEntry, ...]
    v: int = REPORT_VERSION


# -- keys and MACs -------------------------------------------------------------------------------


def report_request_key(secret: str) -> bytes:
    """Key that signs requests to the report route."""
    return _derive(secret, REQUEST_LABEL)


def report_response_key(secret: str) -> bytes:
    """Key that signs responses of the report route."""
    return _derive(secret, RESPONSE_LABEL)


def _request_mac(key: bytes, stamp: int, digest: str) -> bytes:
    return _mac(key, f"POST\n{REPORT_PATH}\n{stamp}\n{digest}")


def sign_report_request(key: bytes, body: bytes, now: int) -> str:
    """The ``X-Sandfort-Egress-Auth`` value for a request ``body`` sent at unix time ``now``."""
    digest = _digest(body)
    return f"t={now},d={digest},s={_b64encode(_request_mac(key, now, digest))}"


def sign_report_response(key: bytes, request_body: bytes, body: bytes, now: int) -> str:
    """The ``X-Sandfort-Egress-Signature`` value for a response ``body`` made at ``now``."""
    message = f"{now}\n{_digest(request_body)}\n{_digest(body)}"
    return f"t={now},s={_b64encode(_mac(key, message))}"


def _parsed_request_header(header: str | None, now: int) -> tuple[int, str, bytes] | None:
    """``(stamp, digest, mac bytes)`` of a well-formed, fresh request header, else ``None``.

    One spelling only: the length cap comes before any regex or decode, nothing is stripped, and
    ``t`` has no leading zeros, so two different strings never verify with the same MAC.
    """
    if header is None or len(header) > MAX_REQUEST_HEADER_CHARS:
        return None
    match = _REQUEST_HEADER.fullmatch(header)
    if match is None:
        return None
    stamp = int(match.group(1))
    if abs(now - stamp) > MAC_WINDOW_S:
        return None
    given = _b64decode(match.group(3))
    return None if given is None else (stamp, match.group(2), given)


def report_header_is_fresh(header: str | None, now: int) -> bool:
    """True for a present, well-formed request header inside the window. The MAC is not checked."""
    return _parsed_request_header(header, now) is not None


def verify_report_header(key: bytes, header: str | None, now: int) -> str | None:
    """The body digest a fresh, well-formed header with a valid MAC names, else ``None``.

    Reads no body: the route calls this before it reads one byte, then ``body_matches``.
    """
    parsed = _parsed_request_header(header, now)
    if parsed is None:
        return None
    stamp, digest, given = parsed
    return digest if hmac.compare_digest(_request_mac(key, stamp, digest), given) else None


def body_matches(digest: str, body: bytes) -> bool:
    """True when ``digest`` is the hex SHA-256 of ``body``, compared in constant time."""
    if not digest.isascii():  # never raises, a lone surrogate included
        return False
    return hmac.compare_digest(_digest(body).encode("ascii"), digest.encode("ascii"))


def verify_report_request(key: bytes, header: str | None, body: bytes, now: int) -> bool:
    """True only for a fresh header whose MAC verifies and whose digest is that of ``body``."""
    digest = verify_report_header(key, header, now)
    return digest is not None and body_matches(digest, body)


def verify_report_response(
    key: bytes, header: str | None, request_body: bytes, body: bytes, now: int
) -> bool:
    """True only for a fresh header whose MAC covers exactly ``request_body`` and ``body``."""
    parsed = _fresh_mac(header, now)
    if parsed is None:
        return False
    stamp, given = parsed
    message = f"{stamp}\n{_digest(request_body)}\n{_digest(body)}"
    return hmac.compare_digest(_mac(key, message), given)


# -- body ----------------------------------------------------------------------------------------


def _payload(report: Report) -> dict[str, Any]:
    """The body of ``report`` as a dict in the documented key order (shared with report_ack)."""
    return {
        "v": report.v,
        "nonce": report.nonce,
        "instance": report.instance,
        "seq": report.seq,
        "final": report.final,
        "span_s": report.span_s,
        "age_s": report.age_s,
        "unattributed_lost": report.unattributed_lost,
        "lost_age_s": report.lost_age_s,
        "sandboxes": [
            {
                "sandbox_id": entry.sandbox_id,
                "allowed": entry.allowed,
                "dropped": entry.dropped,
                "denied": dict(entry.denied),
                "lost": entry.lost,
            }
            for entry in report.sandboxes
        ],
    }


def _compact(payload: object) -> bytes:
    try:
        return json.dumps(payload, separators=(",", ":"), allow_nan=False).encode()
    except (TypeError, ValueError) as exc:
        raise ReportWireError("report cannot be encoded as JSON") from exc


def encode_report(report: Report) -> bytes:
    """The compact JSON body of ``report``, keys in the documented order.

    The result is parsed again before it is returned, so the encoder can never emit a body the
    route's parser refuses: ``ReportWireError`` for anything outside the limits.
    """
    body = _compact(_payload(report))
    parse_report(body)
    return body


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ReportWireError("duplicate key in report body")
    return dict(pairs)


def _no_constant(name: str) -> Any:
    raise ReportWireError(f"{name} is not a JSON number")


def _count(value: object, what: str, limit: int = MAX_COUNT) -> int:
    if type(value) is not int or not 0 <= value <= limit:
        raise ReportWireError(f"{what} must be an integer from 0 to {limit}")
    return value


def check_seq(value: object) -> int:
    """``value`` as a seq: an integer from 1 to ``MAX_SEQ`` (a seq starts at 1), else an error."""
    if type(value) is not int or not 1 <= value <= MAX_SEQ:
        raise ReportWireError(f"seq must be an integer from 1 to {MAX_SEQ}")
    return value


def _identifier(value: object, what: str) -> str:
    if not isinstance(value, str) or _ID_PATTERN.fullmatch(value) is None:
        raise ReportWireError(f"{what} must be 1 to {MAX_ID_CHARS} base64url characters")
    return value


def _denied(value: object) -> dict[str, int]:
    if not isinstance(value, dict):
        raise ReportWireError("denied must be an object")
    for name in value:
        if _CLASS_PATTERN.fullmatch(name) is None:
            raise ReportWireError("a class name is 1 to 32 characters from a-z and _")
    if len(value) > MAX_CLASSES:
        raise ReportWireError(f"denied has more than {MAX_CLASSES} classes")
    counts = {name: _count(n, "a denied count") for name, n in value.items()}
    if sum(counts.values()) > MAX_COUNT:
        raise ReportWireError(f"the denied counts of one entry add up to more than {MAX_COUNT}")
    return counts


def _entry(raw: object) -> ReportEntry:
    if not isinstance(raw, dict) or set(raw) != _ENTRY_KEYS:
        raise ReportWireError("a sandbox entry has sandbox_id, allowed, dropped, denied and lost")
    return ReportEntry(
        sandbox_id=_identifier(raw["sandbox_id"], "sandbox_id"),
        allowed=_count(raw["allowed"], "allowed"),
        dropped=_count(raw["dropped"], "dropped"),
        denied=_denied(raw["denied"]),
        lost=_count(raw["lost"], "lost"),
    )


def _entries(raw: object) -> tuple[ReportEntry, ...]:
    if not isinstance(raw, list) or len(raw) > MAX_ENTRIES:
        raise ReportWireError(f"sandboxes must be a list of at most {MAX_ENTRIES} entries")
    entries = tuple(_entry(item) for item in raw)
    if len({entry.sandbox_id for entry in entries}) != len(entries):
        raise ReportWireError("a sandbox id appears twice in one report")
    return entries


def _decoded(body: bytes) -> dict[str, Any]:
    if len(body) > MAX_BODY_BYTES:
        raise ReportWireError(f"report body is over {MAX_BODY_BYTES} bytes")
    try:
        text = body.decode("utf-8")  # strict: no UTF-16 or UTF-32 sniffing, a BOM is refused below
        decoded = json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constant)
    except ReportWireError:
        raise
    except (ValueError, RecursionError):  # JSONDecodeError, UnicodeDecodeError, huge integers
        raise ReportWireError("report body is not JSON") from None
    if not isinstance(decoded, dict) or set(decoded) != _TOP_KEYS:
        raise ReportWireError("report body has the documented keys only")
    return decoded


def parse_report(body: bytes) -> Report:
    """The ``Report`` in ``body``; ``ReportWireError`` on anything malformed or over a limit."""
    decoded = _decoded(body)
    version = decoded["v"]
    if type(version) is not int or version != REPORT_VERSION:
        raise ReportWireError(f"v must be {REPORT_VERSION}")
    nonce = decoded["nonce"]
    if not nonce_is_valid(nonce):
        raise ReportWireError("nonce must be 1 to 64 base64url characters")
    final = decoded["final"]
    if not isinstance(final, bool):
        raise ReportWireError("final must be a boolean")
    return Report(
        nonce=nonce,
        instance=_identifier(decoded["instance"], "instance"),
        seq=check_seq(decoded["seq"]),
        final=final,
        span_s=_count(decoded["span_s"], "span_s"),
        age_s=_count(decoded["age_s"], "age_s"),
        unattributed_lost=_count(decoded["unattributed_lost"], "unattributed_lost"),
        lost_age_s=_count(decoded["lost_age_s"], "lost_age_s"),
        sandboxes=_entries(decoded["sandboxes"]),
        v=version,
    )

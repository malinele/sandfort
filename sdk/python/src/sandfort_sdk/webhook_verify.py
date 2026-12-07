"""Verify a webhook delivery the way the server signs it (Standard Webhooks, ``v1``).

A receiver calls :func:`verify_signature` with the endpoint secret, the request headers and the
raw request body, before it parses or trusts anything in the body. The three headers are
``webhook-id``, ``webhook-timestamp`` (unix seconds) and ``webhook-signature`` (one or more
space separated ``v1,<base64 hmac-sha256>`` entries). The signed content is
``<id>.<timestamp>.<body>`` and the key is the base64 part of the ``whsec_`` secret. Any one
entry may match, so a rotated secret can overlap. A timestamp further than ``tolerance_s``
seconds from now is refused, which limits how long a captured delivery can be replayed.

The error messages never contain the secret or a signature. A receiver should deduplicate on
``webhook-id`` after a delivery verifies, because the server retries (see ``docs/governance.md``).
"""

import base64
import binascii
import hashlib
import hmac
import math
import time
from collections.abc import Mapping

from sandfort_sdk.exceptions import SandfortSDKError

SECRET_PREFIX = "whsec_"
ID_HEADER = "webhook-id"
TIMESTAMP_HEADER = "webhook-timestamp"
SIGNATURE_HEADER = "webhook-signature"
SIGNATURE_VERSION = "v1"
DEFAULT_TOLERANCE_S = 300
MAX_TIMESTAMP_DIGITS = 12  # unix seconds stay below 10**12 for many millennia
SIGNED_HEADERS = (ID_HEADER, TIMESTAMP_HEADER, SIGNATURE_HEADER)


class WebhookVerificationError(SandfortSDKError):
    """A webhook delivery did not verify: do not trust or process it."""


def _key(secret: str) -> bytes:
    try:
        key = base64.b64decode(secret.removeprefix(SECRET_PREFIX), validate=True)
    except (binascii.Error, ValueError):
        raise WebhookVerificationError("the webhook secret is not valid base64") from None
    if not key:
        raise WebhookVerificationError("the webhook secret is empty")
    return key


def _lowered(headers: Mapping[str, str]) -> dict[str, str]:
    """Lower-case the header names and refuse a signed header that occurs more than once.

    A multi-value mapping (Starlette, aiohttp) answers ``headers["webhook-id"]`` with the first
    value while a dict comprehension keeps the last, so a replay could carry a fresh id the
    receiver dedupes on next to the real id the signature covers.
    """
    lowered: dict[str, str] = {}
    for name, value in headers.items():
        key = name.lower()
        if key in SIGNED_HEADERS and key in lowered:
            raise WebhookVerificationError(f"duplicate {key} header")
        lowered[key] = value
    return lowered


def _header(lowered: Mapping[str, str], name: str) -> str:
    value = lowered.get(name)
    if value is None or not value.strip():
        raise WebhookVerificationError(f"missing {name} header")
    return value


def _timestamp(raw: str) -> int:
    if not (raw.isascii() and raw.isdigit()) or len(raw) > MAX_TIMESTAMP_DIGITS:
        raise WebhookVerificationError("the webhook-timestamp header is not unix seconds")
    return int(raw)


def verify_signature(
    secret: str,
    headers: Mapping[str, str],
    body: bytes | bytearray | memoryview | str,
    *,
    tolerance_s: int = DEFAULT_TOLERANCE_S,
    now: float | None = None,
) -> None:
    """Return ``None`` when the delivery is authentic and fresh, else raise.

    ``headers`` is any mapping of header names to values (names are matched case-insensitively).
    ``body`` is the raw request body: bytes as received, or text that is taken as UTF-8.
    ``tolerance_s`` is the allowed clock distance in seconds (default 300). ``now`` is unix
    seconds and defaults to the current time. Raises :class:`WebhookVerificationError` on a
    missing or duplicated header, a malformed or stale timestamp, an unusable or empty secret or
    no matching signature. A non-finite ``now`` or ``tolerance_s`` raises :class:`ValueError`.
    """
    if isinstance(tolerance_s, bool) or not math.isfinite(tolerance_s) or tolerance_s < 0:
        raise ValueError("tolerance_s must be zero or more finite seconds")
    if now is not None and not math.isfinite(now):
        raise ValueError("now must be finite unix seconds")
    lowered = _lowered(headers)
    message_id = _header(lowered, ID_HEADER)
    timestamp = _timestamp(_header(lowered, TIMESTAMP_HEADER))
    supplied = _header(lowered, SIGNATURE_HEADER).split()
    current = time.time() if now is None else now
    if abs(current - timestamp) > tolerance_s:
        raise WebhookVerificationError("the webhook timestamp is outside the tolerance")
    payload = body.encode() if isinstance(body, str) else bytes(body)
    try:
        content = f"{message_id}.{timestamp}.".encode() + payload
    except UnicodeEncodeError:
        raise WebhookVerificationError("the webhook-id header is not valid text") from None
    digest = hmac.new(_key(secret), content, hashlib.sha256).digest()
    expected = f"{SIGNATURE_VERSION},{base64.b64encode(digest).decode()}".encode()
    matched = False
    for entry in supplied:  # no early exit: every entry is compared
        matched |= hmac.compare_digest(expected, entry.encode(errors="replace"))
    if not matched:
        raise WebhookVerificationError("no webhook signature matches")

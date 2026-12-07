"""Keyed digests of low-entropy request inputs in audit rows (B192).

An unsalted ``sha256`` of a short input (a password piped on ``stdin``, an argv) lets anyone who
reads the row confirm a guess by hashing it. A value wrapped in ``KeyedInput`` is stored instead
as ``{"hmac_sha256": "redacted-hmac-sha256:<hex>", "length": <bytes>}``, where the digest is
``HMAC-SHA256(org_key, value)``, ``org_key = HMAC-SHA256(derived, b"org:" + org_id)`` for the
org of the row, and ``derived = HMAC-SHA256(chain_key, INPUT_DIGEST_LABEL)``. ``chain_key`` is
``SANDFORT_AUDIT_CHAIN_KEY`` read from the process environment, the same source
``audit_chain.link_hash`` reads, so every api process with the same setting derives the same key
and gives the same value for the same input in the same org. The label keeps the derived key
apart from the chain's own row hashes. The org in the key keeps a principal of one org from
computing a candidate's value with an exec of its own and comparing it with another org's row.
Without the chain key only ``{"length": <bytes>}`` is stored.

The value is encoded as ``AuditRecorder`` digests it: a string as UTF-8, bytes as they are, any
other value as compact JSON with sorted keys. Neither the chain key nor the derived key is ever
logged or returned.
"""

import hashlib
import hmac
import json
from dataclasses import dataclass, field
from typing import Any

from sandfort.services.audit_chain import ChainPolicy

INPUT_DIGEST_LABEL = b"sandfort/audit/input-digest/v1"
ORG_KEY_PREFIX = b"org:"
KEYED_DIGEST_PREFIX = "redacted-hmac-sha256:"
KEYED_DIGEST_FIELD = "hmac_sha256"
LENGTH_FIELD = "length"


@dataclass(frozen=True, slots=True)
class KeyedInput:
    """A request value whose audit entry is keyed (``keyed_details``), never unsalted."""

    value: Any = field(repr=False)


def encoded(value: Any) -> bytes:
    """The bytes a digest is taken over."""
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode()
    return json.dumps(value, sort_keys=True, default=str, separators=(",", ":")).encode()


def derive_input_key(chain_key: bytes) -> bytes:
    """``HMAC-SHA256(chain_key, INPUT_DIGEST_LABEL)``: the key of every keyed input digest."""
    return hmac.new(chain_key, INPUT_DIGEST_LABEL, hashlib.sha256).digest()


def org_input_key(chain_key: bytes, org_id: str) -> bytes:
    """``HMAC-SHA256(derive_input_key(chain_key), b"org:" + org_id)``: one org's digest key."""
    material = ORG_KEY_PREFIX + org_id.encode()
    return hmac.new(derive_input_key(chain_key), material, hashlib.sha256).digest()


def keyed_details(value: Any, chain_key: bytes | None, org_id: str) -> dict[str, Any]:
    """The stored entry of ``value`` in ``org_id``: keyed digest and length, or the length."""
    raw = encoded(value)
    if chain_key is None:
        return {LENGTH_FIELD: len(raw)}
    mac = hmac.new(org_input_key(chain_key, org_id), raw, hashlib.sha256).hexdigest()
    return {KEYED_DIGEST_FIELD: KEYED_DIGEST_PREFIX + mac, LENGTH_FIELD: len(raw)}


def keyed_entry(item: KeyedInput, org_id: str | None) -> dict[str, Any]:
    """``keyed_details`` of ``item`` in the row's org under the environment's chain key."""
    if org_id is None:
        raise ValueError("a keyed audit input needs the org of its row")
    return keyed_details(item.value, ChainPolicy.from_env().key, org_id)


def keyed_input(value: Any) -> KeyedInput | None:
    """``value`` wrapped for a keyed digest; ``None`` stays ``None`` (stored as null)."""
    return None if value is None else KeyedInput(value)

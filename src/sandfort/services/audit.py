"""Audit recording and the redaction rules for audit details (WP 1.6).

``AuditRecorder`` writes one row through the caller's unit of work and never commits:
the row lands atomically with the state change the caller commits. Details are a
sanitized projection of the request, never the request itself:

* ``env`` mappings keep only the sorted key names and a ``value_count``.
* a ``KeyedInput`` (the ``stdin`` of an exec and the argv of a listed org's code run, B192),
  at any depth, keeps a ``redacted-hmac-sha256:`` digest under a key derived from
  ``SANDFORT_AUDIT_CHAIN_KEY`` and the row's org, and the byte length, or the byte length alone
  without that key (``audit_digest``).
* any other value under ``stdin``, ``code``, ``command``, ``args``, ``cmd`` and ``token`` gets
  a field digest for the row's org (B199): the same ``{"hmac_sha256", "length"}`` entry, under
  a key apart from the B192 one, over the value's place in the details and its type as well as
  the value (``field_digest``). Without the chain key or without the org only the byte length
  is kept. No unsalted digest is written. Rows written before B199 keep their unsalted
  ``redacted-sha256:`` digest and are not rewritten.
* every other scalar passes through; nested dicts (and dicts inside lists) are
  sanitized recursively with the same rules.
"""

import hashlib
import hmac
import json
from collections.abc import Mapping, Sequence
from typing import Any

from sandfort.clock import Clock
from sandfort.db.repositories.ports import UnitOfWorkPort
from sandfort.domain.events import ActorType, AuditEvent, AuditOutcome
from sandfort.ids import AUDIT, new_id
from sandfort.services.audit_chain import ChainPolicy, link_hash, successor_id
from sandfort.services.audit_digest import (
    KEYED_DIGEST_FIELD,
    KEYED_DIGEST_PREFIX,
    LENGTH_FIELD,
    ORG_KEY_PREFIX,
    KeyedInput,
    encoded,
    keyed_entry,
)

MAX_COMMAND_CHARS = 512
# The prefix of the unsalted digest that rows written before B199 carry; nothing writes it now.
DIGEST_PREFIX = "redacted-sha256:"
ENV_KEY = "env"
DIGESTED_KEYS = frozenset({"stdin", "code", "command", "args", "cmd", "token"})
# Apart from B192's ``input-digest`` label, so no field digest equals a ``KeyedInput`` digest.
FIELD_DIGEST_LABEL = b"sandfort/audit/field-digest/v1"
FieldPath = Sequence[str | None]  # the keys from the top of the details; ``None`` is a list item


def _type_tag(value: Any) -> bytes:
    """``s`` for text, ``b`` for bytes, ``j`` for JSON, so equal bytes of two types differ."""
    if isinstance(value, str):
        return b"s"
    return b"b" if isinstance(value, bytes) else b"j"


def field_digest(value: Any, path: FieldPath, chain_key: bytes, org_id: str) -> str:
    """The hex HMAC of ``value`` at ``path`` in ``org_id`` (B199).

    ``HMAC-SHA256(org_field_key, json(path) + 0x00 + tag + encoded(value))`` with
    ``org_field_key = HMAC-SHA256(HMAC-SHA256(chain_key, FIELD_DIGEST_LABEL), "org:" + org_id)``.
    The path is compact JSON (``\\x00`` never occurs in it), so a value a caller names (a label
    called ``stdin``) never gives the digest of an exec's ``stdin`` or ``command``.
    """
    root = hmac.new(chain_key, FIELD_DIGEST_LABEL, hashlib.sha256).digest()
    org_key = hmac.new(root, ORG_KEY_PREFIX + org_id.encode(), hashlib.sha256).digest()
    place = json.dumps(list(path), separators=(",", ":")).encode()
    message = place + b"\x00" + _type_tag(value) + encoded(value)
    return hmac.new(org_key, message, hashlib.sha256).hexdigest()


def _digested(value: Any, org_id: str | None, path: FieldPath) -> dict[str, Any]:
    """The field digest entry of ``value`` (B199), or only its length without the key or org."""
    raw = encoded(value)
    chain_key = ChainPolicy.from_env().key
    if org_id is None or chain_key is None:
        return {LENGTH_FIELD: len(raw)}
    mac = field_digest(value, path, chain_key, org_id)
    return {KEYED_DIGEST_FIELD: KEYED_DIGEST_PREFIX + mac, LENGTH_FIELD: len(raw)}


def _env_summary(env: Mapping[Any, Any]) -> dict[str, Any]:
    return {"keys": sorted(str(name) for name in env), "value_count": len(env)}


def _sanitize_value(value: Any, org_id: str | None, path: FieldPath) -> Any:
    if isinstance(value, KeyedInput):
        return keyed_entry(value, org_id)
    if isinstance(value, Mapping):
        return _redact(value, org_id, path)
    if isinstance(value, list | tuple):
        return [_sanitize_value(item, org_id, [*path, None]) for item in value]
    return value


def _redact(details: Mapping[Any, Any], org_id: str | None, path: FieldPath) -> dict[Any, Any]:
    result: dict[Any, Any] = {}
    for key, value in details.items():
        name = str(key).lower()
        place = [*path, str(key)]
        if value is None:
            result[key] = None
        elif isinstance(value, KeyedInput):
            result[key] = keyed_entry(value, org_id)
        elif name == ENV_KEY and isinstance(value, Mapping):
            result[key] = _env_summary(value)
        elif name in DIGESTED_KEYS:
            result[key] = _digested(value, org_id, place)
        else:
            result[key] = _sanitize_value(value, org_id, place)
    return result


def redact_details(details: Mapping[str, Any], *, org_id: str | None = None) -> dict[str, Any]:
    """Return the sanitized projection of ``details``; the input is never modified.

    A ``KeyedInput`` is keyed for ``org_id``, the org of the row, and refused without it. A
    value under a digested key gets the field digest of its place (``field_digest``).
    """
    return _redact(details, org_id, [])


class AuditRecorder:
    def __init__(self, clock: Clock) -> None:
        self._clock = clock

    async def record(
        self,
        uow: UnitOfWorkPort,
        *,
        org_id: str,
        actor_type: ActorType,
        actor_id: str | None,
        action: str,
        target_type: str | None = None,
        target_id: str | None = None,
        outcome: AuditOutcome = AuditOutcome.SUCCESS,
        request_id: str | None = None,
        ip: str | None = None,
        user_agent: str | None = None,
        details: Mapping[str, Any] | None = None,
    ) -> AuditEvent:
        """Add one audit row to ``uow`` (the caller commits); ``details`` is redacted here.

        The row is chained to the org's newest row in the same unit of work (WP 5.5).
        """
        head = await uow.audit.latest_link(org_id)
        event_id = new_id(AUDIT)
        if head is not None and event_id <= head.id:
            event_id = successor_id(head.id)
        event = AuditEvent(
            id=event_id,
            org_id=org_id,
            actor_type=actor_type,
            actor_id=actor_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            outcome=outcome,
            request_id=request_id,
            ip=ip,
            user_agent=user_agent,
            details=redact_details(details or {}, org_id=org_id),
            occurred_at=self._clock.now(),
        )
        prev_hash = None if head is None else head.entry_hash
        await uow.audit.add(event, prev_hash=prev_hash, entry_hash=link_hash(prev_hash, event))
        return event

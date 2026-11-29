"""The optional fields of a signed audit head as ``parse_heads`` reads them back from a file.

A head that binds content (round 63 and later) carries ``row_count``, ``first_row_id`` and
``export_sha256``. Since round 109 it also carries exactly one completeness marker:
``filtered: true`` with ``filters`` (the export had a ``from``, ``to``, ``request_id`` or
``outcome`` filter), or ``unfiltered: true`` (the export had none). Heads from before round 109
carry no marker unless ``request_id`` or ``outcome`` cut them, so a reader that needs the whole
log must treat a head with neither marker as unknown, not as complete. Both markers are covered
by the HMAC and the Ed25519 signature (``audit_chain_head``).
"""

from typing import Any

from sandfort.services.audit_export_digest import BINDING_FIELDS, SHA256_HEX_CHARS

FILTER_FIELDS = ("filtered", "filters")
UNFILTERED_FIELD = "unfiltered"


def parse_binding(record: dict[str, Any], number: int) -> tuple[int | None, str | None, str | None]:
    """The binding fields of a head record: all three valid, or none (a legacy head)."""
    if not any(name in record for name in BINDING_FIELDS):
        return None, None, None
    count, first, digest = (record.get(name) for name in BINDING_FIELDS)
    if (
        all(name in record for name in BINDING_FIELDS)
        and isinstance(count, int)
        and not isinstance(count, bool)
        and count >= 0
        and (first is None or (isinstance(first, str) and bool(first)))
        and isinstance(digest, str)
        and len(digest) == SHA256_HEX_CHARS
    ):
        return count, None if first is None else str(first), digest
    raise ValueError(
        f"audit head on line {number} has an incomplete or malformed content binding"
        f" ({', '.join(BINDING_FIELDS)})"
    )


def parse_filters(
    record: dict[str, Any], number: int, bound: bool
) -> tuple[bool | None, tuple[tuple[str, str], ...] | None]:
    """``filtered: true`` with its ``filters``, or neither; a filtered head must bind content."""
    if not any(name in record for name in FILTER_FIELDS):
        return None, None
    filters = record.get("filters")
    if (
        bound
        and record.get("filtered") is True
        and isinstance(filters, dict)
        and all(isinstance(k, str) and isinstance(v, str) for k, v in filters.items())
    ):
        return True, tuple(sorted(filters.items()))
    raise ValueError(
        f"audit head on line {number} has an incomplete or malformed filtered marker"
        f" ({', '.join(FILTER_FIELDS)}, needs the content binding)"
    )


def parse_unfiltered(record: dict[str, Any], number: int, bound: bool) -> bool | None:
    """``True`` for ``unfiltered: true`` on a head that binds content and is not filtered;
    ``None`` when the field is absent. Any other value or combination is refused."""
    if UNFILTERED_FIELD not in record:
        return None
    if bound and record[UNFILTERED_FIELD] is True and not any(n in record for n in FILTER_FIELDS):
        return True
    raise ValueError(
        f"audit head on line {number} has a malformed unfiltered marker"
        f" ({UNFILTERED_FIELD}: true, needs the content binding and no filtered marker)"
    )

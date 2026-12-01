"""The reasons and the file checks behind :func:`~sandfort_sdk.audit_export.verify_export`.

Split from :mod:`sandfort_sdk.audit_export` to keep that module small; import the reason
constants from there.
"""

from typing import Any

from sandfort_sdk.audit_head import (
    HeadVerification,
    head_binding,
    head_is_filtered,
    head_is_unfiltered,
)
from sandfort_sdk.audit_scan import ExportScan
from sandfort_sdk.audit_since_head import REASON_NOT_A_CONTINUATION

REASON_TRUNCATED = "truncated"
REASON_HEAD_MISMATCH = "head_mismatch"
REASON_CHAIN_BREAK = "chain_break"
REASON_MALFORMED_ROW = "malformed_row"
REASON_MISPLACED_TRAILER = "misplaced_trailer"
REASON_UNCHAINED = "unchained_rows"
REASON_NO_TRAILER = "no_trailer"
REASON_CONTENT_MISMATCH = "content_mismatch"
REASON_COUNT_MISMATCH = "count_mismatch"
REASON_FIRST_ROW_MISMATCH = "first_row_mismatch"
REASON_ORG_MISMATCH = "org_mismatch"
REASON_FILTERED_EXPORT = "filtered_export"
REASON_COMPLETENESS_UNKNOWN = "completeness_unknown"


def content_reason(scan: ExportScan, head: dict[str, Any]) -> str | None:
    """The content checks of a head that binds the export; ``None`` for a legacy head."""
    binding = head_binding(head)
    if binding is None:
        return None
    count, first, digest = binding
    # The count first: the digest covers every line, so it differs whenever a row is cut or
    # added, and checking it first would hide the more telling reason behind a general one.
    if scan.line_count != count:
        return REASON_COUNT_MISMATCH
    if scan.lines_sha256 != digest:
        return REASON_CONTENT_MISMATCH
    if scan.first_line_id != first:
        return REASON_FIRST_ROW_MISMATCH
    return None


def foreign_org_line(scan: ExportScan, org_id: object) -> int | None:
    """The line of the first row whose ``org_id`` is not the head's; ``None`` when none."""
    for seen, line in scan.orgs:
        if seen != org_id:
            return line
    return None


def file_reason(
    scan: ExportScan,
    head: HeadVerification,
    allow_unchained: bool,
    record: dict[str, Any],
    since_ok: bool | None,
) -> str | None:
    if scan.malformed_line is not None:
        return REASON_MALFORMED_ROW
    if scan.misplaced_line is not None:
        return REASON_MISPLACED_TRAILER
    if foreign_org_line(scan, record.get("org_id")) is not None:
        return REASON_ORG_MISMATCH
    if scan.last_row_id != head.row_id:  # also without any event row: the head names one
        return REASON_TRUNCATED
    if scan.last_hash != head.entry_hash:
        return REASON_HEAD_MISMATCH
    if scan.first_break is not None and not head_is_filtered(record):
        return REASON_CHAIN_BREAK
    if scan.unchained and not allow_unchained:
        return REASON_UNCHAINED
    if scan.previous_ok is False or since_ok is False:
        return REASON_NOT_A_CONTINUATION
    return None


def signed_filters(head: dict[str, Any]) -> tuple[tuple[str, str], ...] | None:
    """The ``filters`` of a filtered head as sorted pairs; ``None`` when it is not filtered."""
    if not head_is_filtered(head):
        return None
    return tuple(sorted((head.get("filters") or {}).items()))


def completeness_reason(head: dict[str, Any]) -> str | None:
    """Why ``require_unfiltered`` refuses ``head``: filtered, or no marker at all."""
    if head_is_filtered(head):
        return REASON_FILTERED_EXPORT
    if not head_is_unfiltered(head):
        return REASON_COMPLETENESS_UNKNOWN
    return None

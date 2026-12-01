"""Auditor-side check of an audit export file against its signed ``audit_head`` trailer.

:func:`~sandfort_sdk.audit_head.verify_head` proves only that the server signed the head. It says
nothing about the rows above it: an export with its newest rows cut, old rows under a fresh
trailer, or a row whose ``hash`` or ``prev_hash`` was edited all pass it. :func:`verify_export`
adds the checks a client can make on the file itself: the last event row is the row the head
names, with the head's hash, and every row's ``prev_hash`` is the previous row's ``hash``.

Row hashes are keyed (HMAC with the server's chain key), so a client cannot recompute them. An
edit of a row's CONTENT that keeps its ``hash`` and ``prev_hash`` passes these checks; only the
server-side check (``sandfort audit verify``, or ``audit-verify`` of the admin CLI) catches it.

A head from servers since round 63 also binds the export's content (row count, first row id and
a SHA-256 over every event line), which the checks below recompute from the file. Against an older
head the client check binds only the last row (to the signed head) and the linkage between
neighbouring rows. See :func:`verify_export` for what it does not prove.
"""

from collections.abc import Iterable
from dataclasses import dataclass

from sandfort_sdk.audit_continuation import HEAD_TYPE, MAX_LINE_CHARS, SUMMARY_TYPE, TRAILER_TYPES
from sandfort_sdk.audit_export_checks import (
    REASON_CHAIN_BREAK,
    REASON_COMPLETENESS_UNKNOWN,
    REASON_CONTENT_MISMATCH,
    REASON_COUNT_MISMATCH,
    REASON_FILTERED_EXPORT,
    REASON_FIRST_ROW_MISMATCH,
    REASON_HEAD_MISMATCH,
    REASON_MALFORMED_ROW,
    REASON_MISPLACED_TRAILER,
    REASON_NO_TRAILER,
    REASON_ORG_MISMATCH,
    REASON_TRUNCATED,
    REASON_UNCHAINED,
    completeness_reason,
    content_reason,
    file_reason,
    foreign_org_line,
    signed_filters,
)
from sandfort_sdk.audit_head import (
    HeadVerification,
    check_head,
    head_binding,
    head_is_filtered,
    head_is_unfiltered,
    trusted_key_text,
)
from sandfort_sdk.audit_org import AnyOrg, ExpectedOrg, check_expected_org, org_or_warn
from sandfort_sdk.audit_scan import (
    EMPTY_EXPORT,
    ExportScan,
    bounded_lines,
    scan_export,
    scan_export_async,
)
from sandfort_sdk.audit_since_head import (
    REASON_NOT_A_CONTINUATION,
    REASON_STALE_HEAD,
    SinceHeadLike,
    SinceWatch,
    apply_max_age,
    check_max_age,
    coerce_since_head,
)

__all__ = [
    "EMPTY_EXPORT",
    "HEAD_TYPE",
    "MAX_LINE_CHARS",
    "REASON_CHAIN_BREAK",
    "REASON_COMPLETENESS_UNKNOWN",
    "REASON_CONTENT_MISMATCH",
    "REASON_COUNT_MISMATCH",
    "REASON_FILTERED_EXPORT",
    "REASON_FIRST_ROW_MISMATCH",
    "REASON_HEAD_MISMATCH",
    "REASON_MALFORMED_ROW",
    "REASON_MISPLACED_TRAILER",
    "REASON_NOT_A_CONTINUATION",
    "REASON_NO_TRAILER",
    "REASON_ORG_MISMATCH",
    "REASON_STALE_HEAD",
    "REASON_TRUNCATED",
    "REASON_UNCHAINED",
    "SUMMARY_TYPE",
    "TRAILER_TYPES",
    "ExportScan",
    "ExportVerification",
    "bounded_lines",
    "export_result",
    "scan_export",
    "scan_export_async",
    "verify_export",
]


@dataclass(frozen=True, slots=True)
class ExportVerification(HeadVerification):
    """The outcome of :func:`verify_export`: the head verification plus the file checks.

    ``ok`` and ``reason`` cover both. ``reason`` is a head reason (see
    :class:`HeadVerification`) when the head fails; otherwise, checked in this order,
    ``"malformed_row"`` (a line that is not a JSON object, has no text ``id``, ``occurred_at``,
    ``org_id`` or ``action``, lacks the ``hash`` or ``prev_hash`` key, has a non-text one, or is
    longer than 1 MiB), ``"misplaced_trailer"`` (an
    ``audit_head`` or ``export_summary`` line that is not the final non-blank line),
    ``"org_mismatch"`` (a row's ``org_id`` is not the head's),
    ``"truncated"`` (the last event row is not the row the head names, the head's row is absent,
    or there are no event rows at all), ``"head_mismatch"`` (the last row is the head's row but
    its hash differs or is missing), ``"chain_break"`` (a row's ``prev_hash`` is not the
    previous row's ``hash``) or ``"unchained_rows"`` (a row carries no ``hash`` and
    ``allow_unchained`` is false). ``"no_trailer"`` replaces all of these when the file has
    valid event rows but its last non-blank line is not a usable ``audit_head`` (``row_id`` and
    ``entry_hash`` are then empty). When the head binds the content (``content_bound``), three
    reasons come first, right after the signature: ``"count_mismatch"`` (the number of event lines
    differs: rows were removed or added), ``"content_mismatch"`` (the number is right but the
    SHA-256 over the exact bytes of every event line differs: a line was edited or reordered)
    and ``"first_row_mismatch"`` (the first event line's id differs). A last reason,
    ``"not_a_continuation"``, applies only with ``previous``: the earlier export's event lines
    are not an exact byte prefix of this export's; the same reason covers ``since_head`` (the saved
    head's row is not in this export with the same hash, this head is dated before the saved one,
    or this head binds no content; ``since_ok`` is then false, true when it held, ``None`` when
    not asked). ``"stale_head"`` is a head reason that applies only with ``max_age_s``: the head
    was signed longer ago than that, and it comes right after the other head reasons, before the
    file checks. ``rows`` counts the event rows with a ``hash``; ``unchained`` counts rows that
    carry none. ``first_break`` is the id of the first row where
    the linkage breaks, set whenever there is one, even when another reason comes first (but
    ``None`` for ``"no_trailer"`` and for a filtered head: its rows are not a contiguous run, so
    ``filtered`` is true and neighbour linkage is not checked).
    ``last_row_id`` is the id of the last event row (hashed or not), ``None`` without rows.
    ``bad_line`` is the 1-based line number behind ``"malformed_row"``, ``"misplaced_trailer"``,
    ``"unchained_rows"`` (the first row without a hash) or ``"no_trailer"`` (the last non-blank
    line), else ``None``. ``filters`` holds the signed ``filters`` of a filtered head as
    ``(name, value)`` pairs sorted by name (the values of ``from``, ``to``, ``request_id`` and
    ``outcome`` that were given, as the server wrote them; ``dict(result.filters)`` gives a
    mapping), ``None`` for a head that is not filtered. ``unfiltered`` is true when the signed
    head carries ``unfiltered: true`` (a server from round 109 on made the export without any
    filter). ``"filtered_export"`` and ``"completeness_unknown"`` (the head carries neither
    marker) are reasons only with ``require_unfiltered``, after every other check has passed.
    """

    rows: int = 0
    first_break: str | None = None
    last_row_id: str | None = None
    unchained: int = 0
    bad_line: int | None = None
    content_bound: bool = False
    filtered: bool = False
    previous_rows: int | None = None
    new_rows: int | None = None
    filters: tuple[tuple[str, str], ...] | None = None
    unfiltered: bool = False
    since_ok: bool | None = None


def _no_trailer_result(scan: ExportScan, public_key: str | bytes) -> ExportVerification:
    return ExportVerification(
        ok=False,
        row_id="",
        entry_hash="",
        public_key=trusted_key_text(public_key),
        reason=REASON_NO_TRAILER,
        rows=scan.rows,
        first_break=None,
        last_row_id=scan.last_row_id,
        unchained=scan.unchained,
        bad_line=scan.trailer_line,
    )


def export_result(
    scan: ExportScan,
    public_key: str | bytes,
    *,
    allow_unchained: bool = False,
    expected_org_id: ExpectedOrg = None,
    require_unfiltered: bool = False,
    require_content_bound: bool = True,
    since: SinceWatch | None = None,
    max_age_s: float | None = None,
) -> ExportVerification:
    """The head signature of ``scan`` checked against ``public_key``, then the file checks.

    A scan without a usable trailer fails with ``"no_trailer"`` (the key is still validated);
    ``ValueError`` for an unusable ``public_key`` or an empty ``expected_org_id``. With
    ``expected_org_id`` a signed head of another org fails with ``"expected_org_mismatch"`` and
    the file checks do not run; without it an ``UnboundOrgWarning`` is emitted, as by
    :func:`verify_export`. With ``require_unfiltered`` a head marked filtered fails with
    ``"filtered_export"``, and one without the ``unfiltered`` marker with
    ``"completeness_unknown"``, once every other check has passed. A head without a content
    binding fails with ``"not_content_bound"`` unless ``require_content_bound`` is false.
    ``since`` (the watch that read the same lines) adds the continuation check of
    ``since_head``, and ``max_age_s`` the ``"stale_head"`` check, which comes right after the other
    head reasons.
    """
    org = org_or_warn(expected_org_id, "export_result", stacklevel=2)
    return _checked(
        scan,
        public_key,
        allow_unchained,
        org,
        require_unfiltered,
        require_content_bound,
        since,
        max_age_s,
    )


def _checked(
    scan: ExportScan,
    public_key: str | bytes,
    allow_unchained: bool,
    expected_org_id: str | AnyOrg,
    require_unfiltered: bool,
    require_content_bound: bool,
    since: SinceWatch | None = None,
    max_age_s: float | None = None,
) -> ExportVerification:
    check_max_age(max_age_s)
    check_expected_org(expected_org_id)
    if scan.head is None:
        return _no_trailer_result(scan, public_key)
    head = apply_max_age(
        check_head(
            scan.head,
            public_key,
            expected_org_id=expected_org_id,
            require_content_bound=require_content_bound,
        ),
        max_age_s,
    )
    reason = head.reason
    since_ok = None
    if since is not None:
        since_ok = since.continues(head.signed_at, head_binding(scan.head) is not None)
    if head.ok:
        reason = content_reason(scan, scan.head) or file_reason(
            scan, head, allow_unchained, scan.head, since_ok
        )
    if reason is None and require_unfiltered:
        reason = completeness_reason(scan.head)
    bad_line = {
        REASON_MALFORMED_ROW: scan.malformed_line,
        REASON_MISPLACED_TRAILER: scan.misplaced_line,
        REASON_UNCHAINED: scan.unchained_line,
        REASON_ORG_MISMATCH: foreign_org_line(scan, scan.head.get("org_id")),
    }.get(reason or "")
    continued = scan.previous_ok is not None and reason is None
    return ExportVerification(
        ok=reason is None,
        row_id=head.row_id,
        entry_hash=head.entry_hash,
        public_key=head.public_key,
        reason=reason,
        signed_at=head.signed_at,
        org_id=head.org_id,
        rows=scan.rows,
        first_break=None if head_is_filtered(scan.head) else scan.first_break,
        last_row_id=scan.last_row_id,
        unchained=scan.unchained,
        bad_line=bad_line,
        content_bound=head_binding(scan.head) is not None,
        filtered=head_is_filtered(scan.head),
        previous_rows=scan.previous_lines if continued else None,
        new_rows=scan.line_count - scan.previous_lines if continued else None,
        filters=signed_filters(scan.head),
        unfiltered=head_is_unfiltered(scan.head),
        since_ok=since_ok if head.ok else None,
    )


def verify_export(
    lines: str | Iterable[str],
    public_key: str | bytes,
    *,
    allow_unchained: bool = False,
    previous: str | Iterable[str] | None = None,
    expected_org_id: ExpectedOrg = None,
    require_unfiltered: bool = False,
    require_content_bound: bool = True,
    since_head: SinceHeadLike | None = None,
    max_age_s: float | None = None,
) -> ExportVerification:
    """Check an export file against its signed ``audit_head`` trailer.

    ``lines`` is the whole newline-delimited JSON body or an iterable of its lines (an open
    file works and is read once; lines end at ``\\n`` only). ``public_key`` is the trust anchor,
    as for :func:`~sandfort_sdk.audit_head.verify_head`. The checks, in order: the head
    signature; no line is malformed (``"malformed_row"``: not a JSON object, not valid UTF-8,
    nested too deeply, no text ``id``, a non-text ``hash`` or ``prev_hash``, or over 1 MiB;
    ``bad_line`` names it); the head is the last non-blank line (``"misplaced_trailer"`` for an
    ``audit_head`` or ``export_summary`` line anywhere else); the last event row's ``id`` and
    ``hash`` equal the head's ``row_id`` and ``hash`` (reason ``"truncated"`` when the head's row
    is not the last row, is absent, or there are no event rows at all, since the head names a
    row; ``"head_mismatch"`` when the ids match and the hashes differ or the last row has no
    hash); every row's ``prev_hash`` equals the previous row's ``hash`` (reason
    ``"chain_break"``, ``first_break`` names the row); and every row carries a ``hash``
    (reason ``"unchained_rows"``, ``bad_line`` names the first row without one). The first
    hashed row's ``prev_hash`` is not checked, since an export may start mid-chain. Server
    exports always carry hashes. With ``allow_unchained=True`` rows without a ``hash`` before the
    first hashed row are only counted in ``unchained`` and skipped by the chain comparison (one
    after it is still a break), which accepts a prefix nobody has chained. Every row, hashed or
    not, can be the last row, so an export stripped of its hashes does not verify. When the file
    has at least one valid event row but its last non-blank line is no usable ``audit_head``
    (missing, junk, or an extra row after the trailer), the reason is ``"no_trailer"`` and
    ``bad_line`` is that line.

    A head that binds the content (``content_bound``, servers from round 63 on) fixes the file's
    event lines as a whole: any added, removed, reordered or edited line (an edit that keeps
    ``hash`` and ``prev_hash`` included) is caught. Against a legacy head the client check binds
    only the last row (to the signed head) and the linkage between neighbouring rows: rows
    before the last can still be replaced or removed by someone who rewrites ``prev_hash`` and
    ``hash`` consistently, and an older, genuinely signed export still verifies (check
    ``signed_at``). In both cases the row hashes are keyed (HMAC with the server's chain key),
    so a client cannot recompute them and a server that signs a fabricated export verifies.
    Only the server-side verification proves the full chain, keyed hashes included:
    ``sandfort audit verify``, or ``audit-verify`` of the admin CLI.

    With ``expected_org_id`` the signed head must name that org, else the reason is
    ``"expected_org_mismatch"`` (head-level, no ``bad_line``; the file checks do not run). Without
    it a genuinely signed export of another org verifies: ``org_id`` of the result tells whose it
    is, and an :class:`~sandfort_sdk.audit_org.UnboundOrgWarning` says that sandfort-sdk 0.2.0
    requires the argument. :data:`~sandfort_sdk.audit_org.ANY_ORG` accepts another org's export on
    purpose, without the warning. Not to be confused with ``"org_mismatch"``, where a row's org
    differs from the head's.

    A signed, dated head without a content binding (beta.65 and beta.66 servers) fails with
    ``"not_content_bound"`` at the head, so the file checks do not run.
    ``require_content_bound=False`` accepts such an archived export with the legacy checks
    described above.

    Any of the ``from``, ``to``, ``request_id`` or ``outcome`` filters marks the server's head
    filtered (servers from round 109 on; before that only ``request_id`` and ``outcome`` did):
    ``filtered`` is true and ``filters`` holds the signed values. Such a file is not the complete
    log. An export without any filter gets ``unfiltered: true`` instead (``unfiltered`` is true).
    A head with neither marker was signed before round 109, when a ``from`` or ``to`` export was
    not marked either, so it does not say whether the file is the complete log.
    ``require_unfiltered=True`` accepts only the ``unfiltered`` marker: a filtered head fails with
    ``"filtered_export"`` and a head with neither marker with ``"completeness_unknown"``, both
    checked after the signature, the org and the file checks, so a tampered file keeps its own
    reason.

    ``since_head`` is the head saved after an earlier successful check (a
    :class:`~sandfort_sdk.audit_since_head.SinceHead`, a ``(row_id, entry_hash, signed_at)``
    tuple or a mapping): this export must still hold the event row with that id and hash, and
    its head must not be dated before the saved one, else ``"not_a_continuation"``
    (``since_ok`` of the result tells whether it was checked). It pins that one row only and, unlike
    ``previous``, does not bind the bytes of the earlier rows. A head that binds no content
    (``require_content_bound=False``) leaves the lines unsigned, so it never counts as a
    continuation. ``max_age_s`` fails a head signed longer than that many seconds ago as
    ``"stale_head"``.

    Raises ``ValueError`` for an unusable file or key: an empty file, a file without any valid
    event row whose last line is no usable ``audit_head``, a malformed key (see
    :func:`scan_export`), an empty ``expected_org_id``, a malformed ``since_head`` or a
    ``max_age_s`` that is not a positive finite number.
    """
    org = org_or_warn(expected_org_id, "verify_export", stacklevel=2)
    check_max_age(max_age_s)
    watch = None if since_head is None else SinceWatch(coerce_since_head(since_head))
    return _checked(
        scan_export(lines if watch is None else watch.watch(lines), previous),
        public_key,
        allow_unchained,
        org,
        require_unfiltered,
        require_content_bound,
        watch,
        max_age_s,
    )

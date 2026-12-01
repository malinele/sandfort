"""The reason table of ``audit verify-head``: one explanation per reason, and which reasons
are about the file (``export not verified``) or name a line.

``sandfort_cli.audit_verify_cmd`` re-exports ``REASONS``, ``FILE_REASONS`` and ``LINE_REASONS``.
"""

from sandfort_sdk.audit_export import (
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
)
from sandfort_sdk.audit_head import (
    REASON_EXPECTED_ORG_MISMATCH,
    REASON_FUTURE,
    REASON_NOT_CONTENT_BOUND,
)
from sandfort_sdk.audit_since_head import REASON_NOT_A_CONTINUATION, REASON_STALE_HEAD

REASONS = {
    "unsigned": "the head carries no Ed25519 signature",
    "signature": "the signature does not verify with this public key",
    "key_mismatch": "the head names a different public key than the one you trust",
    "undated": "the signature verifies, but the head has no valid signed_at "
    "(absent, without a UTC offset, or before 1970-01-02)",
    REASON_FUTURE: "the signature verifies, but signed_at is more than 5 minutes in the future",
    REASON_EXPECTED_ORG_MISMATCH: "the signed head names a different org_id than --expect-org",
    REASON_NOT_CONTENT_BOUND: "the signature and signed_at verify, but the head binds no content "
    "(a beta.65 or beta.66 head signs the last row only); pass --allow-legacy-head to accept it",
    REASON_TRUNCATED: "the last row of the file is not the row the signed head names "
    "(rows were cut, or the trailer is from a different (earlier or later) export)",
    REASON_HEAD_MISMATCH: "the last row is the head's row, but its hash differs from the head's",
    REASON_CHAIN_BREAK: "a row's prev_hash is not the hash of the row before it in the file",
    REASON_CONTENT_MISMATCH: "the number of event lines is right, but their SHA-256 is not the "
    "one the signed head binds (a line was edited or reordered)",
    REASON_COUNT_MISMATCH: "the number of event lines is not the row_count the signed head "
    "binds (rows were removed or added)",
    REASON_FIRST_ROW_MISMATCH: "the first event line is not the first_row_id the signed head binds",
    REASON_ORG_MISMATCH: "a row's org_id is not the org_id of the signed head",
    REASON_NOT_A_CONTINUATION: "the event lines of the --previous export are not an exact "
    "prefix of this export's event lines, or the row saved for --since-head is not in this "
    "export with the same hash, this head is dated earlier than the saved one, or it binds "
    "no content",
    REASON_STALE_HEAD: "the signature and signed_at verify, but the head was signed longer ago "
    "than --max-age",
    REASON_MALFORMED_ROW: "a line is not a JSON object with a text id, occurred_at, org_id and "
    "action, the hash and prev_hash keys (text or null), is not valid UTF-8, is nested too "
    "deeply, or is longer than 1 MiB",
    REASON_MISPLACED_TRAILER: "an audit_head or export_summary line is not the final line",
    REASON_UNCHAINED: "a row carries no hash (pass --allow-unchained to accept rows "
    "nobody has chained)",
    REASON_NO_TRAILER: "the file has event rows, but its last line is not a usable audit_head "
    "trailer (missing, junk, an unsigned export_summary, or a row after the trailer)",
    REASON_FILTERED_EXPORT: "the signed head marks the export filtered by from, to, request_id "
    "or outcome, so it is not the complete log (--require-complete)",
    REASON_COMPLETENESS_UNKNOWN: "the signed head carries neither a filtered nor an unfiltered "
    "marker (a server before round 109 signed it, also for a from or to export), so it does not "
    "say whether the export is the complete log (--require-complete)",
}
FILE_REASONS = frozenset(
    {
        REASON_CONTENT_MISMATCH,
        REASON_COUNT_MISMATCH,
        REASON_FIRST_ROW_MISMATCH,
        REASON_ORG_MISMATCH,
        REASON_NOT_A_CONTINUATION,
        REASON_TRUNCATED,
        REASON_HEAD_MISMATCH,
        REASON_CHAIN_BREAK,
        REASON_MALFORMED_ROW,
        REASON_MISPLACED_TRAILER,
        REASON_UNCHAINED,
        REASON_NO_TRAILER,
        REASON_FILTERED_EXPORT,
        REASON_COMPLETENESS_UNKNOWN,
    }
)
LINE_REASONS = frozenset(
    {
        REASON_MALFORMED_ROW,
        REASON_MISPLACED_TRAILER,
        REASON_UNCHAINED,
        REASON_NO_TRAILER,
        REASON_ORG_MISMATCH,
    }
)

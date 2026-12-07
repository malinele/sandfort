"""Round 118 (lane E, B180): the reviewer and security pages name the `issues` audit route.

Before this change the two pages said that only a list and a verify of the audit log write an
`audit.read` row. The code writes a third kind of row for a listing of the issue reports of a
sandbox (`src/sandfort/api/routes/sandbox_issues.py`, `src/sandfort/services/audit_reads.py`).
Each pinned string is one whole sentence. The text is flattened first, so a re-wrapped line does
not break a test, but a reworded sentence does: reword it here in the same change.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REVIEWERS = ROOT / "docs" / "audit-for-reviewers.md"
SECURITY = ROOT / "docs" / "security.md"


def _flat(path: Path) -> str:
    return re.sub(r"\s+", " ", path.read_text(encoding="utf-8"))


REVIEWERS_WRITES = (
    "A list, a verify or a listing of the issue reports of a sandbox writes an `audit.read` row "
    "with `route` set to `list`, `verify` or `issues` in the details, but at most one per API key "
    "and route per hour"
)
REVIEWERS_ISSUES_SCOPE = (
    "The listing of issue reports needs `sandboxes:read`, not `audit:read`, so the audit-only key "
    "of a reviewer never writes an `issues` row, but the log shows the row of any other key that "
    "listed them."
)
REVIEWERS_ISSUES_TARGET = (
    "The `issues` row counts across all sandboxes of the key and does not name the sandbox."
)
REVIEWERS_POLLING = "Polling the list adds at most one `audit.read` row per key and route per hour."
REVIEWERS_BOTH_CALLS = (
    "Both calls need only the audit-only key. Each export writes one `audit.exported` row, and a "
    "list or verify writes at most one `audit.read` row per key, route and hour."
)
SECURITY_READS = (
    "Read (`GET`) calls write no rows, except the few that read sandbox content and the reads of "
    "the audit log (`audit.exported` for each export, `audit.read` at most once per key and route "
    "per hour for a list, a verify or a listing of the issue reports of a sandbox, see the "
    "governance page)."
)
STALE_REVIEWERS = "A list or a verify writes an `audit.read` row"
STALE_SECURITY = (
    "(`audit.exported` for each export, `audit.read` at most once per key and route per hour, "
    "see the governance page)"
)


def test_reviewer_page_says_three_routes_write_an_audit_read_row() -> None:
    text = _flat(REVIEWERS)
    assert REVIEWERS_WRITES in text
    assert STALE_REVIEWERS not in text


def test_reviewer_page_says_the_issues_listing_is_not_an_audit_key_call() -> None:
    text = _flat(REVIEWERS)
    assert REVIEWERS_ISSUES_SCOPE in text
    assert REVIEWERS_ISSUES_TARGET in text


def test_reviewer_page_keeps_the_polling_limit_sentences() -> None:
    text = _flat(REVIEWERS)
    assert REVIEWERS_POLLING in text
    assert REVIEWERS_BOTH_CALLS in text


def test_security_page_names_the_issue_reports_listing() -> None:
    text = _flat(SECURITY)
    assert SECURITY_READS in text
    assert STALE_SECURITY not in text

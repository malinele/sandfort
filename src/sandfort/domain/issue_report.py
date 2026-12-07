"""Constants and categories of the B55 issue report (standard library only).

A sandbox reports an issue it found in its own isolation. The report is stored as an audit row
with action ``ISSUE_ACTION``. The limits below are the B55.0 decisions: how long the text may be,
how many reports one sandbox and one key may file in a rolling hour, and the window in which an
identical report counts as a duplicate.
"""

from enum import StrEnum


class IssueCategory(StrEnum):
    ISOLATION_ESCAPE = "isolation_escape"
    NETWORK_POLICY = "network_policy"
    CREDENTIAL_EXPOSURE = "credential_exposure"
    RESOURCE_LIMIT = "resource_limit"
    AUDIT_GAP = "audit_gap"
    OTHER = "other"


MAX_SUMMARY_CHARS = 200
MAX_DETAIL_CHARS = 2000
ISSUE_ACTION = "sandbox.issue_reported"
PER_SANDBOX_HOURLY = 10
PER_KEY_HOURLY = 30
DEDUPE_WINDOW_S = 86400
DEDUPE_SCAN_ROWS = 200

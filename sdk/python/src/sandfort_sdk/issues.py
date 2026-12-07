"""Issue reports (``sandbox.issues``): a sandbox reports a problem it found in its own isolation.

``report(category, summary, detail='')`` files one report and returns an :class:`IssueReport`.
``list()`` returns the newest reports of the sandbox, newest first. A report is one row of the
org's audit log, so the id is an audit row id. A report records a problem, it does not fix it.

The checks run before any request. ``category`` must be one of :data:`ISSUE_CATEGORIES`. The
summary takes 1 to 200 characters and the detail up to 2000, counted after Unicode NFC
composition. Control characters other than newline and tab, bidi controls, line and paragraph
separators and invisible characters that hide text are refused with :class:`ValueError`. The
server redacts secrets it recognises on a best-effort basis (``redacted`` says it did) and may
still refuse a text that grows past its bound once the markers are put in (422).

An identical report filed for the sandbox in the last 24 hours answers 200: the earlier report
comes back with ``duplicate=True`` and nothing new is written. A sandbox may file 10 reports and
a key 30 in a rolling hour. The next one raises :class:`RateLimited`, which keeps
``retry_after_s`` and ``retry_after_header_s``. A destroyed or unknown sandbox raises
:class:`NotFound`. The text of a listed report came from code in the sandbox and stays untrusted.
"""

import unicodedata
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sandfort_sdk._requests import sandbox_path
from sandfort_sdk._transport import AsyncTransport, Reply, SyncTransport
from sandfort_sdk.models import _as_dict, _as_list, _bool, _required, _required_timestamp, _str

ISSUE_CATEGORIES: tuple[str, ...] = (
    "isolation_escape",
    "network_policy",
    "credential_exposure",
    "resource_limit",
    "audit_gap",
    "other",
)
MAX_SUMMARY_CHARS = 200
MAX_DETAIL_CHARS = 2000
CREATED_STATUS = 201
ISSUES_SUFFIX = "/issues"

_LIMITS = {"summary": MAX_SUMMARY_CHARS, "detail": MAX_DETAIL_CHARS}
_ALLOWED_CONTROLS = frozenset("\n\t")
# Bidi controls and line and paragraph separators, then the invisible format characters
# (zero width space, word joiner and the invisible operators, byte order mark, the tag block).
_REFUSED = frozenset(
    {0x061C, 0x200E, 0x200F, 0x2028, 0x2029, *range(0x202A, 0x202F), *range(0x2066, 0x206A)}
    | {0x200B, 0xFEFF, *range(0x2060, 0x2065), *range(0xE0000, 0xE0080)}
)


@dataclass(frozen=True, slots=True)
class IssueReport:
    """One filed report. ``id`` is the id of the audit row that holds it.

    ``summary`` and ``detail`` are the stored text (redacted by the server) and ``redacted`` is
    True when the server replaced at least one secret. ``sha256`` identifies the report for the
    duplicate check. ``duplicate`` is True when ``report`` answered with an earlier report
    instead of filing a new one (always False in a listing).
    """

    id: str
    sandbox_id: str
    category: str
    summary: str
    detail: str
    redacted: bool
    sha256: str
    created_at: datetime
    duplicate: bool = False

    @classmethod
    def from_payload(cls, data: Any, *, duplicate: bool = False) -> "IssueReport":
        raw = _as_dict(data, "issue report")
        keys = ("id", "sandbox_id", "category", "summary", "detail", "redacted", "sha256")
        values = _required(raw, "issue report", *keys, "created_at")
        report_id, sandbox_id, category, summary, detail, redacted, sha256, created = values
        what = "issue report"
        return cls(
            id=_str(report_id, f"{what} id"),
            sandbox_id=_str(sandbox_id, f"{what} sandbox_id"),
            category=_str(category, f"{what} category"),
            summary=_str(summary, f"{what} summary"),
            detail=_str(detail, f"{what} detail"),
            redacted=_bool(redacted, f"{what} redacted"),
            sha256=_str(sha256, f"{what} sha256"),
            created_at=_required_timestamp(created, what),
            duplicate=duplicate,
        )


def _clean_text(value: object, field: str) -> str:
    """``value`` in NFC; ``TypeError`` for a non-string, ``ValueError`` naming ``field`` for a
    refused character or a text outside its bounds."""
    if not isinstance(value, str):
        raise TypeError(f"{field} must be a string, not {type(value).__name__}")
    composed = unicodedata.normalize("NFC", value)
    for char in composed:
        if char in _ALLOWED_CONTROLS:
            continue
        if unicodedata.category(char) in {"Cc", "Cs"} or ord(char) in _REFUSED:
            raise ValueError(f"{field} contains a refused character (U+{ord(char):04X})")
    if field == "summary" and not composed:
        raise ValueError("summary must not be empty")
    if len(composed) > _LIMITS[field]:
        raise ValueError(f"{field} must be at most {_LIMITS[field]} characters")
    return composed


def report_body(category: str, summary: str, detail: str = "") -> dict[str, str]:
    """The POST body of a report, after the checks; ``ValueError`` or ``TypeError`` otherwise.

    No request is made. The text is sent in NFC.
    """
    if category not in ISSUE_CATEGORIES:
        allowed = ", ".join(ISSUE_CATEGORIES)
        raise ValueError(f"category must be one of: {allowed}")
    return {
        "category": category,
        "summary": _clean_text(summary, "summary"),
        "detail": _clean_text(detail, "detail"),
    }


def _report_from(reply: Reply) -> IssueReport:
    return IssueReport.from_payload(reply.data, duplicate=reply.status_code != CREATED_STATUS)


def _reports_from(reply: Reply) -> tuple[IssueReport, ...]:
    items = _as_list(reply.data, "issue reports")
    return tuple(IssueReport.from_payload(item) for item in items)


class Issues:
    """``sandbox.issues``: file and list issue reports of one sandbox."""

    def __init__(self, sandbox_id: str, transport: SyncTransport) -> None:
        self._sandbox_id = sandbox_id
        self._transport = transport

    def report(self, category: str, summary: str, detail: str = "") -> IssueReport:
        """File a report. Raises ``ValueError`` before any request for a bad category or text."""
        body = report_body(category, summary, detail)
        path = sandbox_path(self._sandbox_id, ISSUES_SUFFIX)
        return _report_from(self._transport.request("POST", path, json=body))

    def list(self) -> tuple[IssueReport, ...]:
        """The newest reports of the sandbox (at most 200), newest first."""
        path = sandbox_path(self._sandbox_id, ISSUES_SUFFIX)
        return _reports_from(self._transport.request("GET", path))


class AsyncIssues:
    """Async twin of :class:`Issues`."""

    def __init__(self, sandbox_id: str, transport: AsyncTransport) -> None:
        self._sandbox_id = sandbox_id
        self._transport = transport

    async def report(self, category: str, summary: str, detail: str = "") -> IssueReport:
        """File a report. Raises ``ValueError`` before any request for a bad category or text."""
        body = report_body(category, summary, detail)
        path = sandbox_path(self._sandbox_id, ISSUES_SUFFIX)
        return _report_from(await self._transport.request("POST", path, json=body))

    async def list(self) -> tuple[IssueReport, ...]:
        """The newest reports of the sandbox (at most 200), newest first."""
        path = sandbox_path(self._sandbox_id, ISSUES_SUFFIX)
        return _reports_from(await self._transport.request("GET", path))

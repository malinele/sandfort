"""The B55 issue report: a sandbox records a problem it found, as one audit row and one event.

``report`` works in one unit of work, in this order:

1. load the sandbox: missing, another org's, outside the key's label scope or destroyed is
   ``NotFound`` (404); a stopped sandbox may still report;
2. normalise and redact the text (``issue_text.clean_field``) before anything is recorded;
3. ``uow.audit.latest_link``: on Postgres it locks the org row for the audit chain, so the
   count below and the write after it run one at a time per org. The sandbox row is not
   locked (see ``db/locking.py`` on lock order). On SQLite nothing is added: every transaction
   begins ``BEGIN IMMEDIATE`` (``db/engine.py``) and holds the single writer lock from its
   first statement, so parallel reports queue and each counts the rows of the ones before it
   (``tests/test_issue_reports_concurrency_b165.py``);
4. a report identical (same ``sha256``) to one filed for the sandbox in the last 24 hours is
   returned as it is: nothing is written and it counts against no limit;
5. the hourly limits (10 per sandbox, 30 per key) are counted from the audit rows; one more
   is ``RateLimited`` (429) with the seconds to wait;
6. the audit row (action ``sandbox.issue_reported``) and the outbox event of the same name,
   whose payload carries ids, category, the redacted flag and the sandbox state, never text;
7. commit.

No driver call is made. The text is untrusted and its redaction is best effort: a report
records a problem, it does not fix one.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import timedelta

from sandfort.clock import Clock
from sandfort.db.repositories.ports import UnitOfWorkPort
from sandfort.domain.events import ActorType, AuditEvent, AuditOutcome
from sandfort.domain.issue_report import (
    DEDUPE_SCAN_ROWS,
    DEDUPE_WINDOW_S,
    ISSUE_ACTION,
    IssueCategory,
)
from sandfort.domain.sandbox import Sandbox, SandboxState
from sandfort.errors import InvalidRequest, NotFound, RateLimited
from sandfort.services.audit import AuditRecorder
from sandfort.services.emitted_events import ISSUE_REPORTED_EVENT
from sandfort.services.events import EventPublisher
from sandfort.services.issue_policy import HOUR_S, find_duplicate, retry_after_s
from sandfort.services.issue_text import clean_field, digest

LISTED_REPORTS = 200  # GET answers the newest reports of the sandbox, at most this many
TARGET_TYPE = "sandbox"
RATE_LIMITED_MESSAGE = "issue report limit reached for this sandbox or API key"


@dataclass(frozen=True, slots=True)
class IssueInput:
    category: IssueCategory
    summary: str
    detail: str = ""


@dataclass(frozen=True, slots=True)
class Reporter:
    """Who files the report: the caller's org and the key (or session) id."""

    org_id: str
    key_id: str


@dataclass(frozen=True, slots=True)
class IssueOutcome:
    report: AuditEvent
    created: bool  # False: an identical report from the last 24 hours, returned unchanged


async def _live_sandbox(uow: UnitOfWorkPort, org_id: str, sandbox_id: str) -> Sandbox:
    """The sandbox, or 404 when it is missing, foreign, out of scope or destroyed."""
    sandbox = await uow.sandboxes.get(org_id, sandbox_id)
    if sandbox is None or sandbox.state is SandboxState.DESTROYED:
        raise NotFound(f"sandbox {sandbox_id} not found")
    return sandbox


def _cleaned(issue: IssueInput) -> tuple[str, str, bool]:
    """The redacted summary and detail, and whether anything was replaced (422 when refused)."""
    try:
        summary, summary_hit = clean_field(issue.summary, "summary")
        detail, detail_hit = clean_field(issue.detail, "detail")
    except ValueError as exc:
        raise InvalidRequest(str(exc)) from exc
    return summary, detail, summary_hit or detail_hit


class IssueReportService:
    def __init__(self, clock: Clock, recorder: AuditRecorder, publisher: EventPublisher) -> None:
        self._clock = clock
        self._recorder = recorder
        self._publisher = publisher

    async def report(
        self, uow: UnitOfWorkPort, reporter: Reporter, sandbox_id: str, issue: IssueInput
    ) -> IssueOutcome:
        org_id = reporter.org_id
        async with uow:
            sandbox = await _live_sandbox(uow, org_id, sandbox_id)
            summary, detail, redacted = _cleaned(issue)
            sha256 = digest(issue.category, issue.summary, issue.detail)
            await uow.audit.latest_link(org_id)  # Postgres: org lock; SQLite: BEGIN IMMEDIATE
            now = self._clock.now()
            recent = await self._reports(
                uow, org_id, target_id=sandbox.id, window_s=DEDUPE_WINDOW_S
            )
            earlier = find_duplicate(recent, sha256, now)
            if earlier is not None:
                return IssueOutcome(earlier, created=False)
            by_key = await self._reports(uow, org_id, actor_id=reporter.key_id, window_s=HOUR_S)
            wait = retry_after_s(recent, by_key, now)
            if wait > 0:
                raise RateLimited(
                    RATE_LIMITED_MESSAGE, retry_after_s=wait, details={"retry_after_s": wait}
                )
            event = await self._recorder.record(
                uow,
                org_id=org_id,
                actor_type=ActorType.API_KEY,
                actor_id=reporter.key_id,
                action=ISSUE_ACTION,
                target_type=TARGET_TYPE,
                target_id=sandbox.id,
                details={
                    "category": issue.category.value,
                    "summary": summary,
                    "detail": detail,
                    "redacted": redacted,
                    "sha256": sha256,
                },
            )
            await self._publisher.publish(
                uow,
                ISSUE_REPORTED_EVENT,
                org_id,
                {
                    "sandbox_id": sandbox.id,
                    "report_id": event.id,
                    "category": issue.category.value,
                    "redacted": redacted,
                    "state": sandbox.state.value,
                },
            )
            await uow.commit()
        return IssueOutcome(event, created=True)

    async def list(self, uow: UnitOfWorkPort, org_id: str, sandbox_id: str) -> Sequence[AuditEvent]:
        """The newest ``LISTED_REPORTS`` reports of the sandbox, newest first.

        A destroyed sandbox keeps its reports (they are audit rows); a missing, foreign or
        out-of-scope one is 404.
        """
        async with uow:
            sandbox = await uow.sandboxes.get(org_id, sandbox_id)
            if sandbox is None:
                raise NotFound(f"sandbox {sandbox_id} not found")
            return await uow.audit.list(
                org_id,
                action=ISSUE_ACTION,
                target_id=sandbox.id,
                outcome=AuditOutcome.SUCCESS,
                order="desc",
                limit=LISTED_REPORTS,
            )

    async def _reports(
        self,
        uow: UnitOfWorkPort,
        org_id: str,
        *,
        window_s: int,
        target_id: str | None = None,
        actor_id: str | None = None,
    ) -> Sequence[AuditEvent]:
        """Reports of the org in the last ``window_s`` seconds, newest first (one page)."""
        return await uow.audit.list(
            org_id,
            action=ISSUE_ACTION,
            target_id=target_id,
            actor_id=actor_id,
            outcome=AuditOutcome.SUCCESS,
            since=self._clock.now() - timedelta(seconds=window_s),
            order="desc",
            limit=DEDUPE_SCAN_ROWS,
        )

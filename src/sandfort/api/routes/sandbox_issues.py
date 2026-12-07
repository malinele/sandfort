"""``/v1/sandboxes/{sandbox_id}/issues``: a sandbox reports a problem it found (B55).

``POST`` records one report as an audit row (action ``sandbox.issue_reported``) and publishes
the outbox event of the same name; the report id is the audit row id. ``GET`` lists the newest
200 reports of the sandbox. The text comes from code in the sandbox: it is untrusted and its
redaction is best effort. A report records a problem, it does not fix it. The rules are in
``services.issue_reports``.

The listing reads audit rows, so a successful one leaves an ``audit.read`` row with ``route``
``issues`` (``services.audit_reads``: at most one per key and route per hour, the calls in
between counted into the next row). A refused listing leaves none.
"""

from typing import Annotated

from fastapi import APIRouter, Depends, Response

from sandfort.api.deps import get_audit_read_rows, get_audit_recorder, get_uow
from sandfort.api.envelope import Envelope, ok
from sandfort.api.query_guard import KnownQuery
from sandfort.api.schemas.issue_reports import IssueReportResponse, ReportIssueRequest
from sandfort.auth.principal import Principal
from sandfort.auth.scopes import require_scopes
from sandfort.clock import SystemClock
from sandfort.db.repositories.ports import UnitOfWorkPort
from sandfort.domain.issue_report import (
    MAX_DETAIL_CHARS,
    MAX_SUMMARY_CHARS,
    PER_KEY_HOURLY,
    PER_SANDBOX_HOURLY,
)
from sandfort.domain.org import Scope
from sandfort.services.audit import AuditRecorder
from sandfort.services.audit_reads import AuditReadRows
from sandfort.services.events import OutboxEventPublisher
from sandfort.services.issue_reports import (
    LISTED_REPORTS,
    IssueInput,
    IssueReportService,
    Reporter,
)

router = APIRouter(prefix="/v1/sandboxes", tags=["sandboxes"])

CREATED = 201
ROUTE_ISSUES = "issues"  # the ``route`` of the ``audit.read`` row a listing leaves
DUPLICATE = 200
REPORT_DESCRIPTION = (
    "Report a problem the sandbox found in its own isolation (an escape, a network policy gap, an "
    "exposed credential, a resource limit, an audit gap or other), as one row of the org's audit "
    f"log. `summary` takes 1 to {MAX_SUMMARY_CHARS} characters and `detail` up to "
    f"{MAX_DETAIL_CHARS}. The text is untrusted and is redacted on a best-effort basis before it "
    "is stored: keys, tokens, bearer and basic credentials, `SANDFORT_*` pairs, URL userinfo "
    "and private key blocks become `[redacted]`. A started or stopped sandbox may report, a "
    "destroyed one answers 404. A report identical to one filed for the sandbox in the last 24 "
    "hours answers 200 with that report, writes nothing and counts against no limit. A sandbox "
    f"may file {PER_SANDBOX_HOURLY} reports and a key {PER_KEY_HOURLY} in a rolling hour. The "
    "next one answers 429 `RATE_LIMITED` with `details.retry_after_s` and `Retry-After`. Each "
    "new report publishes the webhook event `sandbox.issue_reported`, whose payload is "
    "`sandbox_id`, `report_id`, `category`, `redacted` and `state` and never the text. A "
    "report records a problem, it does not fix it."
)
DUPLICATE_DESCRIPTION = (
    "An identical report was filed for the sandbox in the last 24 hours: that report, unchanged."
)
LIST_DESCRIPTION = (
    f"The newest {LISTED_REPORTS} issue reports of the sandbox, newest first, with no query "
    "parameters. The summary and detail are the stored, redacted text, which came from code "
    "in the sandbox and stays untrusted. A destroyed sandbox keeps its reports. Reports are "
    "audit rows, so `GET /v1/audit-events` lists them too, and a listing leaves an "
    "`audit.read` row with `route` `issues`, at most one per key in an hour."
)

Writer = Annotated[Principal, Depends(require_scopes(Scope.SANDBOXES_WRITE))]
Reader = Annotated[Principal, Depends(require_scopes(Scope.SANDBOXES_READ))]
Uow = Annotated[UnitOfWorkPort, Depends(get_uow)]
Recorder = Annotated[AuditRecorder, Depends(get_audit_recorder)]
ReadRows = Annotated[AuditReadRows, Depends(get_audit_read_rows)]


def get_issue_reports(recorder: Recorder) -> IssueReportService:
    """The service over the app's audit recorder and the outbox (tests override the clock)."""
    clock = SystemClock()
    return IssueReportService(clock, recorder, OutboxEventPublisher(clock))


Reports = Annotated[IssueReportService, Depends(get_issue_reports)]


@router.post(
    "/{sandbox_id}/issues",
    status_code=CREATED,
    response_model=Envelope[IssueReportResponse],
    responses={
        DUPLICATE: {"model": Envelope[IssueReportResponse], "description": DUPLICATE_DESCRIPTION}
    },
    description=REPORT_DESCRIPTION,
)
async def report_sandbox_issue(
    sandbox_id: str,
    body: ReportIssueRequest,
    principal: Writer,
    reports: Reports,
    uow: Uow,
    response: Response,
) -> Envelope[IssueReportResponse]:
    reporter = Reporter(org_id=principal.org_id, key_id=principal.key_id)
    issue = IssueInput(category=body.category, summary=body.summary, detail=body.detail)
    outcome = await reports.report(uow, reporter, sandbox_id, issue)
    if not outcome.created:
        response.status_code = DUPLICATE
    return ok(IssueReportResponse.from_event(outcome.report))


@router.get(
    "/{sandbox_id}/issues",
    response_model=Envelope[list[IssueReportResponse]],
    description=LIST_DESCRIPTION,
)
async def list_sandbox_issues(
    sandbox_id: str,
    principal: Reader,
    _known: KnownQuery,
    reports: Reports,
    uow: Uow,
    reads: ReadRows,
) -> Envelope[list[IssueReportResponse]]:
    rows = await reports.list(uow, principal.org_id, sandbox_id)
    await reads.read(uow, principal, ROUTE_ISSUES)
    return ok([IssueReportResponse.from_event(row) for row in rows])

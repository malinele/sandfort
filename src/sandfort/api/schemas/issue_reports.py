"""Request and response bodies of the B55 issue report (``/v1/sandboxes/{id}/issues``).

The text comes from code running in the sandbox, so it is untrusted. The request refuses what
``services.issue_text`` refuses (control characters other than newline and tab, bidi controls,
invisible characters, a text over its bound before or after redaction) as a 422 naming the
field. The stored text is the redacted one; the service redacts it again when it records it.
"""

from datetime import datetime

from pydantic import BaseModel, Field, ValidationInfo, field_validator

from sandfort.api.schemas.common import RequestModel
from sandfort.domain.events import AuditEvent
from sandfort.domain.issue_report import MAX_DETAIL_CHARS, MAX_SUMMARY_CHARS, IssueCategory
from sandfort.services.issue_text import clean_field, normalise

SUMMARY_DESCRIPTION = (
    f"One line on what was found, 1 to {MAX_SUMMARY_CHARS} characters. Newline and tab are the "
    "only control characters accepted. Secrets that look like Sandfort keys and tokens, bearer "
    "and basic credentials, `SANDFORT_*` pairs, URL userinfo and private key blocks are "
    "replaced with `[redacted]` before the report is stored."
)
DETAIL_DESCRIPTION = (
    f"Steps and evidence, up to {MAX_DETAIL_CHARS} characters, redacted like the summary. "
    "The text is untrusted: it comes from code running in the sandbox."
)
REDACTED_DESCRIPTION = "True when the server replaced at least one secret in the summary or detail."
SHA256_DESCRIPTION = (
    "sha256 hex over the category, the redacted summary and the redacted detail. An identical "
    "report within 24 hours answers 200 with the earlier report."
)


class ReportIssueRequest(RequestModel):
    category: IssueCategory = Field(description="What kind of problem the sandbox found.")
    summary: str = Field(
        min_length=1, max_length=MAX_SUMMARY_CHARS, description=SUMMARY_DESCRIPTION
    )
    detail: str = Field(default="", max_length=MAX_DETAIL_CHARS, description=DETAIL_DESCRIPTION)

    @field_validator("summary", "detail")
    @classmethod
    def _clean(cls, value: str, info: ValidationInfo) -> str:
        """The text in NFC, refused (422) as the service would refuse it."""
        field = str(info.field_name)
        clean_field(value, field)  # also the bound after redaction
        return normalise(value, field)


class IssueReportResponse(BaseModel):
    id: str = Field(description="Id of the audit row that holds the report.")
    sandbox_id: str
    category: IssueCategory
    summary: str
    detail: str
    redacted: bool = Field(description=REDACTED_DESCRIPTION)
    sha256: str = Field(description=SHA256_DESCRIPTION)
    created_at: datetime

    @classmethod
    def from_event(cls, event: AuditEvent) -> "IssueReportResponse":
        details = event.details
        return cls(
            id=event.id,
            sandbox_id=event.target_id or "",
            category=IssueCategory(details["category"]),
            summary=str(details.get("summary", "")),
            detail=str(details.get("detail", "")),
            redacted=bool(details.get("redacted", False)),
            sha256=str(details.get("sha256", "")),
            created_at=event.occurred_at,
        )

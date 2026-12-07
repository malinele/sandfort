"""B162: the docs name the ``issues`` route of the ``audit.read`` row, as the code writes it.

A successful listing of ``GET /v1/sandboxes/{sandbox_id}/issues`` leaves an ``audit.read`` row
with ``route`` ``issues``. The row is per key and hour across all sandboxes, so it does not name
the sandbox. ``docs/governance.md`` and the docstring of ``services/audit_reads.py`` must say so,
and must say that issue reports are readable with ``sandboxes:read`` and by label-scoped keys.
"""

import re
from pathlib import Path

import httpx
from fastapi import FastAPI

from sandfort.api.routes.sandbox_issues import ROUTE_ISSUES
from sandfort.services import audit_reads
from test_issue_reports_api_b55 import (
    all_rows,
    app,
    client,
    create_sandbox,
    issues_path,
    key_pair,
    org_id,
    report,
    send,
)

__all__ = ["app", "client", "key_pair", "org_id"]  # fixtures used by name
ROOT = Path(__file__).resolve().parents[1]
GOVERNANCE = " ".join((ROOT / "docs" / "governance.md").read_text(encoding="utf-8").split())
READ_ROW_BULLET = re.compile(r"writes an `audit\.read` row with `route` \(([^)]*)\)")
READ_ROW_TABLE = re.compile(r"\| `audit\.read` \| ([^|]*) \|")


def test_the_route_value_the_code_writes_is_issues() -> None:
    assert ROUTE_ISSUES == "issues"


async def test_a_listing_row_has_the_route_and_no_sandbox_in_its_details(
    app: FastAPI, client: httpx.AsyncClient, org_id: str, key_pair: tuple[str, str]
) -> None:
    key, _ = key_pair
    sandbox_id = await create_sandbox(client, key)
    await report(client, key, sandbox_id)

    await send(client, "GET", issues_path(sandbox_id), key, status=200)

    [row] = [row for row in await all_rows(app, org_id) if row.action == "audit.read"]
    assert row.details == {"route": "issues"}
    assert sandbox_id not in repr(row.model_dump(mode="json"))


def test_the_governance_audit_section_lists_issues_as_a_read_route() -> None:
    match = READ_ROW_BULLET.search(GOVERNANCE)
    assert match is not None
    for route in ("list", "verify", "issues"):
        assert f"`{route}`" in match.group(1)


def test_the_governance_event_table_names_the_issues_listing() -> None:
    match = READ_ROW_TABLE.search(GOVERNANCE)
    assert match is not None
    assert "issue reports" in match.group(1)
    assert "does not name the sandbox" in match.group(1)


def test_the_governance_issue_section_says_who_may_read_and_what_is_left() -> None:
    section = GOVERNANCE[GOVERNANCE.index("## Issue reports") :]
    section = section[: section.index("## Data retention")]
    assert "readable with `sandboxes:read`" in section
    assert "label-scoped" in section
    assert "does not name the sandbox" in section


def test_the_audit_reads_docstring_names_the_issues_route() -> None:
    doc = " ".join((audit_reads.__doc__ or "").split())
    assert "``list``, ``verify`` or ``issues``" in doc
    assert "``GET /v1/sandboxes/{sandbox_id}/issues``" in doc


def test_the_governance_label_scope_sentence_names_the_audit_routes_only() -> None:
    text = " ".join(GOVERNANCE.split())
    assert "403 on all three routes" not in text
    assert "403 on the three `/v1/audit-events` routes (list, verify, export)" in text
    assert "The issues listing is not refused" in text
    assert "reads the reports of sandboxes inside its labels" in text


def test_the_audit_reads_docstring_says_when_the_issues_row_is_written() -> None:
    doc = " ".join((audit_reads.__doc__ or "").split())
    assert "For list and verify the row is written in its own unit of work" in doc
    assert "The issues listing writes its row after a successful read" in doc
    assert "a refused listing (404) leaves none" in doc
    method = " ".join((audit_reads.AuditReadRows.read.__doc__ or "").split())
    assert "list, verify or issues" in method

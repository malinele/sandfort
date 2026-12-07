"""``sandbox report-issue`` and ``sandbox issues``: file and list issue reports of a sandbox.

Importing this module registers both commands on the ``sandbox`` group (``main`` imports it once,
before the application is built). The text of a report came from code running in the sandbox, so
every value that comes back goes through the sanitiser (:func:`sandfort_cli.output.shown` and
:func:`sandfort_cli.output.clean_strings`) and is never printed raw.
"""

import sys
from collections.abc import Sequence
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any

import typer
from sandfort_sdk import Client, IssueReport, RateLimited, SandfortSDKError
from sandfort_sdk.issues import report_body

from sandfort_cli.config import resolve_settings
from sandfort_cli.output import (
    AppState,
    CliError,
    app_state,
    clean_strings,
    cli_errors,
    print_json,
    print_table,
    reject_empty_name,
    shown,
    utc_cell,
)
from sandfort_cli.refs import resolve_sandbox_id
from sandfort_cli.sandboxes import SANDBOX_METAVAR, SandboxId, ref_errors, sandbox_app
from sandfort_cli.sanitise import caller_key

RETRY_LATER = "rate limited; retry later"
REPORT_LIMIT_LATER = "the report limit was reached; retry later"
DUPLICATE_NOTE = "note: an identical report was already filed in the last 24 hours"
REDACTED_NOTE = "note: the server replaced secrets it recognised in the text with [redacted]"
ISSUE_COLUMNS = ("ID", "CREATED", "CATEGORY", "REDACTED", "SUMMARY")
ISSUE_FREE = ("SUMMARY",)
MAX_RETRY_SHOWN_S = 3600
TEXT_FIELDS = ("category", "summary", "detail")
STDIN_SOURCE = "-"
# Far above the longest text the API takes (2000 characters), only stops a runaway file.
TEXT_FILE_READ_LIMIT = 65536
TEXT_FILE_PROBLEM = "cannot be read"
TEXT_FILE_TOO_BIG = f"is larger than {TEXT_FILE_READ_LIMIT} bytes"
BOTH_SOURCES = "give either {plain} or {file}, not both"
NO_SUMMARY = "give --summary TEXT or --summary-file PATH (- reads stdin)"
BOTH_STDIN = "--summary-file and --detail-file cannot both read stdin"


def open_issue_client() -> Client:
    """A client for these commands, opened without retries.

    A limited report answers 429 with a ``Retry-After`` of up to an hour. The SDK would wait
    (at most 30 s each time) and resend twice, every resend certain to fail, so the command
    reports the first 429 at once.
    """
    settings = resolve_settings()
    return Client(settings.base_url, settings.api_key, max_retries=0)


class IssueCategory(StrEnum):
    """The values ``--category`` accepts (the same six as ``sandfort_sdk.ISSUE_CATEGORIES``)."""

    ISOLATION_ESCAPE = "isolation_escape"
    NETWORK_POLICY = "network_policy"
    CREDENTIAL_EXPOSURE = "credential_exposure"
    RESOURCE_LIMIT = "resource_limit"
    AUDIT_GAP = "audit_gap"
    OTHER = "other"


def hint_for_429(exc: SandfortSDKError | CliError, later: str, within: str) -> str | None:
    """The hint line of a 429: the ``Retry-After`` the server sent, else ``later``."""
    if not isinstance(exc, RateLimited):
        return None
    sent = exc.retry_after_header_s
    if not isinstance(sent, int) or isinstance(sent, bool) or sent <= 0:
        return later
    if sent > MAX_RETRY_SHOWN_S:
        return f"{later} (more than {MAX_RETRY_SHOWN_S} s)"
    return within.format(s=sent)


def rate_limit_hint(exc: SandfortSDKError | CliError) -> str | None:
    """The hint of a 429 from the general per-key limiter (the lookup and the listing)."""
    return hint_for_429(exc, RETRY_LATER, "rate limited; retry in {s} s")


def report_limit_hint(exc: SandfortSDKError | CliError) -> str | None:
    """The hint of a 429 on the report itself, which is the report limit."""
    return hint_for_429(exc, REPORT_LIMIT_LATER, "the report limit was reached; retry in {s} s")


def issue_payload(report: IssueReport) -> dict[str, Any]:
    """The ``--json`` view of one report, every string sanitised."""
    payload = {
        "id": report.id,
        "sandbox_id": report.sandbox_id,
        "category": report.category,
        "summary": report.summary,
        "detail": report.detail,
        "redacted": report.redacted,
        "sha256": report.sha256,
        "created_at": report.created_at.isoformat(),
        "duplicate": report.duplicate,
    }
    cleaned: dict[str, Any] = clean_strings(payload, caller_key())
    return cleaned


def issue_row(report: IssueReport, key: str) -> tuple[str, ...]:
    return (
        shown(report.id, key),
        utc_cell(report.created_at),
        shown(report.category, key),
        "yes" if report.redacted else "no",
        shown(report.summary, key),
    )


def render_issues(state: AppState, reports: Sequence[IssueReport]) -> None:
    """A table (newest first), or one json list."""
    if state.json_output:
        print_json([issue_payload(report) for report in reports])
        return
    key = caller_key()
    print_table(
        "issue reports", ISSUE_COLUMNS, [issue_row(r, key) for r in reports], free=ISSUE_FREE
    )


def checked_body(
    category: IssueCategory, summary: str, detail: str, file_fields: frozenset[str] = frozenset()
) -> dict[str, str]:
    """The request body, or a usage error (exit 2) naming the option, before any request.

    ``file_fields`` names the fields whose text came from a file, so the usage error points at
    ``--<field>-file``.
    """
    try:
        return report_body(category.value, summary, detail)
    except (ValueError, TypeError) as exc:
        field = str(exc).split(" ", 1)[0]
        suffix = "-file" if field in file_fields else ""
        hint = f"--{field}{suffix}" if field in TEXT_FIELDS else None
        raise typer.BadParameter(str(exc), param_hint=hint) from None


def read_text_source(source: str, option: str) -> str:
    """The text of ``--summary-file`` or ``--detail-file``: a path, or ``-`` for stdin.

    The bytes are decoded as UTF-8 with ``surrogateescape``, so a byte that is not UTF-8 reaches
    the SDK check as a refused character (exit 2) and is never echoed. One final newline (or
    ``\\r\\n``) is dropped. Nothing but the option name appears in an error.
    """
    try:
        if source == STDIN_SOURCE:
            raw = sys.stdin.buffer.read(TEXT_FILE_READ_LIMIT + 1)
        else:
            with Path(source).expanduser().open("rb") as handle:
                raw = handle.read(TEXT_FILE_READ_LIMIT + 1)
    except (OSError, ValueError, AttributeError):
        raise typer.BadParameter(TEXT_FILE_PROBLEM, param_hint=option) from None
    if len(raw) > TEXT_FILE_READ_LIMIT:
        raise typer.BadParameter(TEXT_FILE_TOO_BIG, param_hint=option)
    text = raw.decode("utf-8", errors="surrogateescape")
    for ending in ("\r\n", "\n"):
        if text.endswith(ending):
            return text.removesuffix(ending)
    return text


def text_from(
    plain: str | None, file: str | None, *, option: str, default: str | None
) -> tuple[str, bool]:
    """The text of one field and whether it came from a file; a usage error for both or none."""
    if plain is not None and file is not None:
        message = BOTH_SOURCES.format(plain=option, file=f"{option}-file")
        raise typer.BadParameter(message, param_hint=f"{option}-file")
    if file is not None:
        return read_text_source(file, f"{option}-file"), True
    if plain is not None:
        return plain, False
    if default is None:
        raise typer.BadParameter(NO_SUMMARY, param_hint=option)
    return default, False


@sandbox_app.command("report-issue")
def report_issue(
    ctx: typer.Context,
    sandbox_id: SandboxId,
    category: Annotated[
        IssueCategory,
        typer.Option("--category", help="What kind of problem the sandbox found."),
    ],
    summary: Annotated[
        str | None,
        typer.Option("--summary", help="One line, 1 to 200 characters.", metavar="TEXT"),
    ] = None,
    detail: Annotated[
        str | None,
        typer.Option("--detail", help="Steps and evidence, up to 2000 characters.", metavar="TEXT"),
    ] = None,
    summary_file: Annotated[
        str | None,
        typer.Option(
            "--summary-file", help="Read the summary from PATH (- is stdin).", metavar="PATH"
        ),
    ] = None,
    detail_file: Annotated[
        str | None,
        typer.Option(
            "--detail-file", help="Read the detail from PATH (- is stdin).", metavar="PATH"
        ),
    ] = None,
) -> None:
    """Report an isolation or policy problem found in a sandbox.

    The report becomes one audit row of the org and prints its id. Secrets the server
    recognises are replaced with a redaction marker. An identical report filed in the last 24
    hours returns the earlier one. A sandbox may file 10 reports and a key 30 per hour. The
    report is sent once and a 429 is shown at once, with no retry.

    Evidence that holds a secret belongs in --detail-file (a path, or - for stdin), not in an
    argument: arguments stay in shell history and in the process list.
    """
    reject_empty_name(sandbox_id, SANDBOX_METAVAR)
    if summary_file == STDIN_SOURCE and detail_file == STDIN_SOURCE:
        raise typer.BadParameter(BOTH_STDIN, param_hint="--detail-file")
    summary_text, summary_from_file = text_from(
        summary, summary_file, option="--summary", default=None
    )
    detail_text, detail_from_file = text_from(detail, detail_file, option="--detail", default="")
    from_files = {
        name
        for name, used in (("summary", summary_from_file), ("detail", detail_from_file))
        if used
    }
    body = checked_body(category, summary_text, detail_text, frozenset(from_files))
    with ref_errors(), open_issue_client() as client:
        ref = resolve_sandbox_id(client, sandbox_id)
        with cli_errors(hint=rate_limit_hint):
            sandbox = client.get(ref)
        with cli_errors(hint=report_limit_hint):
            report = sandbox.issues.report(body["category"], body["summary"], body["detail"])
    if app_state(ctx).json_output:
        print_json(issue_payload(report))
        return
    typer.echo(shown(report.id, caller_key()))
    if report.duplicate:
        typer.echo(DUPLICATE_NOTE, err=True)
    if report.redacted:
        typer.echo(REDACTED_NOTE, err=True)


@sandbox_app.command("issues")
def list_issues(ctx: typer.Context, sandbox_id: SandboxId) -> None:
    """List the issue reports of a sandbox, newest first (at most 200)."""
    reject_empty_name(sandbox_id, SANDBOX_METAVAR)
    with ref_errors(), open_issue_client() as client:
        ref = resolve_sandbox_id(client, sandbox_id)
        with cli_errors(hint=rate_limit_hint):
            reports = client.get(ref).issues.list()
    render_issues(app_state(ctx), reports)

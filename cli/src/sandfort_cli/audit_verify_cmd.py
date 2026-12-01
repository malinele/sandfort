"""The ``audit verify-head`` command: its checks and output helpers.

The reason table lives in ``sandfort_cli.audit_verify_reasons`` and is re-exported here, and the
file reading helpers live in ``sandfort_cli.audit_verify_read``.

``register_verify_head`` adds the command to the ``audit`` group of ``sandfort_cli.audit``.
"""

import base64
import binascii
import hashlib
from pathlib import Path
from typing import Annotated, Any

import typer
from sandfort_sdk.audit_export import (
    REASON_CHAIN_BREAK,
    REASON_CONTENT_MISMATCH,
    REASON_MALFORMED_ROW,
    REASON_NO_TRAILER,
    REASON_TRUNCATED,
    REASON_UNCHAINED,
    ExportVerification,
    export_result,
)
from sandfort_sdk.audit_head import HeadVerification, check_head
from sandfort_sdk.audit_since_head import SinceWatch, apply_max_age

from sandfort_cli.audit_head_state import load_since_head, max_age_option, save_head, saved_line
from sandfort_cli.audit_verify_read import (
    NO_TRAILER,
    LineFormat,
    SingleValueCommand,
    read_export,
)
from sandfort_cli.audit_verify_reasons import FILE_REASONS, LINE_REASONS, REASONS
from sandfort_cli.audit_verify_status import (
    filtered_note,
    org_policy,
    proof_line,
    server_public_key,
    unbound_org_note,
)
from sandfort_cli.output import (
    AppState,
    CliError,
    app_state,
    clean_strings,
    cli_errors,
    print_fields,
    print_json,
    shown,
)
from sandfort_cli.sanitise import caller_key

EXIT_BROKEN_CHAIN = 3  # same as `audit-verify` of the admin CLI
EXIT_USAGE = 2
KEY_BYTES = 32
FINGERPRINT_CHARS = 16  # hex characters of sha256(raw public key)
LEGACY_NOTE = (
    "note: legacy head: content not bound (the head signs the last row only; rows above it "
    "were not checked against it)"
)
UNCHAINED_TAIL = "not checked; the server-side check covers them: sandfort audit verify"
UNCHAINED_ONE = f"note: 1 row carries no hash and was {UNCHAINED_TAIL}"
UNCHAINED_MANY = "note: {count} rows carry no hash and were " + UNCHAINED_TAIL
HINT_REASONS = frozenset({REASON_CONTENT_MISMATCH, REASON_MALFORMED_ROW, REASON_NO_TRAILER})
NONE_CELL = "-"
STANDARD_TO_URLSAFE = str.maketrans("+/", "-_")


def cell(value: object) -> str:
    """One server value for a table cell: sanitised; ``-`` when absent or empty."""
    return NONE_CELL if value is None else shown(value, caller_key()) or NONE_CELL


def key_fingerprint(public_key: str) -> str | None:
    """The first 16 hex characters of sha256 over the raw key; ``None`` when not a 32-byte key
    in urlsafe base64."""
    text = public_key.strip().translate(STANDARD_TO_URLSAFE)
    try:
        padded = (text + "=" * (-len(text) % 4)).encode("ascii")
        raw = base64.b64decode(padded, altchars=b"-_", validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError):
        return None
    if len(raw) != KEY_BYTES:
        return None
    return hashlib.sha256(raw).hexdigest()[:FINGERPRINT_CHARS]


def format_hint(result: HeadVerification, line_format: LineFormat | None) -> str | None:
    """The line-ending / BOM hint for a failure that such a change explains; else ``None``."""
    if line_format is None or result.ok or result.reason not in HINT_REASONS:
        return None
    return line_format.hint()


def head_payload(result: HeadVerification) -> dict[str, Any]:
    """The json document: the head fields, plus the file checks for an export verification."""
    key = result.public_key
    payload: dict[str, Any] = {
        "ok": result.ok,
        "row_id": result.row_id,
        "entry_hash": result.entry_hash,
        "public_key": key,
        "reason": result.reason,
        "fingerprint": None if key is None else key_fingerprint(key),
        "signed_at": None if result.signed_at is None else result.signed_at.isoformat(),
        "org_id": result.org_id,
    }
    if isinstance(result, ExportVerification):
        payload["rows_checked"] = result.rows
        payload["first_break"] = result.first_break
        payload["unchained"] = result.unchained
        payload["content_bound"] = result.content_bound
        payload["filtered"] = result.filtered
        payload["unfiltered"] = result.unfiltered
        if result.filters is not None:
            payload["filters"] = dict(result.filters)
        if result.bad_line is not None:
            payload["bad_line"] = result.bad_line
        if result.new_rows is not None:
            payload["previous_rows"] = result.previous_rows
            payload["new_rows"] = result.new_rows
        if result.since_ok is not None:
            payload["continues_since_head"] = result.since_ok
    cleaned: dict[str, Any] = clean_strings(payload, caller_key())
    return cleaned


def head_fields(result: HeadVerification) -> dict[str, str]:
    """The table fields: the json fields, without ``unchained`` (it has its own note) and
    ``first_break`` when there is none."""
    payload = head_payload(result)
    fields = {
        name: cell(value) for name, value in payload.items() if name not in {"unchained", "filters"}
    }
    fields["ok"] = str(result.ok).lower()
    for name in ("content_bound", "filtered", "unfiltered", "continues_since_head"):
        if name in payload:
            fields[name] = str(payload[name]).lower()
    if payload.get("first_break") is None:
        fields.pop("first_break", None)
    return fields


def failure_line(result: HeadVerification) -> str:
    """``error: ... not verified (<reason>): <explanation>``, naming the rows involved."""
    reason = result.reason or "signature"
    detail = ""
    if isinstance(result, ExportVerification) and reason == REASON_TRUNCATED:
        detail = f" (head row {cell(result.row_id)}, last row {cell(result.last_row_id)})"
    elif isinstance(result, ExportVerification) and reason == REASON_CHAIN_BREAK:
        detail = f" (first break at row {cell(result.first_break)})"
    elif isinstance(result, ExportVerification) and reason in LINE_REASONS:
        detail = f" (line {cell(result.bad_line)})"
    subject = "export" if reason in FILE_REASONS else "head"
    return f"error: {subject} not verified ({reason}): {REASONS.get(reason, '')}{detail}"


def unchained_note(count: int) -> str:
    return UNCHAINED_ONE if count == 1 else UNCHAINED_MANY.format(count=count)


def render_head(
    state: AppState,
    result: HeadVerification,
    line_format: LineFormat | None = None,
    expected_org: str | None = None,
) -> None:
    hint = format_hint(result, line_format)
    if state.json_output:
        print_json({**head_payload(result), **({} if hint is None else {"hint": hint})})
    else:
        print_fields("audit head", head_fields(result), folded=("entry_hash", "public_key"))
    if (
        isinstance(result, ExportVerification)
        and result.unchained
        and result.reason != REASON_UNCHAINED
    ):
        typer.echo(unchained_note(result.unchained), err=True)
    if isinstance(result, ExportVerification) and result.ok and not result.content_bound:
        typer.echo(LEGACY_NOTE, err=True)
    if isinstance(result, ExportVerification) and result.filtered:
        typer.echo(filtered_note(result), err=True)
    if result.ok and not state.json_output:
        typer.echo(proof_line(result, expected_org), err=True)
    if not result.ok and not state.json_output:
        typer.echo(failure_line(result), err=True)
        if hint is not None:
            typer.echo(f"hint: {hint}", err=True)


def verify_head_command(
    ctx: typer.Context,
    file: Annotated[
        Path,
        typer.Argument(metavar="<file>", help="An audit export file; - reads standard input."),
    ],
    public_key: Annotated[
        str | None,
        typer.Option(
            "--public-key",
            help="Ed25519 public key, 32 bytes in urlsafe or standard base64; default: "
            "audit_public_key of the server (read from /v1/status, no login needed).",
        ),
    ] = None,
    head_only: Annotated[
        bool,
        typer.Option("--head-only", help="Check only the trailer's signature, not the rows."),
    ] = False,
    allow_unchained: Annotated[
        bool,
        typer.Option(
            "--allow-unchained",
            help="Accept rows without a hash (default: they fail the check as unchained_rows).",
        ),
    ] = False,
    previous: Annotated[
        Path | None,
        typer.Option(
            "--previous",
            metavar="<file>",
            help="An earlier export of the same org: its event lines must be an exact prefix "
            "of this file's (not_a_continuation otherwise); the new rows are counted.",
        ),
    ] = None,
    expect_org: Annotated[
        str | None,
        typer.Option(
            "--expect-org",
            metavar="<org_id>",
            help="The org the signed head must name (expected_org_mismatch otherwise, also "
            "when the head names none).",
        ),
    ] = None,
    require_complete: Annotated[
        bool,
        typer.Option(
            "--require-complete",
            help="Accept only a head marked unfiltered (round 109 servers): fail a filtered "
            "export as filtered_export and a head with neither marker as completeness_unknown.",
        ),
    ] = False,
    any_org: Annotated[
        bool,
        typer.Option(
            "--any-org",
            help="Accept a signed head of any org on purpose (no org check, no deprecation "
            "note). Without --expect-org or --any-org the next minor refuses to run.",
        ),
    ] = False,
    since_head: Annotated[
        Path | None,
        typer.Option(
            "--since-head",
            metavar="<file>",
            help="A head saved by --save-head: this export must still hold its row with the "
            "same hash, be dated no earlier and bind its content (not_a_continuation otherwise).",
        ),
    ] = None,
    save_head_file: Annotated[
        Path | None,
        typer.Option(
            "--save-head",
            metavar="<file>",
            help="After a passing check, save the head (row id, entry hash, signed_at, org) "
            "for a later --since-head; replaces the file.",
        ),
    ] = None,
    max_age: Annotated[
        str | None,
        typer.Option(
            "--max-age",
            metavar="<duration>",
            help="Fail a head signed longer ago (stale_head): seconds, or 90s, 15m, 6h, 2d.",
        ),
    ] = None,
    allow_legacy_head: Annotated[
        bool,
        typer.Option(
            "--allow-legacy-head",
            help="Accept a signed head that binds no content (beta.65 and beta.66 exports); "
            "default: it fails as not_content_bound.",
        ),
    ] = False,
) -> None:
    """Verify an export file against its signed audit_head trailer line.

    Checks the Ed25519 signature and signed_at of the trailer; then, when the head binds the
    content (servers from round 63 on), that the file's event lines are the ones the server
    signed: their SHA-256, count and first row (content_mismatch, count_mismatch,
    first_row_mismatch); then that every row has an id, occurred_at, org_id and action and the
    head's org_id, that the last row is the row the head names with the head's hash, that every
    row's prev_hash is the hash of the row before it, and that every row carries a hash
    (--head-only checks the signature alone). With --previous, the earlier export's event
    lines must be an exact prefix of this file's, and the new rows are counted. With
    --since-head <file> (saved by an earlier --save-head <file>), the head row saved there must
    still be in this file with the same hash, and this head not dated before it: that pins one
    row and, unlike --previous, does not bind the bytes of the earlier rows, so --previous is the
    stronger evidence. A legacy head (--allow-legacy-head) never counts: its lines are unsigned.
    With --max-age <duration>, a head signed longer ago fails as stale_head. With --save-head
    <file>, a passing check saves its head there. With --expect-org <org_id>, the signed head
    must name that org (expected_org_mismatch otherwise).
    The server signs every org's heads with one key, so without it a genuine export of another
    org verifies, org_id in the output says whose, and a note on stderr says that the next minor
    requires --expect-org or --any-org (--any-org accepts any org on purpose, without the note).

    A head marked filtered (an export with a from, to, request_id or outcome filter) binds the
    content, but the file is not the complete log and its rows need not be a contiguous run, so
    the linkage between neighbouring rows is not checked and the output prints the signed
    filters. An export without any filter is marked unfiltered. With --require-complete only that
    marker passes: a filtered export fails as filtered_export, and a head with neither marker
    (signed before round 109) as completeness_unknown (exit 3). On success a line states what
    was proven and what not (the age of signed_at is shown; keyed row hashes are not).

    A signed head of beta.65 or beta.66 binds no content and fails as not_content_bound (exit 3).
    --allow-legacy-head accepts it: such a head binds only the LAST row (legacy head: content
    not bound, noted on stderr), rows before the last can then be replaced or removed by someone
    who rewrites prev_hash and hash consistently, and an older genuinely signed export still
    verifies (check signed_at). Row hashes are keyed, so even with a bound head a server that
    signs a fabricated export verifies, and only the server-side verification proves the keyed
    hashes and the full chain: `sandfort audit verify` (admin: `audit-verify`).

    Exit 0 when every check passes, 3 when one fails (the reason is shown; a file with a
    trailer and no rows under it is exit 3 truncated, as are a malformed row, a row without a
    hash, a trailer that is not the last line, and a file with rows but no usable trailer), 2
    when the file or --previous is unreadable, empty, or has neither a usable trailer nor any
    valid row (a --previous without event rows is refused too), or when a public key is missing
    or unusable. A file named - is read from standard input. A file whose line endings were
    converted (CRLF) or that starts with a BOM fails as content_mismatch, with a hint: verify an
    export byte for byte as downloaded. The trailer's own public_key is never
    trusted on its own: the key comes from --public-key or from the server status.
    """
    state = app_state(ctx)
    expected_org = None if expect_org is None else expect_org.strip()
    with cli_errors(EXIT_USAGE):
        org = org_policy(expected_org, any_org)
        max_age_s = max_age_option(max_age)
        since = None if since_head is None else SinceWatch(load_since_head(since_head))
        for flag, given in (
            ("--previous", previous is not None),
            ("--since-head", since_head is not None),
            ("--require-complete", require_complete),
        ):
            if head_only and given:
                raise CliError(
                    f"{flag} needs the rows: do not combine it with --head-only", client=True
                )
        line_format = LineFormat(since)
        scan = read_export(file, previous, line_format)
        if public_key is not None and key_fingerprint(public_key) is None:
            raise CliError("--public-key must be 32 bytes in urlsafe base64", client=True)
    key = public_key.strip() if public_key is not None else server_public_key()
    with cli_errors(EXIT_USAGE):
        try:
            if head_only:
                if scan.head is None:
                    name = NO_TRAILER.format(name=shown(str(file), caller_key()))
                    detail = shown(scan.trailer_error or "", caller_key())
                    raise CliError(f"{name} ({detail})", client=True)
                result: HeadVerification = apply_max_age(
                    check_head(
                        scan.head,
                        key,
                        expected_org_id=org,
                        require_content_bound=not allow_legacy_head,
                    ),
                    max_age_s,
                )
            else:
                result = export_result(
                    scan,
                    key,
                    allow_unchained=allow_unchained,
                    expected_org_id=org,
                    require_unfiltered=require_complete,
                    require_content_bound=not allow_legacy_head,
                    since=since,
                    max_age_s=max_age_s,
                )
        except ValueError as exc:
            raise CliError(shown(str(exc), caller_key()), client=True) from None
    if expected_org is None and not any_org:
        typer.echo(unbound_org_note(), err=True)
    render_head(state, result, line_format, expected_org)
    if not result.ok:
        raise typer.Exit(EXIT_BROKEN_CHAIN)
    if save_head_file is not None:
        with cli_errors(EXIT_USAGE):
            save_head(save_head_file, result)
        typer.echo(saved_line(save_head_file, result), err=True)


def register_verify_head(app: typer.Typer) -> None:
    """Add ``verify-head`` to the ``audit`` command group ``app``."""
    app.command("verify-head", cls=SingleValueCommand)(verify_head_command)

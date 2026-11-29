"""CLI round 109 (B59): `audit verify-head` names the filters of a window export.

A head marked filtered (any of from, to, request_id or outcome) verifies with exit 0, but the note
and the success line print the signed bounds and say that the file is not the complete log.
``--require-complete`` turns a filtered export into exit 3 with reason ``filtered_export``, and a
head with neither the ``filtered`` nor the ``unfiltered`` marker (signed before round 109, also for
a from or to export) into exit 3 with reason ``completeness_unknown``: it fails closed.
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python" / "src"))
sys.path.insert(0, str(ROOT / "cli" / "src"))

from sandfort_cli.audit_verify_cmd import REASONS  # noqa: E402

from test_cli_audit_r63 import (  # noqa: E402
    EXIT_FAILED,
    EXIT_USAGE,
    chain,
    head,
    invoke,
    profile,
    reason_of,
    signer,
    verify,
    write,
)

FROM = "2026-11-01T00:00:00+00:00"
TO = "2026-11-11T03:30:00+00:00"
WINDOW = {"from": FROM, "to": TO}
MARKED = {"filtered": True, "filters": WINDOW}
UNFILTERED = {"unfiltered": True}
NOT_COMPLETE = "not the complete log"
UNKNOWN = (
    "and completeness: the head carries neither a filtered nor an unfiltered marker "
    "(signed before round 109)"
)
MARKER_PROVEN = "the unfiltered marker (the server made the export without a filter)"
__all__ = ["profile", "signer", "write"]  # fixtures re-used from the round 63 module


def window_file(private_key, put):
    rows = chain(3)
    return put(rows, head(private_key, rows, pre=MARKED))


def success_line(result):
    return next(line for line in result.stderr.splitlines() if line.startswith("verified:"))


def note_line(result):
    return next(line for line in result.stderr.splitlines() if line.startswith("note: filtered"))


def test_a_window_export_exits_0_and_the_success_line_names_the_bounds(signer, write):
    result = verify(window_file(signer, write), signer)

    assert result.exit_code == 0, result.output
    line = success_line(result)
    assert f"from={FROM}" in line and f"to={TO}" in line
    assert NOT_COMPLETE in line
    assert "linkage between neighbouring rows" not in line.split("; not verified:")[0]


def test_the_filtered_note_names_the_four_filters_and_prints_the_bounds(signer, write):
    result = verify(window_file(signer, write), signer)

    note = note_line(result)
    assert note == (
        f"note: filtered export (from={FROM}, to={TO}): an export with a from, to, request_id "
        f"or outcome filter is {NOT_COMPLETE}, and the linkage between neighbouring rows was "
        "not checked"
    )


def complete_file(private_key, put):
    rows = chain(3)
    return put(rows, head(private_key, rows, pre=UNFILTERED))


def test_an_unfiltered_export_names_the_signed_marker_in_the_success_line(signer, write):
    result = verify(complete_file(signer, write), signer)

    assert result.exit_code == 0, result.output
    line = success_line(result)
    assert MARKER_PROVEN in line.split("; not verified:")[0]
    assert NOT_COMPLETE not in result.stderr and UNKNOWN not in line
    assert "note: filtered" not in result.stderr


def test_an_unmarked_head_says_that_completeness_is_not_known(signer, write):
    rows = chain(3)

    result = verify(write(rows, head(signer, rows)), signer)

    assert result.exit_code == 0, result.output
    line = success_line(result)
    assert line.endswith(UNKNOWN)
    assert MARKER_PROVEN not in line and NOT_COMPLETE not in line


def test_require_complete_exits_3_with_reason_filtered_export(signer, write):
    path = window_file(signer, write)

    result = verify(path, signer, "--require-complete")
    as_json = verify(path, signer, "--require-complete", as_json=True)

    assert result.exit_code == EXIT_FAILED, result.output
    assert "error: export not verified (filtered_export): " in result.stderr
    assert as_json.exit_code == EXIT_FAILED
    assert reason_of(as_json) == "filtered_export"
    document = json.loads(as_json.stdout)
    assert document["ok"] is False and document["filters"] == WINDOW


def test_require_complete_passes_an_export_marked_unfiltered(signer, write):
    result = verify(complete_file(signer, write), signer, "--require-complete")

    assert result.exit_code == 0, result.output


def test_require_complete_fails_a_head_with_neither_marker(signer, write):
    # B59 follow-up: a server before round 109 signed a `to` export with no marker, so the
    # absence of `filtered` proves nothing. --require-complete fails closed on it.
    rows = chain(3)
    path = write(rows, head(signer, rows))

    result = verify(path, signer, "--require-complete")
    as_json = verify(path, signer, "--require-complete", as_json=True)

    assert result.exit_code == EXIT_FAILED, result.output
    assert "error: export not verified (completeness_unknown): " in result.stderr
    assert reason_of(as_json) == "completeness_unknown"
    assert json.loads(as_json.stdout)["unfiltered"] is False


def test_json_output_reports_the_unfiltered_marker(signer, write):
    as_json = verify(complete_file(signer, write), signer, as_json=True)

    document = json.loads(as_json.stdout)
    assert document["unfiltered"] is True and document["filtered"] is False
    assert "filters" not in document


def test_require_complete_with_head_only_is_a_usage_error(signer, write):
    result = verify(window_file(signer, write), signer, "--head-only", "--require-complete")

    assert result.exit_code == EXIT_USAGE
    assert "--require-complete" in result.output


def test_json_output_reports_the_filters_of_a_window_export(signer, write):
    as_json = verify(window_file(signer, write), signer, as_json=True)

    document = json.loads(as_json.stdout)
    assert as_json.exit_code == 0
    assert document["filtered"] is True and document["filters"] == WINDOW


def test_the_reason_table_explains_filtered_export():
    assert REASONS["filtered_export"] == (
        "the signed head marks the export filtered by from, to, request_id or outcome, so it is "
        "not the complete log (--require-complete)"
    )


def test_the_reason_table_explains_completeness_unknown():
    assert REASONS["completeness_unknown"] == (
        "the signed head carries neither a filtered nor an unfiltered marker (a server before "
        "round 109 signed it, also for a from or to export), so it does not say whether the "
        "export is the complete log (--require-complete)"
    )


def test_help_documents_require_complete_and_the_four_filters():
    result = invoke(["audit", "verify-head", "--help"])
    text = " ".join(result.output.replace("│", " ").replace("┃", " ").split())

    assert result.exit_code == 0

    assert "--require-complete" in text
    assert (
        "A head marked filtered (an export with a from, to, request_id or outcome filter)" in text
    )
    assert (
        "and a head with neither marker (signed before round 109) as completeness_unknown" in text
    )

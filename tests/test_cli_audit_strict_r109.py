"""CLI round 109 (B60): `audit verify-head` stops failing open.

Without --expect-org the command still checks no org, but prints a deprecation note on stderr
(the next minor requires --expect-org unless --any-org); --any-org silences it. A signed, dated
head without a content binding (beta.65, beta.66) exits 3 as not_content_bound unless
--allow-legacy-head. Kept apart from test_cli_audit_r63.py, which is over the line limit.
"""

# ruff: noqa: F811  (the fixtures imported from test_cli_audit_r63 are used by name)

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python" / "src"))
sys.path.insert(0, str(ROOT / "cli" / "src"))

from sandfort_cli.audit_verify_cmd import REASONS  # noqa: E402

from test_cli_audit_r63 import (  # noqa: E402, F401  (fixtures are used by name)
    EXIT_FAILED,
    EXIT_USAGE,
    chain,
    head,
    legacy_head,
    profile,
    signer,
    verify,
    write,
)

DEPRECATION = "--expect-org"
NEXT_MINOR = "0.2.0"


def deprecation_lines(result):
    return [line for line in result.stderr.splitlines() if line.startswith("note: no --expect-org")]


def test_without_expect_org_a_deprecation_note_goes_to_stderr(signer, write):
    rows = chain(3)

    result = verify(write(rows, head(signer, rows)), signer)

    assert result.exit_code == 0, result.output
    (note,) = deprecation_lines(result)
    assert DEPRECATION in note and "--any-org" in note and NEXT_MINOR in note
    assert "note:" not in result.stdout


def test_the_note_is_on_stderr_in_json_mode_too(signer, write):
    rows = chain(3)

    result = verify(write(rows, head(signer, rows)), signer, as_json=True)

    assert json.loads(result.stdout)["ok"] is True
    assert len(deprecation_lines(result)) == 1


def test_any_org_silences_the_note_and_accepts_any_org(signer, write):
    rows = chain(3)

    result = verify(write(rows, head(signer, rows)), signer, "--any-org")

    assert result.exit_code == 0, result.output
    assert deprecation_lines(result) == []


def test_expect_org_has_no_note(signer, write):
    rows = chain(3)

    result = verify(write(rows, head(signer, rows)), signer, "--expect-org", "org_1")

    assert result.exit_code == 0, result.output
    assert deprecation_lines(result) == []


def test_any_org_and_expect_org_together_are_a_usage_error(signer, write):
    rows = chain(3)

    result = verify(write(rows, head(signer, rows)), signer, "--any-org", "--expect-org", "org_1")

    assert result.exit_code == EXIT_USAGE
    assert "--any-org" in result.stderr


def test_a_legacy_unbound_head_exits_3_as_not_content_bound(signer, write):
    rows = chain(3)

    result = verify(write(rows, legacy_head(signer, 3)), signer, "--expect-org", "org_1")

    assert result.exit_code == EXIT_FAILED, result.output
    assert "head not verified (not_content_bound)" in result.stderr
    assert "--allow-legacy-head" in result.stderr


def test_the_head_only_check_also_refuses_an_unbound_head(signer, write):
    rows = chain(3)

    result = verify(write(rows, legacy_head(signer, 3)), signer, "--head-only", "--any-org")

    assert result.exit_code == EXIT_FAILED
    assert "not_content_bound" in result.stderr


def test_allow_legacy_head_accepts_it_with_the_legacy_note(signer, write):
    rows = chain(3)

    result = verify(
        write(rows, legacy_head(signer, 3)),
        signer,
        "--expect-org",
        "org_1",
        "--allow-legacy-head",
        as_json=True,
    )

    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["content_bound"] is False
    assert "legacy head: content not bound" in result.stderr


def test_the_reason_table_explains_not_content_bound():
    assert "--allow-legacy-head" in REASONS["not_content_bound"]
    assert "beta.65" in REASONS["not_content_bound"]


def test_the_help_names_the_new_options():
    from test_cli_audit_r63 import invoke

    result = invoke(["audit", "verify-head", "--help"])

    assert "--any-org" in result.stdout and "--allow-legacy-head" in result.stdout

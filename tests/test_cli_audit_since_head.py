# ruff: noqa: F401, F811, I001
"""CLI round 113 (B84): `audit verify-head --save-head`, `--since-head` and `--max-age`.

``--save-head FILE`` writes the verified head (row id, entry hash, signed_at, org) after a passing
check; ``--since-head FILE`` checks that the file under test still holds that row with that hash
and is not dated before it (``not_a_continuation`` otherwise); ``--max-age`` fails a head signed
longer ago as ``stale_head``.
"""

import json
from datetime import UTC, datetime, timedelta

import pytest

from tests.test_cli_audit_r63 import (
    EXIT_FAILED,
    EXIT_USAGE,
    chain,
    b64,
    compact,
    head,
    invoke,
    legacy_head,
    profile,
    public_text,
    reason_of,
    router,
    row,
    signer,
    verify,
    write,
)


def hours_ago(hours: float) -> str:
    return (datetime.now(UTC) - timedelta(hours=hours)).isoformat(timespec="seconds")


def first_check(write, signer, tmp_path, rows=3, age_hours=2.0):
    """A passing check that saves its head; returns the state file."""
    state = tmp_path / "head.json"
    rows_ = chain(rows)
    result = verify(
        write(rows_, head(signer, rows_, signed_at=hours_ago(age_hours))),
        signer,
        "--save-head",
        str(state),
    )
    assert result.exit_code == 0, result.output
    return state


def test_save_head_writes_the_verified_head(signer, write, tmp_path):
    state = first_check(write, signer, tmp_path)

    saved = json.loads(state.read_text())
    assert saved["row_id"] == "aud_003"
    assert saved["entry_hash"] == chain(3)[-1]["hash"]
    assert saved["org_id"] == "org_1"
    assert datetime.fromisoformat(saved["signed_at"]).utcoffset() is not None


def test_save_head_says_so_on_stderr(signer, write, tmp_path):
    rows = chain(3)
    state = tmp_path / "head.json"
    result = verify(
        write(rows, head(signer, rows, signed_at=hours_ago(1))), signer, "--save-head", str(state)
    )
    assert "saved head" in result.stderr and "aud_003" in result.stderr


def test_a_failed_check_saves_nothing(signer, write, tmp_path):
    rows = chain(3)
    state = tmp_path / "head.json"
    state.write_text('{"keep":"me"}')
    broken = [*rows[:2], row(3, hash="ab" * 32)]
    result = verify(write(broken, head(signer, rows)), signer, "--save-head", str(state))
    assert result.exit_code == EXIT_FAILED
    assert state.read_text() == '{"keep":"me"}'


def test_a_new_file_is_not_created_by_a_failed_check(signer, write, tmp_path):
    rows = chain(3)
    state = tmp_path / "head.json"
    broken = [*rows[:2], row(3, hash="ab" * 32)]
    verify(write(broken, head(signer, rows)), signer, "--save-head", str(state))
    assert not state.exists()


def test_since_head_passes_on_a_longer_export(signer, write, tmp_path):
    state = first_check(write, signer, tmp_path)
    rows = chain(5)

    result = verify(
        write(rows, head(signer, rows, signed_at=hours_ago(0))),
        signer,
        "--since-head",
        str(state),
        as_json=True,
    )

    assert result.exit_code == 0, result.output
    document = json.loads(result.stdout)
    assert document["ok"] is True and document["continues_since_head"] is True


def test_since_head_text_output_says_what_was_proven(signer, write, tmp_path):
    state = first_check(write, signer, tmp_path)
    rows = chain(5)
    result = verify(
        write(rows, head(signer, rows, signed_at=hours_ago(0))), signer, "--since-head", str(state)
    )
    assert result.exit_code == 0, result.output
    assert "saved head's row" in result.stderr


def test_since_head_fails_when_the_head_row_was_rewritten(signer, write, tmp_path):
    state = first_check(write, signer, tmp_path)
    rows = [*chain(2), row(3, hash="cd" * 32)]

    result = verify(
        write(rows, head(signer, rows, signed_at=hours_ago(0))),
        signer,
        "--since-head",
        str(state),
        as_json=True,
    )

    assert result.exit_code == EXIT_FAILED
    assert reason_of(result) == "not_a_continuation"
    assert json.loads(result.stdout)["continues_since_head"] is False


def test_since_head_never_continues_a_legacy_head(signer, write, tmp_path):
    # A head without a content binding signs the last row only: the lines are unsigned, so a
    # saved row could have been spliced in. --allow-legacy-head does not make it a continuation.
    state = first_check(write, signer, tmp_path)
    rows = chain(5)
    legacy = legacy_head(signer, 5)
    legacy.pop("signature"), legacy.pop("hmac")
    legacy["signed_at"] = hours_ago(0)
    legacy["signature"] = b64(signer.sign(compact(legacy).encode()))
    legacy["hmac"] = "f" * 64
    path = write(rows, legacy)

    plain = verify(path, signer, "--allow-legacy-head")
    assert plain.exit_code == 0, plain.output  # the same file passes without --since-head
    result = verify(path, signer, "--allow-legacy-head", "--since-head", str(state), as_json=True)

    assert result.exit_code == EXIT_FAILED
    assert reason_of(result) == "not_a_continuation"
    assert json.loads(result.stdout)["continues_since_head"] is False


def test_since_head_failure_text_names_the_saved_head(signer, write, tmp_path):
    state = first_check(write, signer, tmp_path)
    rows = chain(2)
    result = verify(
        write(rows, head(signer, rows, signed_at=hours_ago(0))), signer, "--since-head", str(state)
    )
    assert result.exit_code == EXIT_FAILED
    assert "not_a_continuation" in result.stderr and "--since-head" in result.stderr


def test_since_head_fails_for_a_head_dated_before_the_saved_one(signer, write, tmp_path):
    state = first_check(write, signer, tmp_path, age_hours=1)
    rows = chain(5)
    result = verify(
        write(rows, head(signer, rows, signed_at=hours_ago(3))), signer, "--since-head", str(state)
    )
    assert result.exit_code == EXIT_FAILED and "not_a_continuation" in result.stderr


def test_save_and_since_may_name_the_same_file(signer, write, tmp_path):
    state = first_check(write, signer, tmp_path)
    rows = chain(5)
    result = verify(
        write(rows, head(signer, rows, signed_at=hours_ago(0))),
        signer,
        "--since-head",
        str(state),
        "--save-head",
        str(state),
    )
    assert result.exit_code == 0, result.output
    assert json.loads(state.read_text())["row_id"] == "aud_005"


def test_the_same_state_does_not_continue_an_older_export_later(signer, write, tmp_path):
    state = first_check(write, signer, tmp_path, rows=5)
    rows = chain(3)
    result = verify(
        write(rows, head(signer, rows, signed_at=hours_ago(0))), signer, "--since-head", str(state)
    )
    assert result.exit_code == EXIT_FAILED


def test_a_missing_or_malformed_state_file_is_a_usage_error(signer, write, tmp_path):
    rows = chain(3)
    path = write(rows, head(signer, rows, signed_at=hours_ago(1)))
    missing = verify(path, signer, "--since-head", str(tmp_path / "nope.json"))
    assert missing.exit_code == EXIT_USAGE and "no such file" in missing.stderr

    bad = tmp_path / "bad.json"
    for text in ("not json", "[]", '{"row_id":"aud_001"}', ""):
        bad.write_text(text)
        result = verify(path, signer, "--since-head", str(bad))
        assert result.exit_code == EXIT_USAGE, text
        assert "--since-head" in result.stderr


def test_since_head_cannot_be_combined_with_head_only(signer, write, tmp_path):
    state = first_check(write, signer, tmp_path)
    rows = chain(3)
    result = verify(
        write(rows, head(signer, rows, signed_at=hours_ago(1))),
        signer,
        "--head-only",
        "--since-head",
        str(state),
    )
    assert result.exit_code == EXIT_USAGE and "--head-only" in result.stderr


def test_save_head_works_with_head_only(signer, write, tmp_path):
    rows = chain(3)
    state = tmp_path / "head.json"
    result = verify(
        write(rows, head(signer, rows, signed_at=hours_ago(1))),
        signer,
        "--head-only",
        "--save-head",
        str(state),
    )
    assert result.exit_code == 0, result.output
    assert json.loads(state.read_text())["row_id"] == "aud_003"


def test_max_age_rejects_a_stale_head(signer, write):
    rows = chain(3)
    path = write(rows, head(signer, rows, signed_at=hours_ago(2)))

    stale = verify(path, signer, "--max-age", "1h", as_json=True)
    assert stale.exit_code == EXIT_FAILED and reason_of(stale) == "stale_head"
    assert "stale_head" in verify(path, signer, "--max-age", "60").stderr

    assert verify(path, signer, "--max-age", "3h").exit_code == 0
    assert verify(path, signer, "--max-age", "1d").exit_code == 0


def test_max_age_applies_to_head_only_too(signer, write):
    rows = chain(3)
    path = write(rows, head(signer, rows, signed_at=hours_ago(2)))
    result = verify(path, signer, "--head-only", "--max-age", "30m", as_json=True)
    assert result.exit_code == EXIT_FAILED and reason_of(result) == "stale_head"


def test_a_stale_head_saves_nothing(signer, write, tmp_path):
    rows = chain(3)
    state = tmp_path / "head.json"
    verify(
        write(rows, head(signer, rows, signed_at=hours_ago(5))),
        signer,
        "--max-age",
        "1h",
        "--save-head",
        str(state),
    )
    assert not state.exists()


@pytest.mark.parametrize("bad", ["0", "-5", "abc", "5x", "", "1.2.3", "nan", "inf", "1e3"])
def test_a_bad_max_age_is_a_usage_error(signer, write, bad):
    rows = chain(3)
    path = write(rows, head(signer, rows, signed_at=hours_ago(1)))
    result = verify(path, signer, "--max-age", bad)
    assert result.exit_code == EXIT_USAGE and "--max-age" in result.stderr


@pytest.mark.parametrize(
    ("text", "seconds"), [("90", 90), ("90s", 90), ("15m", 900), ("6h", 21600), ("2d", 172800)]
)
def test_max_age_units(text, seconds):
    from sandfort_cli.audit_head_state import parse_max_age

    assert parse_max_age(text) == seconds


def test_repeated_options_are_refused(signer, write, tmp_path):
    state = first_check(write, signer, tmp_path)
    rows = chain(3)
    path = write(rows, head(signer, rows, signed_at=hours_ago(1)))
    for flag in ("--since-head", "--save-head", "--max-age"):
        value = "1h" if flag == "--max-age" else str(state)
        result = verify(path, signer, flag, value, flag, value)
        assert result.exit_code == EXIT_USAGE and "more than once" in result.stderr


def test_the_new_reason_is_explained():
    from sandfort_cli.audit_verify_cmd import REASONS

    assert "--max-age" in REASONS["stale_head"]
    assert "--since-head" in REASONS["not_a_continuation"]

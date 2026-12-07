"""Round 119 (R119-E, B179 and B180): docs/beta-terms.md states the as-built audit behaviour.

The terms are prose. These tests read docs/ only and pin what the terms must say about the
opt-in command text of an exec audit row (B179) and about the reads that leave an audit event
(B180). The expected wording comes from the backlog rows, not from the current file.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TERMS = ROOT / "docs/beta-terms.md"
RELEASE = "0.1.0b97"
ENV_NAME = "SANDFORT_EXEC_TRANSCRIPT_ORG_IDS"


def _flat() -> str:
    return re.sub(r"\s+", " ", TERMS.read_text(encoding="utf-8"))


def _section(number: int) -> str:
    text = TERMS.read_text(encoding="utf-8")
    match = re.search(rf"^## {number}\. .*?(?=^## \d+\. |\Z)", text, re.S | re.M)
    assert match is not None
    return re.sub(r"\s+", " ", match.group(0))


def test_section_ten_no_longer_says_the_command_text_is_never_kept() -> None:
    section = _section(10)
    assert "never the command text" not in section
    assert "command digests (never file content)" in section


def test_section_ten_names_the_env_variable_and_says_it_is_off_by_default() -> None:
    section = _section(10)
    assert f"`{ENV_NAME}`" in section
    assert "empty by default" in section
    assert "only when that organisation asks for it" in section


def test_section_ten_says_from_which_release_the_command_text_applies() -> None:
    section = _section(10)
    assert f"From release {RELEASE}" in section
    assert "`GET /v1/status` shows the running version" in section


def test_section_ten_describes_redaction_cut_and_escaping() -> None:
    section = _section(10)
    assert "redacted by a pattern list and cut at 512 characters" in section
    assert "a secret in a form the list does not know is stored" in section
    assert "Control characters other than tab and newline" in section
    assert "written as visible escapes" in section
    assert "A character outside that list, and a look-alike letter from another script" in section
    assert "are stored as sent" in section
    assert "control and invisible characters are written as visible escapes" not in section


def test_section_ten_says_the_digest_of_a_listed_organisation_describes_the_stored_text() -> None:
    section = _section(10)
    assert "the digest in the event describes the stored text, not what ran" in section


def test_section_ten_keeps_the_stdin_env_and_output_sentence() -> None:
    section = _section(10)
    assert "Stdin, environment variable values and output are not stored as text" in section
    assert "Every other organisation keeps digests only" in section


def test_section_ten_does_not_say_never_about_the_command_text() -> None:
    section = _section(10)
    assert "Those events do not hold the command text unless the operator has listed" in section
    for sentence in re.split(r"(?<=\.) ", section):
        assert not ("never" in sentence and "command text" in sentence)


def test_section_ten_describes_the_completion_event_with_its_limits() -> None:
    section = _section(10)
    assert "`toolbox.process.execute.completed`" in section
    assert "`toolbox.process.code_run.completed`" in section
    assert "with the result and no output" in section
    assert "For a command that exited the result carries the exit code" in section
    assert "a timeout, a disconnect, a failure or a cancel carries no exit code" in section
    assert "written on a best effort basis" in section
    assert "a replay of a call made with an idempotency key writes none" in section
    assert "the exit code and no output" not in section


def test_section_four_names_the_opt_in_and_its_release() -> None:
    section = _section(4)
    assert f"`{ENV_NAME}`" in section
    assert f"From release {RELEASE}" in section
    assert "off by default" in section


def test_section_nine_says_list_and_verify_rows_are_on_the_beta() -> None:
    section = _section(9)
    assert (
        "From `0.1.0b92`, listing and verifying audit events leave at "
        "most one `audit.read` event per key, call type and hour"
    ) in section
    assert "each export leaves one `audit.exported` event" in section
    assert "From the next release" not in section


def test_section_nine_ties_the_issue_report_listing_to_the_next_release() -> None:
    section = _section(9)
    assert (
        f"From release {RELEASE} (`GET /v1/status` shows the running version), listing the "
        "issue reports of a sandbox leaves one too, per key and hour across all sandboxes, "
        "without naming the sandbox"
    ) in section
    before_issue_sentence = section.split("listing the issue reports")[0]
    assert "issue reports" not in before_issue_sentence
    assert "listing and verifying audit events, and listing the issue reports" not in section


def test_section_nine_keeps_the_reads_that_leave_no_event() -> None:
    section = _section(9)
    assert "reading session command logs still leave no event" in section


def test_new_terms_sentences_have_no_em_dash_and_no_semicolon() -> None:
    for number in (4, 9, 10):
        section = _section(number)
        for marker in (ENV_NAME, "audit.read", "audit.exported"):
            if marker not in section:
                continue
            for sentence in re.split(r"(?<=\.) ", section):
                if marker in sentence:
                    assert "—" not in sentence
                    assert ";" not in sentence
    assert "—" not in _flat()

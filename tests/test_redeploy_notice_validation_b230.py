"""B230 fix pass: failed builds, input validation, text normalisation and an existing notice.

Same harness as test_redeploy_notice_b230.py (stubbed `vm`, `curl`, `sleep` and clock). The stub
`curl` answers like the server: it strips the text, drops a leading `degraded:` and strips again,
and appends the fault-injection line when FAULT is set.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from test_redeploy_notice_b230 import (
    DEFAULT_TEXT,
    LONGEST_LINE,
    REDEPLOY,
    ROOT,
    UP,
    Run,
    _posted_text,
    _run,
    pytestmark,  # noqa: F401  (the skip marks of the private ops script)
)

IMAGE = "parse_args api --image registry.example/sandfort-api:ci; deploy_api"
STUBBED_MAIN = (
    'preflight() { echo preflight >> "$LOG"; }; deploy_nginx() { vm nginx; }; '
    "deploy_landing() { vm landing; }; deploy_docs() { vm docs; }; main all"
)


def _vm_calls(run: Run) -> list[str]:
    return [line for line in run.log if line.startswith("vm:")]


@pytest.mark.parametrize(
    ("snippet", "env"),
    [
        ("deploy_api", {"BUILD_FAILS": "1"}),
        (IMAGE, {"BUILD_FAILS": "1"}),
        (IMAGE, {"PULL_FAILS": "1"}),
    ],
)
def test_a_failed_build_or_pull_is_never_followed_by_an_up(
    tmp_path: Path, snippet: str, env: dict[str, str]
) -> None:
    run = _run(tmp_path, snippet, **env)

    assert run.proc.returncode != 0
    assert not run.has(UP)
    assert "notice may still be up" in run.out


def test_the_default_build_step_dies_on_its_own_not_only_through_set_e() -> None:
    script = REDEPLOY.read_text(encoding="utf-8")

    assert re.search(r"api egress\"\s*\\\n\s*\|\| die \"image build failed\"", script)


@pytest.mark.parametrize("bad", ["08", "09", "99999999999999999999", "100000", "-5", "12x", "1.5"])
def test_a_bad_window_dies_before_any_vm_call(tmp_path: Path, bad: str) -> None:
    run = _run(tmp_path, "deploy_api", NOTICE_WINDOW_S=bad)

    assert run.proc.returncode != 0
    assert "NOTICE_WINDOW_S" in run.proc.stderr
    assert "0 to 99999" in run.proc.stderr
    assert _vm_calls(run) == []


def test_a_window_of_zero_is_accepted_and_waits_for_nothing(tmp_path: Path) -> None:
    run = _run(tmp_path, "deploy_api", NOTICE_WINDOW_S="0")

    assert run.proc.returncode == 0, run.out
    assert not [line for line in run.log if re.fullmatch(r"sleep:[1-9]\d*", line)]


def test_all_with_a_bad_window_does_no_work_at_all(tmp_path: Path) -> None:
    run = _run(tmp_path, STUBBED_MAIN, NOTICE_WINDOW_S="08")

    assert run.proc.returncode != 0
    assert "NOTICE_WINDOW_S" in run.proc.stderr
    assert _vm_calls(run) == []
    assert not run.has("preflight")


def test_all_with_a_bad_text_does_no_work_at_all(tmp_path: Path) -> None:
    run = _run(tmp_path, STUBBED_MAIN, NOTICE_TEXT="two\nlines")

    assert run.proc.returncode != 0
    assert "NOTICE_TEXT" in run.proc.stderr
    assert _vm_calls(run) == []


def test_no_notice_skips_both_checks(tmp_path: Path) -> None:
    run = _run(
        tmp_path,
        "parse_args api --no-notice; deploy_api",
        NOTICE_WINDOW_S="08",
        NOTICE_TEXT="two\nlines",
    )

    assert run.proc.returncode == 0, run.out
    assert run.has(UP)


def test_the_text_is_limited_in_bytes_not_characters(tmp_path: Path) -> None:
    run = _run(tmp_path, "deploy_api", NOTICE_TEXT="é" * 900)

    assert run.proc.returncode != 0
    assert "bytes" in run.proc.stderr
    assert _vm_calls(run) == []


def test_a_text_of_exactly_the_byte_limit_passes_and_one_more_does_not(tmp_path: Path) -> None:
    ok = _run(tmp_path, "deploy_api", NOTICE_TEXT="a" * 1000)
    assert ok.proc.returncode == 0, ok.out

    over = _run(tmp_path, "deploy_api", NOTICE_TEXT="a" * 1001)
    assert over.proc.returncode != 0
    assert "bytes" in over.proc.stderr


@pytest.mark.parametrize(
    ("text", "written"),
    [
        ("degraded:   x", "degraded:   x"),
        ("foo ", "foo"),
        ("  bar", "bar"),
        ("degraded: y ", "degraded: y"),
    ],
)
def test_the_trimmed_text_is_written_and_found_the_way_the_server_shows_it(
    tmp_path: Path, text: str, written: str
) -> None:
    run = _run(tmp_path, "deploy_api", NOTICE_TEXT=text)

    assert run.proc.returncode == 0, run.out
    assert _posted_text(run) == written
    assert run.first(UP) > run.first("base64 -d")


@pytest.mark.parametrize("text", ["   ", "degraded:", "degraded:   ", " degraded: "])
def test_a_text_that_is_empty_after_trimming_is_refused(tmp_path: Path, text: str) -> None:
    run = _run(tmp_path, "deploy_api", NOTICE_TEXT=text)

    assert run.proc.returncode != 0
    assert "NOTICE_TEXT" in run.proc.stderr
    assert _vm_calls(run) == []


@pytest.mark.parametrize("seed", ["incident: db failover", "degraded: incident"])
def test_an_existing_notice_stops_the_deploy_before_anything_is_written(
    tmp_path: Path, seed: str
) -> None:
    run = _run(tmp_path, "deploy_api", SEED=seed)

    assert run.proc.returncode != 0
    assert "incident" in run.proc.stderr
    assert "notice clear" in run.proc.stderr
    assert "--no-notice" in run.proc.stderr
    assert not run.has("base64 -d")
    assert not run.has(" build ")
    assert not run.has(UP)
    assert "may still be up" not in run.out
    assert (tmp_path / "state").read_text(encoding="utf-8") == seed


def test_a_status_that_cannot_be_read_stops_the_deploy_before_anything_is_written(
    tmp_path: Path,
) -> None:
    run = _run(tmp_path, "deploy_api", STATUS_FAILS="1")

    assert run.proc.returncode != 0
    assert "nothing was written or restarted" in run.proc.stderr
    assert len([line for line in run.log if line.startswith("curl:")]) == 3
    assert not run.has("base64 -d")
    assert not run.has(UP)


def test_no_notice_leaves_an_existing_notice_up_and_never_reads_the_status(tmp_path: Path) -> None:
    run = _run(tmp_path, "parse_args api --no-notice; deploy_api", SEED="incident")

    assert run.proc.returncode == 0, run.out
    assert (tmp_path / "state").read_text(encoding="utf-8") == "incident"
    assert not [line for line in run.log if line.startswith("curl:Planned")]


def test_a_fault_injection_line_alone_is_not_an_operator_notice(tmp_path: Path) -> None:
    run = _run(tmp_path, "deploy_api", FAULT="egress_drop")

    assert run.proc.returncode == 0, run.out
    assert _posted_text(run) == DEFAULT_TEXT
    assert "may still be up" not in run.out
    assert run.has(UP)


def test_an_operator_notice_with_a_fault_line_is_still_an_existing_notice(tmp_path: Path) -> None:
    run = _run(tmp_path, "deploy_api", SEED="incident", FAULT="egress_drop")

    assert run.proc.returncode != 0
    assert not run.has("base64 -d")


def test_the_hint_says_may_when_the_write_itself_failed(tmp_path: Path) -> None:
    run = _run(tmp_path, "deploy_api", WRITE_FAILS="1")

    assert run.proc.returncode != 0
    assert "cannot write the notice" in run.proc.stderr
    assert "notice may still be up" in run.out
    assert "is still up" not in run.out
    assert "notice clear" in run.out


def test_every_notice_variable_the_ops_doc_names_exists_in_the_script() -> None:
    doc = (ROOT / "docs" / "operations.md").read_text(encoding="utf-8")
    start = doc.index("### Deploy notice practice")
    section = doc[start : doc.index("\n## ", start)]
    script = REDEPLOY.read_text(encoding="utf-8")

    assert "NOTICE_LEAD_S" not in doc
    for name in set(re.findall(r"\bNOTICE_[A-Z_]+\b", section)):
        assert name in script, name


def test_this_file_fits_the_line_limits() -> None:
    lines = Path(__file__).read_text(encoding="utf-8").splitlines()
    assert len(lines) < 400
    assert all(len(line) <= LONGEST_LINE for line in lines)

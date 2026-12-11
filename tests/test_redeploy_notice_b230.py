"""B230: `redeploy-beta.sh api` posts the status notice, waits the window and clears it again.

docs/beta-terms.md promises that planned deploys are announced through the status notice at least
two minutes before the API restarts. The script sources cleanly (the main guard), so each test
stubs `vm`, `curl`, `sleep` and the clock in bash and reads the log the stubs write. Nothing
touches a network or a host, and the stubbed clock keeps the two minute window instant.
"""

from __future__ import annotations

import base64
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from redeploy_sandbox_support import sandboxed_env

ROOT = Path(__file__).resolve().parent.parent
REDEPLOY = ROOT / "deploy" / "redeploy-beta.sh"
DEFAULT_TEXT = (
    "Planned deploy: the API restarts in about two minutes and is back in under a minute. "
    "Running sandboxes keep running."
)
NOTICE_FILE = "/home/sandfort/sandfort-notice/notice.txt"
UP = "up -d --force-recreate"
LONGEST_LINE = 100

PRIVATE_OPS_REASON = "private ops script not present in public tree"
pytestmark = [
    pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash"),
    pytest.mark.skipif(not REDEPLOY.is_file(), reason=PRIVATE_OPS_REASON),
]

# The stubs: `vm` plays the VM (it keeps the notice in $STATE and a clock tick per build),
# `curl` answers like GET /v1/status with whatever notice is in $STATE, `sleep` only advances
# the fake clock.
PRELUDE = r"""
source "$1"
BACKUP_DIR="$2"; LOG="$2/log"; STATE="$2/state"; CLOCK="$2/clock"
: > "$LOG"; printf '%s' "${SEED:-}" > "$STATE"; echo 1000 > "$CLOCK"
STATUS_RETRIES=3; STATUS_RETRY_DELAY_S=0; DRY_RUN=0
LIVE_SHA="$(git rev-parse HEAD)"
tick() { echo $(( $(cat "$CLOCK") + $1 )) > "$CLOCK"; }
sleep() { echo "sleep:$1" >> "$LOG"; tick "$1"; }
now_s() { cat "$CLOCK"; }
curl() {
  local msg; msg="$(cat "$STATE")"
  if [ "${HIDE_NOTICE:-}" = 1 ]; then msg=""; fi
  echo "curl:${msg:-null}" >> "$LOG"
  if [ "${STATUS_FAILS:-}" = 1 ]; then echo "not json"; return 0; fi
  python3 -c 'import json,os,sys
raw = sys.argv[2]
text = raw.strip()
if text.startswith("degraded:"):
    text = text[len("degraded:"):].strip()
notice = {"message": text} if raw.strip() else None
if os.environ.get("FAULT"):
    line = "fault injection active: " + os.environ["FAULT"]
    notice = {"message": notice["message"] + "; " + line if notice else line}
print(json.dumps({"data": {"build_sha": sys.argv[1], "notice": notice}}))' "$LIVE_SHA" "$msg"
}
vm() {
  local c; c="$(printf '%s' "$1" | tr '\n' ' ')"
  echo "vm:$c" >> "$LOG"
  case "$c" in
    *"base64 -d"*)
      if [ "${WRITE_FAILS:-}" = 1 ]; then return 1; fi
      printf '%s' "$c" | sed -E "s/.*printf '%s' '([A-Za-z0-9+\/=]*)'.*/\1/" \
        | python3 -c 'import base64,sys;print(base64.b64decode(sys.stdin.read()).decode(),end="")' \
        > "$STATE" ;;
    *": > "*) if [ "${CLEAR_FAILS:-}" != 1 ]; then : > "$STATE"; fi ;;
    *"docker pull"*|*" build "*)
      if [ "${BUILD_FAILS:-}" = 1 ]; then return 1; fi
      case "$c" in *"docker pull"*) if [ "${PULL_FAILS:-}" = 1 ]; then return 1; fi ;; esac
      tick "${BUILD_TICK:-30}" ;;
  esac
}
ship_checkout() { echo "ship" >> "$LOG"; }
verify_egress() { echo "verify_egress" >> "$LOG"; }
verify_live_spec() { echo "verify_spec" >> "$LOG"; }
remind_host_setup() { :; }
"""


class Run:
    def __init__(self, proc: subprocess.CompletedProcess[str], log: list[str]) -> None:
        self.proc = proc
        self.log = log
        self.out = proc.stdout + proc.stderr

    def first(self, needle: str) -> int:
        """Index of the first log line containing needle."""
        for index, line in enumerate(self.log):
            if needle in line:
                return index
        raise AssertionError(f"{needle!r} not in log:\n" + "\n".join(self.log))

    def has(self, needle: str) -> bool:
        return any(needle in line for line in self.log)


def _run(tmp_path: Path, snippet: str, **env: str) -> Run:
    own = {"NOTICE_TEXT", "NOTICE_WINDOW_S", "SEED", "FAULT"}
    full_env = {k: v for k, v in sandboxed_env(tmp_path).items() if k not in own}
    full_env.update(env)
    proc = subprocess.run(
        ["bash", "-c", PRELUDE + snippet, "_", str(REDEPLOY), str(tmp_path)],
        capture_output=True,
        text=True,
        check=False,
        cwd=ROOT,
        env=full_env,
        timeout=30,
    )
    log_file = tmp_path / "log"
    lines = log_file.read_text(encoding="utf-8").splitlines() if log_file.exists() else []
    return Run(proc, lines)


def _posted_text(run: Run) -> str:
    line = run.log[run.first("base64 -d")]
    match = re.search(r"printf '%s' '([A-Za-z0-9+/=]*)'", line)
    assert match, line
    return base64.b64decode(match.group(1)).decode()


def test_dry_run_names_the_notice_file_text_and_window_and_calls_nothing(tmp_path: Path) -> None:
    run = _run(tmp_path, "DRY_RUN=1; deploy_api")

    assert run.proc.returncode == 0, run.out
    assert NOTICE_FILE in run.out
    assert DEFAULT_TEXT in run.out
    assert "120" in run.out
    assert "dry-run: would" in run.out
    assert [line for line in run.log if line.startswith(("vm:", "curl:"))] == []


def test_a_notice_is_posted_verified_then_the_restart_waits_for_the_rest_of_the_window(
    tmp_path: Path,
) -> None:
    run = _run(tmp_path, "deploy_api")

    assert run.proc.returncode == 0, run.out
    assert run.first("curl:null") < run.first("base64 -d")
    write, check, build = run.first("base64 -d"), run.first("curl:Planned"), run.first(" build ")
    wait, up = run.first("sleep:90"), run.first(UP)
    assert write < check < build < wait < up
    assert _posted_text(run) == DEFAULT_TEXT
    assert NOTICE_FILE in run.log[write]


def test_the_wait_is_only_the_remainder_of_the_window(tmp_path: Path) -> None:
    run = _run(tmp_path, "deploy_api", NOTICE_WINDOW_S="45")

    assert run.has("sleep:15")
    assert run.first("sleep:15") < run.first(UP)


def test_a_build_longer_than_the_window_adds_no_wait(tmp_path: Path) -> None:
    run = _run(tmp_path, "deploy_api", BUILD_TICK="500")

    assert run.proc.returncode == 0, run.out
    assert not [line for line in run.log if re.fullmatch(r"sleep:[1-9]\d*", line)]
    assert run.first("base64 -d") < run.first(UP)


def test_the_notice_is_cleared_after_the_live_checks_and_verified_null(tmp_path: Path) -> None:
    run = _run(tmp_path, "deploy_api")

    cleared = run.first(": > ")
    assert run.first(UP) < run.first("verify_spec") < cleared
    assert NOTICE_FILE in run.log[cleared]
    assert run.log[-1] == "curl:null"
    assert "may still be up" not in run.out


def test_an_unverifiable_notice_dies_before_any_restart(tmp_path: Path) -> None:
    run = _run(tmp_path, "deploy_api", HIDE_NOTICE="1")

    assert run.proc.returncode != 0
    assert run.has("base64 -d")
    assert not run.has(UP)
    assert not run.has(" build ")
    assert "notice" in run.proc.stderr
    assert "may still be up" in run.out


def test_no_notice_flag_writes_nothing_and_waits_for_nothing(tmp_path: Path) -> None:
    run = _run(tmp_path, "parse_args api --no-notice; deploy_api")

    assert run.proc.returncode == 0, run.out
    assert run.has(UP)
    assert not run.has("base64 -d")
    assert not run.has(": > ")
    assert not [line for line in run.log if re.fullmatch(r"sleep:[1-9]\d*", line)]
    assert not [line for line in run.log if line.startswith("curl:Planned")]


def test_no_notice_dry_run_says_it_is_skipped(tmp_path: Path) -> None:
    run = _run(tmp_path, "parse_args api --no-notice --dry-run; deploy_api")

    assert "--no-notice" in run.out
    assert NOTICE_FILE not in run.out


def test_image_deploy_keeps_no_build_up_and_still_gets_the_notice(tmp_path: Path) -> None:
    run = _run(tmp_path, "parse_args api --image registry.example/sandfort-api:ci; deploy_api")

    assert run.proc.returncode == 0, run.out
    assert run.has(f"{UP} --no-build api egress")
    write, pull, wait = run.first("base64 -d"), run.first("docker pull"), run.first("sleep:90")
    assert write < pull < wait < run.first(UP)
    assert run.first(": > ") > run.first(UP)


def test_a_text_with_an_apostrophe_and_a_variable_reaches_the_vm_intact(tmp_path: Path) -> None:
    text = 'it\'s a "quoted" $HOME `id` $(whoami) deploy'
    run = _run(tmp_path, "deploy_api", NOTICE_TEXT=text)

    assert run.proc.returncode == 0, run.out
    assert _posted_text(run) == text
    assert "it's" not in run.log[run.first("base64 -d")]
    assert "$HOME" not in run.log[run.first("base64 -d")]


def test_a_text_with_a_newline_or_a_control_character_is_refused(tmp_path: Path) -> None:
    for bad in ("first line\nsecond line", "bell\x07", "tab\there"):
        run = _run(tmp_path, "deploy_api", NOTICE_TEXT=bad)

        assert run.proc.returncode != 0
        assert "NOTICE_TEXT" in run.proc.stderr
        assert not [line for line in run.log if line.startswith("vm:")]


def test_a_deploy_that_dies_after_the_notice_prints_how_to_clear_it(tmp_path: Path) -> None:
    run = _run(tmp_path, 'verify_egress() { die "egress boom"; }; deploy_api')

    assert run.proc.returncode != 0
    assert "egress boom" in run.proc.stderr
    assert "notice may still be up" in run.out
    assert "notice clear" in run.out or ": > " in run.out
    assert NOTICE_FILE in run.out or "beta-fault-window.sh notice clear" in run.out


def test_a_notice_that_cannot_be_cleared_is_reported_without_failing_the_deploy(
    tmp_path: Path,
) -> None:
    run = _run(tmp_path, "deploy_api", CLEAR_FAILS="1")

    assert run.proc.returncode == 0, run.out
    assert "notice may still be up" in run.out
    assert run.out.count("notice may still be up") == 1


@pytest.mark.parametrize(
    "target", ["deploy_egress", "deploy_docs", "deploy_landing", "deploy_nginx", "deploy_rollback"]
)
def test_the_other_targets_post_no_notice(tmp_path: Path, target: str) -> None:
    run = _run(tmp_path, f"DRY_RUN=1; {target}")

    assert run.proc.returncode == 0, run.out
    assert "notice" not in run.out.lower()
    assert NOTICE_FILE not in run.out


def test_help_and_the_script_header_describe_the_notice_flags() -> None:
    result = subprocess.run(
        ["bash", str(REDEPLOY), "--help"], capture_output=True, text=True, check=False
    )

    assert result.returncode == 0
    assert "--no-notice" in result.stdout
    assert "NOTICE_WINDOW_S" in result.stdout
    assert "NOTICE_TEXT" in result.stdout


def test_new_test_file_fits_the_line_limits() -> None:
    lines = Path(__file__).read_text(encoding="utf-8").splitlines()
    assert len(lines) < 400
    assert all(len(line) <= LONGEST_LINE for line in lines)

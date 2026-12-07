"""Acceptance check for a lane branch, part 2 (scripts/check_lane.py, round 118).

Rules file_size, secret and ancestry, and the leftover process mode. Secret-shaped strings are
assembled at run time so this file never holds one literally.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

from check_lane_support import (
    SCRIPT,
    _check,
    _git,
    _lane,
    _lines,
    _run,
    _violations,
    _write,
    make_repo,
)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    return make_repo(tmp_path)

# ---- (c) file size -----------------------------------------------------------------------

def _allowlist(files: dict[str, int]) -> str:
    return json.dumps({"limit": 400, "files": files})


def test_over_limit_changed_file_without_a_listing_is_a_violation(repo: Path) -> None:
    _lane(repo, {"src/big.py": _lines(401)})
    done = _check(repo, ["src/big.py"])
    assert done.returncode == 1
    assert any("src/big.py" in ln and "401" in ln for ln in _violations(done))


def test_exactly_400_lines_passes_like_the_ratchet(repo: Path) -> None:
    _lane(repo, {"src/edge.py": _lines(400)})
    assert _check(repo, ["src/edge.py"]).returncode == 0


def test_listed_file_that_does_not_grow_passes(repo: Path) -> None:
    _write(repo, "tests/file_size_allowlist.json", _allowlist({"src/big.py": 450}))
    _write(repo, "src/big.py", _lines(450))
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "listed")
    _lane(repo, {"src/big.py": _lines(449)})
    assert _check(repo, ["src/big.py"]).returncode == 0


def test_listed_file_that_grows_is_a_violation(repo: Path) -> None:
    _write(repo, "tests/file_size_allowlist.json", _allowlist({"src/big.py": 450}))
    _write(repo, "src/big.py", _lines(450))
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "listed")
    _lane(repo, {"src/big.py": _lines(451)})
    done = _check(repo, ["src/big.py"])
    assert done.returncode == 1
    assert any("451" in ln and "450" in ln for ln in _violations(done))


def _commit_listing(repo: Path, files: dict[str, int], sizes: dict[str, int]) -> None:
    _write(repo, "tests/file_size_allowlist.json", _allowlist(files))
    for name, size in sizes.items():
        _write(repo, name, _lines(size))
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "listed")


def test_a_listing_the_lane_adds_does_not_cover_its_own_big_file(repo: Path) -> None:
    listing = _allowlist({"src/big.py": 450})
    _lane(repo, {"src/big.py": _lines(450), "tests/file_size_allowlist.json": listing})
    done = _check(repo, ["src/big.py", "tests/file_size_allowlist.json"])
    assert done.returncode == 1, done.stdout
    assert any("src/big.py" in ln and "file_size" in ln for ln in _violations(done))


def test_an_exception_for_the_big_file_covers_the_file_and_its_listing(repo: Path) -> None:
    listing = _allowlist({"src/big.py": 450})
    _lane(repo, {"src/big.py": _lines(450), "tests/file_size_allowlist.json": listing})
    done = _check(repo, ["src/big.py", "tests/file_size_allowlist.json"],
                  "--exception", "src/big.py=split follows in B9")
    assert done.returncode == 0, done.stdout


def test_a_lane_that_raises_a_recorded_count_is_a_violation(repo: Path) -> None:
    _commit_listing(repo, {"src/big.py": 450}, {"src/big.py": 450})
    _lane(repo, {"tests/file_size_allowlist.json": _allowlist({"src/big.py": 500})})
    done = _check(repo, ["tests/file_size_allowlist.json"])
    assert done.returncode == 1
    assert any("src/big.py" in ln and "450" in ln and "500" in ln for ln in _violations(done))


def test_a_lane_that_adds_a_listing_for_an_unchanged_file_is_a_violation(repo: Path) -> None:
    _write(repo, "src/legacy.py", _lines(500))
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "legacy")
    _lane(repo, {"tests/file_size_allowlist.json": _allowlist({"src/legacy.py": 500})})
    done = _check(repo, ["tests/file_size_allowlist.json"])
    assert done.returncode == 1 and any("src/legacy.py" in ln for ln in _violations(done))


def test_a_lane_that_lowers_or_drops_a_recorded_count_passes(repo: Path) -> None:
    _commit_listing(repo, {"src/big.py": 450, "src/gone.py": 420}, {"src/big.py": 450})
    listing = _allowlist({"src/big.py": 440})
    _lane(repo, {"tests/file_size_allowlist.json": listing, "src/big.py": _lines(440)})
    done = _check(repo, ["tests/file_size_allowlist.json", "src/big.py"])
    assert done.returncode == 0, done.stdout


def test_an_unchanged_listing_with_a_file_that_shrinks_passes(repo: Path) -> None:
    _commit_listing(repo, {"src/big.py": 450}, {"src/big.py": 450})
    _lane(repo, {"src/big.py": _lines(420)})
    assert _check(repo, ["src/big.py"]).returncode == 0


@pytest.mark.parametrize("path", [
    "cli/src/sandfort_cli/big.py", "sdk/python/src/sandfort_sdk/big.py", "tests/big.py",
    "scripts/big.py", "mcp_server/big.py", "src/big.ts", "scripts/big.sh",
    "sdk/typescript/src/big.ts", "sdk/typescript/tests/big.test.ts", "examples/big.py",
    "deploy/big.sh", "docs/big.py", "big.py",
])
def test_every_path_the_ratchet_measures_is_measured(repo: Path, path: str) -> None:
    _lane(repo, {path: _lines(401)})
    done = _check(repo, [path])
    assert done.returncode == 1 and path in done.stdout


@pytest.mark.parametrize("path", ["src/data.json", "src/notes.md", "site/big.py"])
def test_other_paths_and_extensions_are_not_measured(repo: Path, path: str) -> None:
    _lane(repo, {path: _lines(450)})
    assert _check(repo, [path]).returncode == 0


def test_node_modules_paths_are_not_measured(repo: Path) -> None:
    path = "sdk/node_modules/big.py"
    _lane(repo, {path: _lines(450)})
    rules = {ln.split()[1] for ln in _violations(_check(repo, [path]))}
    assert rules == {"protected_path"}


def _commit_excludes(repo: Path, entries: str) -> None:
    _write(repo, "scripts/export_public.sh", f"EXCLUDES=(\n{entries}\n)\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "export script")


def test_paths_in_the_export_excludes_are_not_measured(repo: Path) -> None:
    _commit_excludes(repo, "  src/big.py   # private\n  internal/")
    _lane(repo, {"src/big.py": _lines(450), "internal/big.py": _lines(450)})
    assert _check(repo, ["src/big.py", "internal/big.py"]).returncode == 0


def test_the_excludes_are_read_at_the_base_not_at_the_branch(repo: Path) -> None:
    _commit_excludes(repo, "  other/")
    edited = "EXCLUDES=(\n  src/big.py\n)\n"
    _lane(repo, {"scripts/export_public.sh": edited, "src/big.py": _lines(450)})
    done = _check(repo, ["scripts/export_public.sh", "src/big.py"])
    assert done.returncode == 1 and any("src/big.py" in ln for ln in _violations(done))


def test_big_file_that_the_lane_did_not_change_is_not_measured(repo: Path) -> None:
    _write(repo, "src/legacy.py", _lines(500))
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "legacy")
    _lane(repo, {"src/new.py": "a = 1\n"})
    assert _check(repo, ["src/new.py"]).returncode == 0


def test_size_exception_waives_the_size_violation(repo: Path) -> None:
    _lane(repo, {"src/big.py": _lines(401)})
    done = _check(repo, ["src/big.py"], "--exception", "src/big.py=split follows in B9")
    assert done.returncode == 0 and "split follows in B9" in done.stdout



# ---- (e) secrets -------------------------------------------------------------------------

SF_KEY = "sf_" + "a1B2c3D4" * 3
GH_TOKEN = "ghp_" + "A1b2" * 9
AWS_KEY = "AKIA" + "ABCDEFGH12345678"
BEARER = "abcdef0123456789xyz"
PASSWORD = "user:hunter2"
SLACK = "xoxb-" + "1234567890-abcdefghij"
SK_KEY = "sk-" + "a" * 32

SECRET_CASES = {
    "sandfort-api-key": (f"key = '{SF_KEY}'\n", SF_KEY),
    "pem-header": ("-----BEGIN " + "RSA PRIVATE KEY-----\n", "RSA PRIVATE"),
    "github-token": (f"t = '{GH_TOKEN}'\n", GH_TOKEN),
    "aws-key": (f"k = {AWS_KEY}\n", AWS_KEY),
    "bearer": ("Authorization: " + f"Bearer {BEARER}\n", BEARER),
    "userinfo": (f"url = 'https://{PASSWORD}@example.org/r.git'\n", "hunter2"),
    "slack": (f"t = {SLACK}\n", SLACK),
    "sk-key": (f"k = '{SK_KEY}'\n", SK_KEY),
}


@pytest.mark.parametrize("label", list(SECRET_CASES))
def test_added_secret_line_is_a_violation_that_does_not_echo_the_secret(
    repo: Path, label: str
) -> None:
    line, fragment = SECRET_CASES[label]
    _lane(repo, {"src/new.py": "a = 1\n" + line})
    done = _check(repo, ["src/new.py"])
    assert done.returncode == 1
    hits = [ln for ln in _violations(done) if " secret " in ln]
    assert len(hits) == 1 and "src/new.py" in hits[0] and "line 2" in hits[0]
    assert fragment not in done.stdout + done.stderr


def test_secret_on_an_unchanged_line_is_not_reported(repo: Path) -> None:
    _write(repo, "src/new.py", "k = '" + "sf_" + "a1B2c3D4" * 3 + "'\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "old secret")
    _lane(repo, {"src/new.py": "k = '" + "sf_" + "a1B2c3D4" * 3 + "'\nb = 2\n"})
    assert _check(repo, ["src/new.py"]).returncode == 0


def test_removing_a_secret_line_is_not_a_violation(repo: Path) -> None:
    _write(repo, "src/new.py", "k = '" + "sf_" + "a1B2c3D4" * 3 + "'\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "old secret")
    _lane(repo, {"src/new.py": "b = 2\n"})
    assert _check(repo, ["src/new.py"]).returncode == 0


def test_secret_in_a_renamed_file_is_found_in_the_new_path(repo: Path) -> None:
    moved = "old = 1\nk = '" + "sf_" + "a1B2c3D4" * 3 + "'\n"
    _lane(repo, {"src/old.py": None, "src/moved.py": moved})
    done = _check(repo, ["src/old.py", "src/moved.py"])
    assert done.returncode == 1 and any("src/moved.py" in ln for ln in _violations(done))


def test_plain_text_is_not_a_secret(repo: Path) -> None:
    _lane(repo, {"src/new.py": "# keys and tokens are described in the docs\nx = 1\n"})
    assert _check(repo, ["src/new.py"]).returncode == 0


def test_secret_exception_waives_the_line(repo: Path) -> None:
    _lane(repo, {"src/new.py": "k = '" + "sf_" + "a1B2c3D4" * 3 + "'\n"})
    done = _check(repo, ["src/new.py"], "--exception", "src/new.py=fixture value")
    assert done.returncode == 0 and "fixture value" in done.stdout


# ---- (f) ancestry ------------------------------------------------------------------------

def test_branch_that_is_not_a_descendant_of_the_base_is_a_violation(repo: Path) -> None:
    _lane(repo, {"src/new.py": "a = 1\n"})
    _write(repo, "src/other.py", "o = 1\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "main moved")
    done = _check(repo, ["src/new.py"])
    assert done.returncode == 1
    assert any("ancestry" in ln for ln in _violations(done))


def test_ancestry_is_never_waived_by_an_exception(repo: Path) -> None:
    _lane(repo, {"src/new.py": "a = 1\n"})
    _write(repo, "src/other.py", "o = 1\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "main moved")
    sha = _git(repo, "rev-parse", "lane")
    done = _check(repo, ["src/new.py"], "--exception", f"{sha}=I know")
    assert done.returncode == 1 and any("ancestry" in ln and sha in ln for ln in _violations(done))


def test_branch_on_top_of_a_moved_base_passes(repo: Path) -> None:
    _write(repo, "src/other.py", "o = 1\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "main moved")
    _lane(repo, {"src/new.py": "a = 1\n"})
    assert _check(repo, ["src/new.py"]).returncode == 0


def test_branch_equal_to_the_base_is_clean(repo: Path) -> None:
    _git(repo, "branch", "same")
    assert _check(repo, [], branch="same").returncode == 0



# ---- leftover processes ------------------------------------------------------------------

def test_leftover_processes_finds_a_live_child_and_then_none(tmp_path: Path) -> None:
    marker = str(tmp_path / "worktree-marker-r118")
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)", marker])
    try:
        time.sleep(0.3)
        found = _run(tmp_path, "--leftover-processes", marker)
        assert found.returncode == 1, found.stdout + found.stderr
        assert str(child.pid) in found.stdout and marker in found.stdout
    finally:
        child.terminate()
        child.wait(timeout=10)
    gone = _run(tmp_path, "--leftover-processes", marker)
    assert gone.returncode == 0, gone.stdout
    assert gone.stdout.strip() == ""


def test_leftover_processes_does_not_report_itself_or_its_shell(tmp_path: Path) -> None:
    marker = str(tmp_path / "only-the-checker-knows-this")
    # The trailing "true" keeps the shell alive as the parent, with the marker in its own
    # command line, so only the ancestor walk can leave it out of the result.
    command = f'"{sys.executable}" "{SCRIPT}" --leftover-processes "{marker}"; r=$?; true; exit $r'
    shell = subprocess.run(["sh", "-c", command], capture_output=True, text=True, check=False)
    assert shell.returncode == 0, shell.stdout


def test_leftover_processes_needs_a_marker(tmp_path: Path) -> None:
    assert _run(tmp_path, "--leftover-processes", "").returncode == 2

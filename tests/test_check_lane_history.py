"""Acceptance check for a lane branch, part 3 (scripts/check_lane.py, round 118 review fixes).

How the secret rule reads the diff (header-like added lines, binary files, odd file names),
the per-commit rules, the commit message scan and the leftover flag. Secret-shaped strings are
assembled at run time so this file never holds one literally.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from check_lane_support import (
    Symlink,
    _as_json,
    _check,
    _git,
    _lane,
    _lane_steps,
    _run,
    _violations,
    make_repo,
)

AWS_KEY = "AKIA" + "ABCDEFGH12345678"
GH_TOKEN = "ghp_" + "A1b2" * 9


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    return make_repo(tmp_path)


def _secret_hits(done: subprocess.CompletedProcess[str]) -> list[str]:
    return [ln for ln in _violations(done) if " secret " in ln]


# ---- added lines that look like diff headers ----------------------------------------------

def test_added_line_starting_with_two_pluses_is_scanned(repo: Path) -> None:
    _lane(repo, {"src/a.py": f'a = 1\n++0 or "{AWS_KEY}"\n'})
    done = _check(repo, ["src/a.py"])
    assert done.returncode == 1, done.stdout
    hits = _secret_hits(done)
    assert len(hits) == 1 and "line 2" in hits[0]


def test_line_numbers_after_a_plus_plus_line_stay_correct(repo: Path) -> None:
    _lane(repo, {"src/a.py": f'a = 1\n++b\nTOKEN = "{GH_TOKEN}"\n'})
    hits = _secret_hits(_check(repo, ["src/a.py"]))
    assert len(hits) == 1 and "line 3" in hits[0]


def test_removed_line_starting_with_dashes_does_not_hide_the_next_added_line(repo: Path) -> None:
    (repo / "src").mkdir(exist_ok=True)
    (repo / "src" / "old.py").write_text("-- first\nkeep = 1\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "dashes")
    _lane(repo, {"src/old.py": f'keep = 1\nk = "{AWS_KEY}"\n'})
    hits = _secret_hits(_check(repo, ["src/old.py"]))
    assert len(hits) == 1 and "line 2" in hits[0]


def test_a_secret_in_a_later_hunk_gets_the_right_line_number(repo: Path) -> None:
    eight = "".join(f"v{i} = {i}\n" for i in range(8))
    (repo / "src" / "old.py").write_text(eight, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "eight lines")
    body = ["head = 0\n"] + [f"v{i} = {i}\n" for i in range(1, 8)] + [f'k = "{AWS_KEY}"\n']
    _lane(repo, {"src/old.py": "".join(body)})
    hits = _secret_hits(_check(repo, ["src/old.py"]))
    assert len(hits) == 1 and "line 9" in hits[0]


# ---- files git treats as binary ------------------------------------------------------------

def test_secret_in_a_file_with_a_nul_byte_is_found(repo: Path) -> None:
    _lane(repo, {"data.json": f"token: {AWS_KEY}\n\0\n"})
    done = _check(repo, ["data.json"])
    assert done.returncode == 1, done.stdout
    assert len(_secret_hits(done)) == 1


def test_a_clean_file_with_a_nul_byte_passes(repo: Path) -> None:
    _lane(repo, {"data.bin": "plain\n\0\nmore\n"})
    assert _check(repo, ["data.bin"]).returncode == 0


def test_secret_in_a_file_marked_binary_by_gitattributes_is_found(repo: Path) -> None:
    _lane(repo, {".gitattributes": "*.dat -diff\n", "x.dat": f"k = {AWS_KEY}\n"})
    done = _check(repo, [".gitattributes", "x.dat"])
    assert done.returncode == 1 and len(_secret_hits(done)) == 1


# ---- file names that are pathspec magic ----------------------------------------------------

@pytest.mark.parametrize("name", [":(icase)K.py", ":(attr:nope)k.py", ":!k.py", ":^k.py", "a*.py"])
def test_secret_in_a_file_with_a_pathspec_name_is_found(repo: Path, name: str) -> None:
    _lane(repo, {name: f"k = '{AWS_KEY}'\n"})
    done = _check(repo, [name])
    assert done.returncode == 1, done.stdout
    assert len(_secret_hits(done)) == 1


# ---- every commit, not only the net diff ---------------------------------------------------

def test_secret_added_in_one_commit_and_removed_in_the_next_is_found(repo: Path) -> None:
    _lane_steps(repo, [{"src/a.py": f"k = '{AWS_KEY}'\n"}, {"src/a.py": "k = 1\n"}])
    sha = _git(repo, "rev-parse", "lane~1")
    done = _check(repo, ["src/a.py"])
    assert done.returncode == 1, done.stdout
    hits = _secret_hits(done)
    assert len(hits) == 1 and sha[:12] in hits[0] and AWS_KEY not in done.stdout


def test_symlink_and_protected_file_added_then_removed_are_found(repo: Path) -> None:
    first = {"src/link": Symlink("/etc/passwd"), ".github/w.yml": "on: push\n"}
    _lane_steps(repo, [first, {"src/link": None, ".github/w.yml": None}])
    sha = _git(repo, "rev-parse", "lane~1")
    done = _check(repo, ["src/a.py"])
    assert done.returncode == 1, done.stdout
    rules = {ln.split()[1] for ln in _violations(done)}
    assert {"link", "protected_path", "allowed_files"} <= rules
    assert all(sha[:12] in ln for ln in _violations(done))


def test_file_outside_allowed_files_added_then_removed_is_found(repo: Path) -> None:
    _lane_steps(repo, [{"src/extra.py": "b = 1\n"}, {"src/extra.py": None}])
    done = _check(repo, ["src/new.py"])
    assert done.returncode == 1 and any("src/extra.py" in ln for ln in _violations(done))


def test_a_violation_in_the_net_diff_and_in_commits_is_reported_once(repo: Path) -> None:
    _lane_steps(repo, [{"src/extra.py": "b = 1\n"}, {"src/extra.py": "b = 2\n"}])
    lines = [ln for ln in _violations(_check(repo, [])) if "allowed_files" in ln]
    assert len(lines) == 1 and "commit" not in lines[0]


def test_exception_for_the_path_waives_the_commit_violation(repo: Path) -> None:
    _lane_steps(repo, [{"src/a.py": f"k = '{AWS_KEY}'\n"}, {"src/a.py": "k = 1\n"}])
    done = _check(repo, ["src/a.py"], "--exception", "src/a.py=fixture value")
    assert done.returncode == 0, done.stdout
    assert "fixture value" in done.stdout


def test_a_symlink_commit_cannot_be_waived_by_an_exception(repo: Path) -> None:
    _lane_steps(repo, [{"src/link": Symlink("README.md")}, {"src/link": None}])
    done = _check(repo, ["src/link"], "--exception", "src/link=please")
    assert done.returncode == 1 and any("symlink" in ln for ln in _violations(done))


def test_json_output_names_the_commit_in_the_detail(repo: Path) -> None:
    _lane_steps(repo, [{"src/a.py": f"k = '{AWS_KEY}'\n"}, {"src/a.py": "k = 1\n"}])
    sha = _git(repo, "rev-parse", "lane~1")
    data = _as_json(_check(repo, ["src/a.py"], "--json"))
    assert [sha[:12] in v["detail"] for v in data["violations"]] == [True]
    assert all(set(v) == {"rule", "path", "detail"} for v in data["violations"])


def test_clean_commits_pass(repo: Path) -> None:
    _lane_steps(repo, [{"src/a.py": "a = 1\n"}, {"src/b.py": "b = 1\n"}, {"src/a.py": "a = 2\n"}])
    assert _check(repo, ["src/a.py", "src/b.py"]).returncode == 0


def test_merge_commit_in_the_lane_is_checked_against_its_first_parent(repo: Path) -> None:
    _lane_steps(repo, [{"src/a.py": "a = 1\n"}])
    _git(repo, "checkout", "-q", "-b", "side", "main")
    (repo / "src" / "s.py").write_text("s = 1\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "side")
    _git(repo, "checkout", "-q", "lane")
    _git(repo, "merge", "-q", "--no-ff", "-m", "merge side", "side")
    _git(repo, "checkout", "-q", "main")
    assert _check(repo, ["src/a.py", "src/s.py"]).returncode == 0


# ---- commit messages -----------------------------------------------------------------------

def test_secret_in_a_commit_message_is_found(repo: Path) -> None:
    _lane_steps(repo, [{"src/a.py": "a = 1\n"}], messages=[f"fix\n\ntoken {AWS_KEY}\n"])
    sha = _git(repo, "rev-parse", "lane")
    done = _check(repo, ["src/a.py"])
    assert done.returncode == 1, done.stdout
    hits = _secret_hits(done)
    assert len(hits) == 1 and "commit message" in hits[0] and sha[:12] in hits[0]
    assert AWS_KEY not in done.stdout


def test_commit_message_violation_can_be_waived_by_naming_the_commit(repo: Path) -> None:
    _lane_steps(repo, [{"src/a.py": "a = 1\n"}], messages=[f"token {AWS_KEY}"])
    sha = _git(repo, "rev-parse", "lane")
    done = _check(repo, ["src/a.py"], "--exception", f"commit:{sha[:12]}=documented fake")
    assert done.returncode == 0, done.stdout


def test_ordinary_commit_message_is_clean(repo: Path) -> None:
    _lane_steps(repo, [{"src/a.py": "a = 1\n"}], messages=["feat: add a\n\nBody text.\n"])
    assert _check(repo, ["src/a.py"]).returncode == 0


# ---- leftover mode refuses to hide a lane check --------------------------------------------

@pytest.mark.parametrize("option", [
    ("--base", "x"), ("--branch", "x"), ("--plan", "x"), ("--lane", "x"), ("--exception", "a=b"),
])
def test_leftover_mode_cannot_be_combined_with_a_lane_check(
    repo: Path, option: tuple[str, str]
) -> None:
    _lane(repo, {"src/extra.py": "b = 1\n"})
    done = _run(repo, "--leftover-processes", "no-such-marker-xyz", *option)
    assert done.returncode == 2 and "--leftover-processes" in done.stderr


def test_a_violating_lane_with_the_leftover_flag_is_not_exit_zero(repo: Path) -> None:
    _lane(repo, {"src/extra.py": "b = 1\n"})
    plan = repo.parent / "plan.json"
    _check(repo, [])
    done = _run(repo, "--base", "main", "--branch", "lane", "--plan", str(plan), "--lane",
                "L1 demo-lane (B1)", "--leftover-processes", "no-such-marker-xyz")
    assert done.returncode != 0

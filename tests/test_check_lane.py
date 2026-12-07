"""Acceptance check for a lane branch, part 1 (scripts/check_lane.py, round 118).

Rules allowed_files, link and protected_path, usage errors, JSON output and pure helpers.
Every case builds a throwaway git repo (``check_lane_support``) and runs the script as a
subprocess, so exit codes and output are what an integrator sees.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from check_lane_support import (
    LANE,
    _as_json,
    _check,
    _git,
    _lane,
    _load_module,
    _run,
    _violations,
    _write,
    make_repo,
)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    return make_repo(tmp_path)

# ---- (a) allowed_files -------------------------------------------------------------------

def test_a_file_listed_in_allowed_files_passes(repo: Path) -> None:
    branch = _lane(repo, {"src/new.py": "a = 1\n"})
    done = _check(repo, ["src/new.py"], branch=branch)
    assert done.returncode == 0, done.stdout + done.stderr
    assert _violations(done) == []


def test_a_file_outside_allowed_files_is_one_violation_line(repo: Path) -> None:
    _lane(repo, {"src/new.py": "a = 1\n", "src/extra.py": "b = 1\n"})
    done = _check(repo, ["src/new.py"])
    assert done.returncode == 1
    lines = _violations(done)
    assert len(lines) == 1 and "src/extra.py" in lines[0] and "allowed_files" in lines[0]


def test_changelog_is_always_allowed(repo: Path) -> None:
    _lane(repo, {"CHANGELOG.md": "# Changelog\nmore\n", "src/new.py": "a = 1\n"})
    assert _check(repo, ["src/new.py"]).returncode == 0


def test_deleting_an_unlisted_file_is_a_violation(repo: Path) -> None:
    _lane(repo, {"src/old.py": None})
    done = _check(repo, [])
    assert done.returncode == 1 and "src/old.py" in done.stdout


def test_rename_counts_for_both_paths(repo: Path) -> None:
    _lane(repo, {"src/old.py": None, "src/renamed.py": "old = 1\n"})
    both = _check(repo, ["src/old.py", "src/renamed.py"])
    assert both.returncode == 0, both.stdout
    only_new = _check(repo, ["src/renamed.py"])
    assert only_new.returncode == 1
    assert any("src/old.py" in ln for ln in _violations(only_new))
    only_old = _check(repo, ["src/old.py"])
    assert only_old.returncode == 1
    assert any("src/renamed.py" in ln for ln in _violations(only_old))


def test_exception_waives_the_path_and_is_printed(repo: Path) -> None:
    _lane(repo, {"src/new.py": "a = 1\n", "src/extra.py": "b = 1\n"})
    done = _check(repo, ["src/new.py"], "--exception", "src/extra.py=needed for B9")
    assert done.returncode == 0, done.stdout
    assert "src/extra.py" in done.stdout and "needed for B9" in done.stdout
    assert "exception" in done.stdout.lower()


def test_exception_reason_may_contain_equals_sign(repo: Path) -> None:
    _lane(repo, {"src/extra.py": "b = 1\n"})
    done = _check(repo, [], "--exception", "src/extra.py=reason a=b")
    assert done.returncode == 0 and "reason a=b" in done.stdout


@pytest.mark.parametrize("bad", ["src/extra.py", "=reason", "src/extra.py=", "src/extra.py=  "])
def test_malformed_exception_is_a_usage_error(repo: Path, bad: str) -> None:
    _lane(repo, {"src/extra.py": "b = 1\n"})
    assert _check(repo, [], "--exception", bad).returncode == 2


def test_exception_for_another_path_does_not_waive(repo: Path) -> None:
    _lane(repo, {"src/extra.py": "b = 1\n"})
    done = _check(repo, [], "--exception", "src/else.py=nope")
    assert done.returncode == 1


# ---- (b) symlinks and gitlinks -----------------------------------------------------------

def test_symlink_is_a_violation_even_when_listed(repo: Path) -> None:
    _git(repo, "checkout", "-q", "-b", "lane")
    (repo / "link").symlink_to("README.md")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "link")
    _git(repo, "checkout", "-q", "main")
    done = _check(repo, ["link"])
    assert done.returncode == 1
    assert any("link" in ln and "symlink" in ln for ln in _violations(done))


def test_gitlink_is_a_violation(repo: Path) -> None:
    sha = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "-q", "-b", "lane")
    _git(repo, "update-index", "--add", "--cacheinfo", f"160000,{sha},vendor/sub")
    _git(repo, "commit", "-qm", "gitlink")
    _git(repo, "checkout", "-q", "main")
    done = _check(repo, ["vendor/sub"])
    assert done.returncode == 1
    assert any("vendor/sub" in ln and "gitlink" in ln for ln in _violations(done))


def test_exception_does_not_waive_a_symlink(repo: Path) -> None:
    _git(repo, "checkout", "-q", "-b", "lane")
    (repo / "link").symlink_to("README.md")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "link")
    _git(repo, "checkout", "-q", "main")
    assert _check(repo, ["link"], "--exception", "link=please").returncode == 1


def test_symlink_turned_into_a_file_is_a_change_to_a_symlink(repo: Path) -> None:
    _git(repo, "checkout", "-q", "-b", "mid")
    (repo / "link").symlink_to("README.md")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "link")
    _git(repo, "checkout", "-q", "-b", "lane")
    (repo / "link").unlink()
    _write(repo, "link", "plain\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "plain")
    _git(repo, "checkout", "-q", "main")
    done = _check(repo, ["link"], base="mid")
    assert done.returncode == 1 and any("symlink" in ln for ln in _violations(done))



# ---- (d) protected paths -----------------------------------------------------------------

# Named once on single lines: the public export gate reads quoted names of private files.
REDEPLOY = "deploy/redeploy-beta.sh"
AGENTS_FILE = "AGENTS.md"
CLAUDE_FILE = "CLAUDE.md"

PROTECTED = [
    ".github/workflows/ci.yml", REDEPLOY, ".env", "app/.env", "certs/server.pem",
    "keys/id.key", "partners/acme/notes.md", "node_modules/pkg/index.js", "sdk/node_modules/x.js",
    ".venv/bin/python", AGENTS_FILE, CLAUDE_FILE,
    ".env.production", ".env.local", "app/.env.staging", "id_rsa", "home/.ssh/id_ed25519",
    "keys/id_ecdsa.bak.pem", "srv.PEM", "certs/client.p12", "certs/client.PFX", "server.KEY",
    ".GitHub/workflows/ci.yml", "Partners/acme/notes.md",
]


@pytest.mark.parametrize("path", PROTECTED)
def test_protected_path_is_refused_even_when_listed(repo: Path, path: str) -> None:
    _lane(repo, {path: "content\n"})
    done = _check(repo, [path])
    assert done.returncode == 1
    assert any(path in ln and "protected_path" in ln for ln in _violations(done))


@pytest.mark.parametrize("path", PROTECTED)
def test_protected_path_passes_only_with_an_explicit_exception(repo: Path, path: str) -> None:
    _lane(repo, {path: "content\n"})
    done = _check(repo, [path], "--exception", f"{path}=owner asked for it")
    assert done.returncode == 0, done.stdout
    assert "owner asked for it" in done.stdout


@pytest.mark.parametrize(
    "path",
    [".env.example", ".env.sample", ".env.template", REDEPLOY + ".md", "docs/AGENTS.md.txt",
     "src/monkey.py", ".github_notes.md", "src/id_rsa_notes.py", "docs/envoy.md"],
)
def test_lookalike_paths_are_not_protected(repo: Path, path: str) -> None:
    _lane(repo, {path: "content\n"})
    assert _check(repo, [path]).returncode == 0


def test_an_unlisted_protected_path_reports_both_rules(repo: Path) -> None:
    _lane(repo, {".github/workflows/ci.yml": "on: push\n"})
    rules = {ln.split()[1] for ln in _violations(_check(repo, []))}
    assert rules == {"allowed_files", "protected_path"}



# ---- usage errors and output -------------------------------------------------------------

def test_unknown_lane_name_is_a_usage_error(repo: Path) -> None:
    _lane(repo, {"src/new.py": "a = 1\n"})
    done = _check(repo, ["src/new.py"], lane="L1 demo-lane")
    assert done.returncode == 2 and "L1 demo-lane" in done.stderr


def test_unreadable_plan_is_a_usage_error(repo: Path, tmp_path: Path) -> None:
    _lane(repo, {"src/new.py": "a = 1\n"})
    broken = tmp_path / "broken.json"
    broken.write_text("{nope", encoding="utf-8")
    for plan in (tmp_path / "missing.json", broken):
        done = _run(repo, "--base", "main", "--branch", "lane", "--plan", str(plan), "--lane", LANE)
        assert done.returncode == 2, plan


def test_plan_without_final_lanes_is_a_usage_error(repo: Path, tmp_path: Path) -> None:
    _lane(repo, {"src/new.py": "a = 1\n"})
    plan = tmp_path / "shape.json"
    plan.write_text(json.dumps({"lanes": []}), encoding="utf-8")
    done = _run(repo, "--base", "main", "--branch", "lane", "--plan", str(plan), "--lane", LANE)
    assert done.returncode == 2


@pytest.mark.parametrize(("base", "branch"), [("nope", "lane"), ("main", "nope")])
def test_bad_ref_is_a_usage_error(repo: Path, base: str, branch: str) -> None:
    _lane(repo, {"src/new.py": "a = 1\n"})
    done = _check(repo, ["src/new.py"], base=base, branch=branch)
    assert done.returncode == 2 and "nope" in done.stderr


def test_missing_arguments_is_a_usage_error(repo: Path) -> None:
    assert _run(repo, "--base", "main").returncode == 2


def test_json_output_shape(repo: Path) -> None:
    _lane(repo, {"src/new.py": "a = 1\n", "src/extra.py": "b = 1\n", ".github/x.yml": "a\n"})
    done = _check(repo, ["src/new.py"], "--json", "--exception", "src/extra.py=because")
    assert done.returncode == 1
    data = _as_json(done)
    assert data["lane"] == LANE and data["base"] == "main" and data["branch"] == "lane"
    waived = {"path": "src/extra.py", "reason": "because", "waived": ["allowed_files"]}
    assert data["exceptions"] == [waived]
    found = {(v["rule"], v["path"]) for v in data["violations"]}
    assert found == {("allowed_files", ".github/x.yml"), ("protected_path", ".github/x.yml")}
    assert all(set(v) == {"rule", "path", "detail"} for v in data["violations"])


def test_json_output_for_a_clean_lane(repo: Path) -> None:
    _lane(repo, {"src/new.py": "a = 1\n"})
    done = _check(repo, ["src/new.py"], "--json")
    assert done.returncode == 0
    data = _as_json(done)
    assert data["violations"] == [] and data["exceptions"] == []


def test_unused_exception_is_still_listed(repo: Path) -> None:
    _lane(repo, {"src/new.py": "a = 1\n"})
    done = _check(repo, ["src/new.py"], "--json", "--exception", "src/zzz.py=typo")
    assert _as_json(done)["exceptions"] == [{"path": "src/zzz.py", "reason": "typo", "waived": []}]


def test_all_violations_are_listed_one_per_line(repo: Path) -> None:
    _lane(repo, {"src/a.py": "a = 1\n", "src/b.py": "b = 1\n", "src/c.py": "c = 1\n"})
    assert len(_violations(_check(repo, []))) == 3


def test_the_check_writes_nothing_to_the_repo(repo: Path) -> None:
    _lane(repo, {"src/a.py": "a = 1\n"})
    before = _git(repo, "status", "--porcelain", "--ignored")
    _check(repo, [])
    assert _git(repo, "status", "--porcelain", "--ignored") == before


# ---- pure helpers ------------------------------------------------------------------------

@pytest.mark.parametrize(("path", "expected"), [
    (".github/workflows/ci.yml", True), (REDEPLOY, True), ("a/b/.env", True),
    ("x.pem", True), ("x.key", True), ("partners/p/a.md", True), ("a/node_modules/b", True),
    (".venv/lib/x.py", True), (AGENTS_FILE, True), (CLAUDE_FILE, True), ("sub/CLAUDE.md", True),
    (".env.production", True), (".env.local", True), ("id_rsa", True), ("x/id_ed25519", True),
    ("srv.PEM", True), ("a.p12", True), ("a.PFX", True), (".GitHub/x.yml", True),
    ("sub/agents.MD", True), (".env.example", False), ("src/key_utils.py", False),
    ("deploy/other.sh", False), ("id_rsa.pub", False),
    ("docs/partners.md", False), ("README.md", False),
])
def test_is_protected(path: str, expected: bool) -> None:
    assert _load_module().is_protected(path) is expected


def test_parse_raw_reads_renames_and_modes() -> None:
    raw = (b":100644 100644 aaa bbb M\0src/a.py\0"
           b":100644 100644 aaa bbb R097\0src/old.py\0src/new.py\0"
           b":000000 120000 000 ccc A\0link\0")
    changes = _load_module().parse_raw(raw)
    assert [(c.status, c.paths, c.old_mode, c.new_mode) for c in changes] == [
        ("M", ("src/a.py",), "100644", "100644"),
        ("R", ("src/old.py", "src/new.py"), "100644", "100644"),
        ("A", ("link",), "000000", "120000"),
    ]

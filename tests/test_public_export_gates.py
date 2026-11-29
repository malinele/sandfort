"""The public export passes its fast gates, and its tests that name an excluded path still pass.

Runs `scripts/export_public.sh --ref REF TARGET` (no `--run-tests`) and requires exit 0 and no
`FAIL` line. REF is a throwaway commit of the working tree (tracked and untracked files, built
with a temporary index so no branch, tag or index of the repository changes), unless
`SANDFORT_EXPORT_REF` names another commit, which is how a known-bad revision is checked. A leak
is therefore caught before it is committed.

The deps gate of the script ignores module-level path constants, so a test that reads a private
file through one passes the fast gates and fails only in the slow `--run-tests` run. The second
test closes that gap: it runs, inside the exported tree, every test file that names an excluded
path and requires them to pass (a test that needs a private file must carry a `skipif`). The
slow gate (a fresh venv and the whole suite) stays behind `--run-tests`.

The script is private, so these tests skip in the public tree. They also skip when `git` or the
commit history is not available.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple

import pytest

ROOT = Path(__file__).resolve().parent.parent
EXPORT_SCRIPT = ROOT / "scripts" / "export_public.sh"
REF_ENV = "SANDFORT_EXPORT_REF"
DEFAULT_REF = "HEAD"
EXPORT_TIMEOUT_SECONDS = 180
SUBSET_TIMEOUT_SECONDS = 600
SNAPSHOT_IDENTITY = {
    "GIT_AUTHOR_NAME": "export-guard",
    "GIT_AUTHOR_EMAIL": "export-guard@invalid",
    "GIT_COMMITTER_NAME": "export-guard",
    "GIT_COMMITTER_EMAIL": "export-guard@invalid",
}
# Path segments too common to select a test file by themselves, and file names that stand for
# their parent directory (`deploy/umami/README.md` is named by `umami`, not by `README.md`).
GENERIC_SEGMENTS = frozenset({"deploy", "scripts", "docs"})
GENERIC_FILE_NAMES = frozenset({"README.md"})
EXPORT_PYTHON_PATHS = ("src", "sdk/python/src", "cli/src")

needs_export_script = pytest.mark.skipif(
    not EXPORT_SCRIPT.is_file(), reason="private export script not present in public tree"
)
needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not available")


def _git(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-c", "commit.gpgsign=false", "-C", str(ROOT), *args],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )


def _snapshot_commit() -> str | None:
    """A commit of the working tree on top of HEAD, built with a temporary index."""
    index = _git("rev-parse", "--path-format=absolute", "--git-path", "index").stdout.strip()
    if not index or not Path(index).is_file():
        return None
    with tempfile.TemporaryDirectory() as tmp:
        temp_index = Path(tmp) / "index"
        shutil.copyfile(index, temp_index)
        env = {**os.environ, **SNAPSHOT_IDENTITY, "GIT_INDEX_FILE": str(temp_index)}
        if _git("add", "-A", env=env).returncode != 0:
            return None
        tree = _git("write-tree", env=env)
        if tree.returncode != 0:
            return None
        commit = _git(
            "commit-tree", tree.stdout.strip(), "-p", "HEAD", "-m", "export guard", env=env
        )
    return commit.stdout.strip() if commit.returncode == 0 else None


def _is_commit(ref: str) -> bool:
    return _git("rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}").returncode == 0


def _resolve_ref() -> str | None:
    named = os.environ.get(REF_ENV)
    if named is not None:
        return named if _is_commit(named) else None
    return _snapshot_commit() or (DEFAULT_REF if _is_commit(DEFAULT_REF) else None)


def failing_lines(output: str) -> list[str]:
    return [line for line in output.splitlines() if line.startswith("FAIL")]


class ExcludedNames(NamedTuple):
    dirs: frozenset[str]
    files: frozenset[str]


def excluded_names(script_text: str) -> ExcludedNames:
    """The names a test uses to reach an excluded path, read from the EXCLUDES array."""
    block = re.search(r"^EXCLUDES=\((.*?)^\)", script_text, re.DOTALL | re.MULTILINE)
    if block is None:
        raise AssertionError("EXCLUDES array not found in the export script")
    entries = re.sub(r"#[^\n]*", "", block.group(1)).split()
    dirs: set[str] = set()
    files: set[str] = set()
    for entry in entries:
        parts = entry.rstrip("/").split("/")
        if entry.endswith("/"):
            dirs.add("/".join(parts))
        elif len(parts) > 1 and parts[-1] in GENERIC_FILE_NAMES:
            dirs.add(parts[-2])
        else:
            files.add(parts[-1])
    return ExcludedNames(frozenset(dirs - GENERIC_SEGMENTS), frozenset(files))


def files_naming_excluded_paths(tests_dir: Path, names: ExcludedNames) -> list[Path]:
    """Test files that name an excluded directory in a path or an excluded file in quotes.

    A directory counts as `"name/...` or `/ "name"` only, so a dict key such as `"context"` does
    not select a file. A file counts when its name is quoted or follows a slash.
    """
    dir_alt = "|".join(re.escape(name) for name in sorted(names.dirs))
    file_alt = "|".join(re.escape(name) for name in sorted(names.files))
    pattern = re.compile(
        rf"""(?:["'/](?:{dir_alt})/|/\s*["'](?:{dir_alt})["']|["'/](?:{file_alt})["'])"""
    )
    return [
        path
        for path in sorted(tests_dir.glob("test_*.py"))
        if pattern.search(path.read_text(encoding="utf-8", errors="replace"))
    ]


def _make_throwaway_repo(target: Path) -> None:
    """Commit and tag the exported tree, as `--run-tests` does (release page tests need a tag)."""
    identity = ["-c", "user.name=export-guard", "-c", "user.email=export-guard@invalid"]
    for args in (
        ["init", "-q"],
        ["add", "-A"],
        [*identity, "commit", "-qm", "export-guard"],
        [*identity, "tag", "-a", "v0.0.0", "-m", "export-guard"],
    ):
        done = subprocess.run(
            ["git", *args], cwd=target, capture_output=True, text=True, check=False
        )
        assert done.returncode == 0, done.stderr


@pytest.fixture(scope="module")
def export(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, str]:
    ref = _resolve_ref()
    if ref is None:
        pytest.skip("the commit history is not available")
    target = tmp_path_factory.mktemp("export") / "tree"
    done = subprocess.run(
        ["bash", str(EXPORT_SCRIPT), "--ref", ref, str(target)],
        capture_output=True,
        text=True,
        check=False,
        timeout=EXPORT_TIMEOUT_SECONDS,
    )
    return target, done.stdout + done.stderr + f"\nexit status {done.returncode}\n"


@needs_export_script
@needs_git
def test_public_export_fast_gates_pass(export: tuple[Path, str]) -> None:
    _, output = export
    assert output.endswith("exit status 0\n") and not failing_lines(output), (
        f"the export failed its gates:\n{output}"
    )


@needs_export_script
@needs_git
def test_exported_tests_naming_excluded_paths_pass(export: tuple[Path, str]) -> None:
    target, _ = export
    names = excluded_names(EXPORT_SCRIPT.read_text(encoding="utf-8"))
    files = files_naming_excluded_paths(target / "tests", names)
    assert files, "no exported test names an excluded path, so the selection is broken"
    _make_throwaway_repo(target)
    env = {
        **os.environ,
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": os.pathsep.join(str(target / part) for part in EXPORT_PYTHON_PATHS),
    }
    done = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-m", "not docker"]
        + [str(path.relative_to(target)) for path in files],
        cwd=target,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=SUBSET_TIMEOUT_SECONDS,
    )
    assert done.returncode == 0, (
        f"{len(files)} exported test file(s) naming an excluded path failed in the exported "
        f"tree (a test that reads a private file needs a skipif):\n"
        f"{(done.stdout + done.stderr)[-6000:]}"
    )


def test_failing_lines_picks_only_gate_failures() -> None:
    sample = (
        "PASS  placeholders\nFAIL  deps: 2 hit(s)\n      FAIL in a path\nRESULT: gates failed\n"
    )
    assert failing_lines(sample) == ["FAIL  deps: 2 hit(s)"]


def test_excluded_names_come_from_the_excludes_array() -> None:
    script = (
        "EXCLUDES=(\n  hidden/ secret/\n  NOTES.md docs/BOOK.md\n"
        "  deploy/zeta/README.md  # comment words\n  scripts/gen/   # templates\n)\n"
    )
    names = excluded_names(script)
    assert names.dirs == {"hidden", "secret", "zeta", "scripts/gen"}
    assert names.files == {"NOTES.md", "BOOK.md"}


def test_selection_matches_paths_not_bare_words(tmp_path: Path) -> None:
    (tmp_path / "test_a.py").write_text('p = ROOT / "secret" / "x.md"\n', encoding="utf-8")
    (tmp_path / "test_b.py").write_text('p = "secret/inner/x.md"\n', encoding="utf-8")
    (tmp_path / "test_c.py").write_text('body = {"secret": 1}\n', encoding="utf-8")
    (tmp_path / "test_d.py").write_text('p = ROOT / "NOTES.md"\n', encoding="utf-8")
    (tmp_path / "test_e.py").write_text("the NOTES.md file\n", encoding="utf-8")
    names = ExcludedNames(frozenset({"secret"}), frozenset({"NOTES.md"}))
    picked = files_naming_excluded_paths(tmp_path, names)
    assert [path.name for path in picked] == ["test_a.py", "test_b.py", "test_d.py"]

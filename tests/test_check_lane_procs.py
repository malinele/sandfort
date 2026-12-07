"""Leftover process mode of scripts/check_lane.py: command line and working directory matches.

A lane worktree is named ``wf_<id>-<n>``, so ``-1`` is a prefix of ``-10``. A dev server started
with relative paths has no worktree path in its command line, only in its working directory.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from check_lane_support import _run

SLEEP = "import time; time.sleep(120)"
needs_cwd_lookup = pytest.mark.skipif(
    not (Path("/proc/self/cwd").exists() or shutil.which("lsof")),
    reason="no way to read a working directory (no /proc, no lsof)",
)


@contextmanager
def _child(*argv: str, cwd: Path | None = None) -> Iterator[subprocess.Popen[bytes]]:
    child = subprocess.Popen([sys.executable, "-c", SLEEP, *argv], cwd=cwd)
    try:
        time.sleep(0.4)
        yield child
    finally:
        child.terminate()
        child.wait(timeout=10)


def _tree(tmp_path: Path, *names: str) -> list[Path]:
    paths = [(tmp_path / name).resolve() for name in names]
    for path in paths:
        path.mkdir(parents=True)
    return paths


@needs_cwd_lookup
def test_a_process_with_the_worktree_as_cwd_and_no_path_in_its_command_is_found(
    tmp_path: Path,
) -> None:
    (worktree,) = _tree(tmp_path, "wf_x-1")
    with _child(cwd=worktree) as child:
        found = _run(tmp_path, "--leftover-processes", str(worktree))
        assert found.returncode == 1, found.stdout + found.stderr
        assert str(child.pid) in found.stdout


@needs_cwd_lookup
def test_a_process_in_a_subdirectory_of_the_worktree_is_found(tmp_path: Path) -> None:
    (worktree, inner) = _tree(tmp_path, "wf_x-1", "wf_x-1/sdk/typescript")
    with _child(cwd=inner) as child:
        found = _run(tmp_path, "--leftover-processes", str(worktree))
        assert found.returncode == 1 and str(child.pid) in found.stdout


@needs_cwd_lookup
def test_a_process_in_a_sibling_worktree_with_the_same_prefix_is_not_found(tmp_path: Path) -> None:
    (worktree, sibling) = _tree(tmp_path, "wf_x-1", "wf_x-10")
    with _child(cwd=sibling):
        found = _run(tmp_path, "--leftover-processes", str(worktree))
        assert found.returncode == 0, found.stdout


def test_a_command_line_in_a_sibling_worktree_with_the_same_prefix_is_not_found(
    tmp_path: Path,
) -> None:
    (worktree, sibling) = _tree(tmp_path, "wf_x-1", "wf_x-10")
    with _child(str(sibling / "marker")):
        found = _run(tmp_path, "--leftover-processes", str(worktree))
        assert found.returncode == 0, found.stdout


def test_a_command_line_inside_the_worktree_is_found(tmp_path: Path) -> None:
    (worktree,) = _tree(tmp_path, "wf_x-1")
    with _child(str(worktree / "marker")) as child:
        found = _run(tmp_path, "--leftover-processes", str(worktree))
        assert found.returncode == 1 and str(child.pid) in found.stdout


def test_a_command_line_with_the_marker_inside_another_path_is_not_found(tmp_path: Path) -> None:
    (worktree,) = _tree(tmp_path, "wf_x-1")
    elsewhere = tmp_path / "copy" / worktree.relative_to("/")
    with _child(str(elsewhere / "marker")):
        found = _run(tmp_path, "--leftover-processes", str(worktree))
        assert found.returncode == 0, found.stdout


def test_a_command_line_with_the_marker_in_quotes_or_after_equals_is_found(tmp_path: Path) -> None:
    (worktree,) = _tree(tmp_path, "wf_x-1")
    with _child(f'--dir="{worktree}"', f"--root={worktree}/sub") as child:
        found = _run(tmp_path, "--leftover-processes", str(worktree))
        assert found.returncode == 1 and str(child.pid) in found.stdout


@needs_cwd_lookup
def test_the_checker_run_from_inside_the_worktree_does_not_report_itself(tmp_path: Path) -> None:
    (worktree,) = _tree(tmp_path, "wf_x-1")
    found = _run(worktree, "--leftover-processes", str(worktree))
    assert found.returncode == 0, found.stdout
    assert found.stdout.strip() == ""


def test_a_marker_with_a_trailing_slash_matches_like_the_plain_path(tmp_path: Path) -> None:
    (worktree,) = _tree(tmp_path, "wf_x-1")
    with _child(str(worktree / "marker")) as child:
        found = _run(tmp_path, "--leftover-processes", f"{worktree}/")
        assert found.returncode == 1 and str(child.pid) in found.stdout


@needs_cwd_lookup
def test_a_marker_that_is_a_symlink_to_the_worktree_matches_its_real_path(tmp_path: Path) -> None:
    (worktree,) = _tree(tmp_path, "wf_x-1")
    link = tmp_path / "link-to-worktree"
    link.symlink_to(worktree)
    with _child(cwd=worktree) as child:
        found = _run(tmp_path, "--leftover-processes", str(link))
        assert found.returncode == 1 and str(child.pid) in found.stdout


@pytest.mark.parametrize("marker", ["/", "//", ""])
def test_a_marker_without_a_name_is_a_usage_error(tmp_path: Path, marker: str) -> None:
    assert _run(tmp_path, "--leftover-processes", marker).returncode == 2


def test_the_marker_may_be_a_plain_word_in_a_command_line(tmp_path: Path) -> None:
    with _child("lane-marker-word-r118") as child:
        found = _run(tmp_path, "--leftover-processes", "lane-marker-word-r118")
        assert found.returncode == 1 and str(child.pid) in found.stdout


def test_a_relative_marker_does_not_match_by_working_directory(tmp_path: Path) -> None:
    (worktree,) = _tree(tmp_path, "wf_x-1")
    with _child(cwd=worktree):
        found = _run(tmp_path, "--leftover-processes", os.path.basename(worktree))
        assert found.returncode == 0, found.stdout

"""Helpers for the check_lane tests: throwaway git repos with a main commit and lane branches.

Secret-shaped strings are assembled at run time by the tests, so no file holds one literally.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "check_lane.py"
LANE = "L1 demo-lane (B1)"


def _load_module():
    spec = importlib.util.spec_from_file_location("check_lane", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["check_lane"] = module
    spec.loader.exec_module(module)
    return module


def _git(root: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@invalid", *args],
        cwd=root, check=True, capture_output=True, text=True,
    )
    return done.stdout.strip()


def _write(root: Path, rel: str, text: str = "x = 1\n") -> None:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")


def _lines(count: int) -> str:
    return "".join(f"x = {i}\n" for i in range(count))


def make_repo(tmp_path: Path) -> Path:
    """A repo with one ``main`` commit (README.md, src/old.py, CHANGELOG.md)."""
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    _write(root, "README.md", "readme\n")
    _write(root, "src/old.py", "old = 1\n")
    _write(root, "CHANGELOG.md", "# Changelog\n")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "base")
    return root


class Symlink(str):
    """A change value that makes a symlink to the given target instead of a regular file."""


def _lane_steps(root: Path, steps: list[dict[str, str | None]], name: str = "lane",
                frm: str = "main", messages: list[str] | None = None) -> str:
    """One commit per step on a new branch (path to text, None deletes, Symlink links)."""
    _git(root, "checkout", "-q", "-b", name, frm)
    for index, changes in enumerate(steps):
        for rel, text in changes.items():
            if text is None:
                _git(root, "rm", "-q", rel)
            elif isinstance(text, Symlink):
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).symlink_to(str(text))
            else:
                _write(root, rel, text)
        _git(root, "add", "-A")
        message = messages[index] if messages else f"lane {name} {index}"
        _git(root, "commit", "-qm", message)
    _git(root, "checkout", "-q", "main")
    return name


def _lane(root: Path, changes: dict[str, str | None], name: str = "lane", frm: str = "main") -> str:
    """Commit ``changes`` (path to text, None deletes) on a new branch, back on main after."""
    return _lane_steps(root, [changes], name, frm)


def _plan(root: Path, allowed: list[str], lane: str = LANE) -> Path:
    path = root.parent / "plan.json"
    path.write_text(json.dumps({"final": {"lanes": [
        {"name": lane, "allowed_files": allowed},
        {"name": "other lane", "allowed_files": ["unrelated.py"]},
    ]}}), encoding="utf-8")
    return path


def _run(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], cwd=root,
                          capture_output=True, text=True, check=False)


def _check(root: Path, allowed: list[str], *extra: str, branch: str = "lane",
           lane: str = LANE, base: str = "main") -> subprocess.CompletedProcess[str]:
    plan = _plan(root, allowed)
    return _run(root, "--base", base, "--branch", branch, "--plan", str(plan),
                "--lane", lane, *extra)


def _violations(done: subprocess.CompletedProcess[str]) -> list[str]:
    return [ln for ln in done.stdout.splitlines() if ln.startswith("VIOLATION")]


def _as_json(done: subprocess.CompletedProcess[str]) -> dict:
    return json.loads(done.stdout)

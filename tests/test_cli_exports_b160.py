"""B160 and B158: the CLI re-export of REASONS type-checks, and no tracked symlink escapes the tree.

`sandfort_cli.audit` re-exports `REASONS` because tests import it from there. Under
`mypy --strict` (no implicit re-export) the import must come from the module that defines it.
B158: `sdk/typescript/node_modules` was committed as a symlink to an absolute path, because the
ignore pattern `node_modules/` does not match a symlink.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
AUDIT = ROOT / "cli" / "src" / "sandfort_cli" / "audit.py"
SYMLINK_MODE = "120000"

needs_git = pytest.mark.skipif(
    shutil.which("git") is None or not (ROOT / ".git").exists(),
    reason="needs git and the repository history",
)


def test_reasons_is_importable_from_audit_and_is_the_defining_object() -> None:
    from sandfort_cli import audit, audit_verify_reasons

    assert audit.REASONS is audit_verify_reasons.REASONS
    assert audit.REASONS


def test_audit_reasons_import_names_the_defining_module() -> None:
    source = AUDIT.read_text(encoding="utf-8")
    assert "from sandfort_cli.audit_verify_reasons import" in source
    assert "from sandfort_cli.audit_verify_cmd import (\n    REASONS" not in source


def test_audit_module_passes_mypy_strict_without_reasons_error() -> None:
    mypy = shutil.which("mypy") or str(Path(sys.executable).parent / "mypy")
    if not Path(mypy).exists():
        pytest.skip("mypy is not installed")
    env_path = f"{ROOT / 'src'}:{ROOT / 'sdk/python/src'}:{ROOT / 'cli/src'}"
    result = subprocess.run(
        [mypy, "--strict", "--no-incremental", str(AUDIT)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        env={"PATH": "/usr/bin:/bin", "MYPYPATH": env_path},
        timeout=300,
        check=False,
    )
    assert "does not explicitly export" not in result.stdout, result.stdout
    assert 'attribute "REASONS"' not in result.stdout, result.stdout
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Success: no issues found" in result.stdout, result.stdout + result.stderr


@needs_git
def test_no_tracked_symlink_under_the_typescript_sdk() -> None:
    listing = subprocess.run(
        ["git", "ls-files", "-s", "--", "sdk/typescript"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    symlinks = [line for line in listing.splitlines() if line.startswith(SYMLINK_MODE)]
    assert symlinks == []


@needs_git
def test_node_modules_is_ignored_even_as_a_symlink() -> None:
    for relative in ("sdk/typescript/node_modules", "node_modules"):
        result = subprocess.run(
            ["git", "check-ignore", "-q", relative],
            cwd=ROOT,
            check=False,
        )
        assert result.returncode == 0, f"{relative} is not ignored"

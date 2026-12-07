"""File size ratchet (B101c, B47 policy).

Every git-tracked ``*.py``, ``*.ts`` and ``*.sh`` file is at most 400 lines,
except the files in ``tests/file_size_allowlist.json``. Those predate the rule
and may not grow. The unit cases run the script against a throwaway git repo.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "file_size_allowlist.py"
ALLOWLIST_NAME = "tests/file_size_allowlist.json"
LIMIT = 400


def _load_module():
    spec = importlib.util.spec_from_file_location("file_size_allowlist", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["file_size_allowlist"] = module
    spec.loader.exec_module(module)
    return module


fsa = _load_module()


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)


def _lines(count: int) -> str:
    return "".join(f"x = {i}\n" for i in range(count))


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    _git(tmp_path, "init", "-q")
    return tmp_path


def _add(root: Path, name: str, count: int) -> None:
    target = root / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(_lines(count), encoding="utf-8")
    _git(root, "add", name)


def _allow(root: Path, files: dict[str, int]) -> Path:
    path = root / ALLOWLIST_NAME
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"limit": LIMIT, "files": files}), encoding="utf-8")
    return path


def _run(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(root), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def _snapshot(root: Path) -> dict[str, bytes]:
    return {
        str(p.relative_to(root)): p.read_bytes()
        for p in sorted(root.rglob("*"))
        if p.is_file() and ".git" not in p.relative_to(root).parts
    }


def test_new_401_line_file_fails(repo: Path) -> None:
    _add(repo, "src/new_module.py", LIMIT + 1)
    _allow(repo, {})
    result = _run(repo, "--check")
    assert result.returncode == 1
    assert "src/new_module.py" in result.stderr
    assert "401" in result.stderr


def test_unlisted_400_line_file_passes(repo: Path) -> None:
    _add(repo, "src/edge.py", LIMIT)
    _allow(repo, {})
    result = _run(repo, "--check")
    assert result.returncode == 0, result.stderr


def test_listed_file_one_line_longer_fails(repo: Path) -> None:
    _add(repo, "src/old.py", 501)
    _allow(repo, {"src/old.py": 500})
    result = _run(repo, "--check")
    assert result.returncode == 1
    assert "src/old.py" in result.stderr
    assert "500" in result.stderr and "501" in result.stderr


def test_listed_file_that_shrank_passes(repo: Path) -> None:
    _add(repo, "src/old.py", 450)
    _allow(repo, {"src/old.py": 500})
    assert _run(repo, "--check").returncode == 0


def test_listed_file_at_its_recorded_count_passes(repo: Path) -> None:
    _add(repo, "src/old.py", 500)
    _allow(repo, {"src/old.py": 500})
    assert _run(repo, "--check").returncode == 0


def test_listed_file_that_no_longer_exists_passes(repo: Path) -> None:
    _allow(repo, {"src/gone.py": 500})
    assert _run(repo, "--check").returncode == 0


def test_check_writes_nothing(repo: Path) -> None:
    _add(repo, "src/new_module.py", LIMIT + 5)
    _add(repo, "src/old.py", 450)
    _allow(repo, {"src/old.py": 500, "src/small.py": 450})
    before = _snapshot(repo)
    result = _run(repo, "--check")
    assert result.returncode == 1
    assert _snapshot(repo) == before


def test_check_without_allowlist_file_writes_nothing(repo: Path) -> None:
    _add(repo, "src/big.py", LIMIT + 1)
    before = _snapshot(repo)
    result = _run(repo, "--check")
    assert result.returncode == 1
    assert _snapshot(repo) == before


def test_default_mode_is_check_and_writes_nothing(repo: Path) -> None:
    _add(repo, "src/ok.py", 10)
    _allow(repo, {})
    before = _snapshot(repo)
    assert _run(repo).returncode == 0
    assert _snapshot(repo) == before


def test_only_tracked_py_ts_sh_outside_site_and_node_modules_count(repo: Path) -> None:
    for name in ("a.py", "b.ts", "c.sh"):
        _add(repo, f"src/{name}", LIMIT + 1)
    for name in ("site/x.py", "sdk/node_modules/pkg/y.ts", "docs/readme.md", "src/d.json"):
        _add(repo, name, LIMIT + 50)
    (repo / "src" / "untracked.py").write_text(_lines(LIMIT + 50), encoding="utf-8")
    measured = fsa.measure(repo)
    assert measured == {"src/a.py": 401, "src/b.ts": 401, "src/c.sh": 401}


def test_line_count_counts_a_last_line_without_newline(repo: Path) -> None:
    target = repo / "src" / "tail.py"
    target.parent.mkdir()
    target.write_text(_lines(LIMIT) + "last = 1", encoding="utf-8")
    _git(repo, "add", "src/tail.py")
    assert fsa.measure(repo) == {"src/tail.py": LIMIT + 1}


def test_write_creates_the_file_and_drops_small_entries(repo: Path) -> None:
    _add(repo, "src/big.py", 450)
    _add(repo, "src/shrunk.py", LIMIT)
    path = _allow(repo, {"src/big.py": 460, "src/shrunk.py": 410, "src/gone.py": 500})
    result = _run(repo, "--write")
    assert result.returncode == 0, result.stderr
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data == {"limit": LIMIT, "files": {"src/big.py": 450}}


def test_write_is_deterministic_and_sorted(repo: Path) -> None:
    for name in ("src/z.py", "src/a.py", "tests/m.py"):
        _add(repo, name, 420)
    assert _run(repo, "--write").returncode == 0
    path = repo / ALLOWLIST_NAME
    first = path.read_bytes()
    assert _run(repo, "--write").returncode == 0
    assert path.read_bytes() == first
    assert first.endswith(b"\n")
    keys = list(json.loads(first)["files"])
    assert keys == sorted(keys)
    assert _run(repo, "--check").returncode == 0


def test_write_refuses_growth_unless_allowed(repo: Path) -> None:
    _add(repo, "src/old.py", 505)
    _add(repo, "src/new_module.py", 410)
    path = _allow(repo, {"src/old.py": 500})
    before = path.read_bytes()
    result = _run(repo, "--write")
    assert result.returncode == 1
    assert path.read_bytes() == before
    assert "--allow-growth" in result.stderr
    assert _run(repo, "--write", "--allow-growth").returncode == 0
    files = json.loads(path.read_text(encoding="utf-8"))["files"]
    assert files == {"src/new_module.py": 410, "src/old.py": 505}


def test_check_message_says_how_to_regenerate(repo: Path) -> None:
    _add(repo, "src/big.py", LIMIT + 1)
    _allow(repo, {})
    message = _run(repo, "--check").stderr
    assert "scripts/file_size_allowlist.py --write" in message
    assert "split" in message


def test_check_and_write_are_exclusive(repo: Path) -> None:
    _allow(repo, {})
    assert _run(repo, "--check", "--write").returncode == 2


def test_broken_allowlist_is_an_error(repo: Path) -> None:
    path = repo / ALLOWLIST_NAME
    path.parent.mkdir(parents=True)
    path.write_text("{not json", encoding="utf-8")
    result = _run(repo, "--check")
    assert result.returncode == 2
    assert "file_size_allowlist.json" in result.stderr


def test_render_sorts_the_keys_whatever_the_input_order() -> None:
    rendered = fsa.render_allowlist({"z.py": 401, "a.py": 402})
    assert rendered == (
        '{\n  "limit": 400,\n  "files": {\n    "a.py": 402,\n    "z.py": 401\n  }\n}\n'
    )


def test_find_violations_is_pure() -> None:
    measured = {"a.py": 401, "b.py": 520, "c.py": 410}
    allowed = {"b.py": 500, "c.py": 410}
    problems = fsa.find_violations(measured, allowed)
    assert [p.split(":")[0] for p in problems] == ["a.py", "b.py"]


def test_real_repository_respects_the_ratchet() -> None:
    probe = subprocess.run(
        ["git", "rev-parse", "--is-inside-work-tree"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if probe.returncode != 0:
        pytest.skip("not a git checkout")
    allowed = fsa.load_allowlist(REPO_ROOT / ALLOWLIST_NAME)
    problems = fsa.find_violations(fsa.measure(REPO_ROOT), allowed)
    assert not problems, (
        "File size ratchet violated. Split the file or move the added code into a new "
        "module. Do not raise a recorded count. If other files shrank or were split, "
        "run `.venv/bin/python scripts/file_size_allowlist.py --write` and review the "
        "diff of tests/file_size_allowlist.json.\n" + "\n".join(problems)
    )


def test_script_and_test_stay_under_the_limit() -> None:
    for path in (SCRIPT, Path(__file__)):
        assert fsa.count_lines(path) < LIMIT


EXPORT_SCRIPT = (
    "set -e\nEXCLUDES=(\n  vendor_private/ notes/\n  tools/private_tool.sh  # a comment\n"
    "  PRIVATE_NOTES.md\n)\necho done\n"
)


def _add_export_script(root: Path, text: str = EXPORT_SCRIPT) -> None:
    target = root / "scripts" / "export_public.sh"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")


def test_paths_in_the_export_excludes_are_not_measured(repo: Path) -> None:
    _add_export_script(repo)
    for name in ("vendor_private/x.py", "notes/deep/y.ts", "tools/private_tool.sh"):
        _add(repo, name, 450)
    _add(repo, "tools/other_tool.sh", 450)
    _add(repo, "vendor_private_not/z.py", 450)
    assert fsa.measure(repo) == {"tools/other_tool.sh": 450, "vendor_private_not/z.py": 450}


def test_excluded_paths_never_reach_a_written_allowlist(repo: Path) -> None:
    _add_export_script(repo)
    _add(repo, "vendor_private/x.py", 450)
    _add(repo, "src/big.py", 450)
    assert _run(repo, "--write").returncode == 0
    files = json.loads((repo / ALLOWLIST_NAME).read_text(encoding="utf-8"))["files"]
    assert files == {"src/big.py": 450}
    assert _run(repo, "--check").returncode == 0


def test_without_an_export_script_nothing_extra_is_excluded(repo: Path) -> None:
    _add(repo, "vendor_private/x.py", 450)
    assert fsa.measure(repo) == {"vendor_private/x.py": 450}


def test_export_excludes_parses_entries_and_drops_comments(repo: Path) -> None:
    _add_export_script(repo)
    assert fsa.export_excludes(repo) == (
        "vendor_private/", "notes/", "tools/private_tool.sh", "PRIVATE_NOTES.md",
    )


def test_export_script_without_an_excludes_list_is_an_error(repo: Path) -> None:
    _add_export_script(repo, "echo no list here\n")
    _add(repo, "src/ok.py", 10)
    _allow(repo, {})
    result = _run(repo, "--check")
    assert result.returncode == 2
    assert "EXCLUDES" in result.stderr


def test_real_allowlist_names_nothing_the_export_leaves_out() -> None:
    excludes = fsa.export_excludes(REPO_ROOT)
    allowed = fsa.load_allowlist(REPO_ROOT / ALLOWLIST_NAME)
    leaked = [n for n in allowed if fsa._excluded(n, excludes)]
    assert not leaked, f"allowlist names paths the public export leaves out: {leaked}"

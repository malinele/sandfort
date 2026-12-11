"""Unit-test sharding for public CI (B264): scripts/ci_shard.py and .github/workflows/ci.yml.

The script splits the test files under tests/ into N shards of similar weight, and the
workflow runs one pytest process per shard. No network and no Docker: the script is run as a
subprocess against the real tests/ tree and against throwaway trees.
"""

from __future__ import annotations

import functools
import importlib.util
import re
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "ci_shard.py"
CI_FILE = ROOT / ".github" / "workflows" / "ci.yml"
SHARDS = 3
# The greedy assignment is within one file of perfect. This bound is far looser than that
# and still catches a shard that gets most of the weight.
MAX_SPREAD_RATIO = 1.05


@functools.cache
def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("ci_shard", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["ci_shard"] = module
    spec.loader.exec_module(module)
    return module


def _run(*args: str, root: Path | None = None) -> subprocess.CompletedProcess[str]:
    extra = ["--root", str(root)] if root is not None else []
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args, *extra],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )


def _shard(shards: int, index: int, root: Path | None = None) -> list[str]:
    done = _run("--shards", str(shards), "--index", str(index), root=root)
    assert done.returncode == 0, done.stderr
    return done.stdout.splitlines()


@functools.cache
def _real_shards() -> tuple[tuple[str, ...], ...]:
    return tuple(tuple(_shard(SHARDS, i)) for i in range(1, SHARDS + 1))


def _expected_files() -> list[str]:
    found = {
        p.relative_to(ROOT).as_posix()
        for p in (ROOT / "tests").rglob("test_*.py")
        if "__pycache__" not in p.parts
    }
    return sorted(found)


def _weight(rel: str) -> int:
    return _load().file_weight(ROOT / rel)


def test_every_test_file_is_in_exactly_one_shard() -> None:
    flat = [name for shard in _real_shards() for name in shard]
    assert len(flat) == len(set(flat)), "a test file is in more than one shard"
    assert sorted(flat) == _expected_files()


def test_subfolders_are_included() -> None:
    flat = [name for shard in _real_shards() for name in shard]
    assert any(name.startswith("tests/load/") for name in flat)
    assert any(name.startswith("tests/chaos/") for name in flat)


def test_output_is_deterministic_and_sorted() -> None:
    first = _real_shards()
    second = tuple(tuple(_shard(SHARDS, i)) for i in range(1, SHARDS + 1))
    assert first == second
    for shard in first:
        assert list(shard) == sorted(shard)


def test_shard_weights_are_balanced() -> None:
    totals = [sum(_weight(name) for name in shard) for shard in _real_shards()]
    assert min(totals) > 0
    assert max(totals) <= min(totals) * MAX_SPREAD_RATIO, totals


def test_weight_counts_sync_and_async_test_functions(tmp_path: Path) -> None:
    module = _load()
    path = tmp_path / "test_w.py"
    path.write_text(
        "def helper():\n    pass\n\ndef test_a():\n    pass\n\n"
        "async def test_b():\n    pass\n\nclass T:\n    def test_c(self):\n        pass\n"
        "    async def test_d(self):\n        pass\n",
        encoding="utf-8",
    )
    assert module.file_weight(path) == 4
    empty = tmp_path / "test_e.py"
    empty.write_text("", encoding="utf-8")
    assert module.file_weight(empty) == 1


def test_weight_multiplies_parametrize_lists_and_survives_syntax_errors(tmp_path: Path) -> None:
    module = _load()
    path = tmp_path / "test_p.py"
    path.write_text(
        "import pytest\nCASES = [1, 2, 3]\n\n"
        "@pytest.mark.parametrize('a', CASES)\n"
        "@pytest.mark.parametrize('b', ['x', 'y'])\n"
        "def test_a(a, b):\n    pass\n\n"
        "@pytest.mark.parametrize('c', make())\n"
        "def test_b(c):\n    pass\n",
        encoding="utf-8",
    )
    assert module.file_weight(path) == 7
    broken = tmp_path / "test_broken.py"
    broken.write_text("def test_a(:\n\ndef test_b():\n", encoding="utf-8")
    assert module.file_weight(broken) == 2


def test_assignment_balances_a_skewed_tree(tmp_path: Path) -> None:
    tests = tmp_path / "tests"
    (tests / "sub").mkdir(parents=True)
    sizes = {"test_big.py": 30, "test_m1.py": 12, "test_m2.py": 12,
             "test_s1.py": 5, "test_s2.py": 5, "sub/test_s3.py": 4}
    for name, count in sizes.items():
        body = "".join(f"def test_{n}():\n    pass\n" for n in range(count))
        (tests / name).write_text(body, encoding="utf-8")
    (tests / "conftest.py").write_text("def test_not_a_test_file():\n    pass\n")
    (tests / "helper.py").write_text("def test_nope():\n    pass\n")
    shards = [_shard(2, i, root=tmp_path) for i in (1, 2)]
    flat = sorted(name for shard in shards for name in shard)
    assert flat == sorted(f"tests/{name}" for name in sizes)
    totals = [sum(sizes[name.removeprefix("tests/")] for name in shard) for shard in shards]
    assert abs(totals[0] - totals[1]) <= 2, totals


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["--shards", "3"],
        ["--index", "1"],
        ["--shards", "0", "--index", "1"],
        ["--shards", "3", "--index", "0"],
        ["--shards", "3", "--index", "4"],
        ["--shards", "x", "--index", "1"],
        ["--shards", "3", "--index", "-1"],
    ],
)
def test_bad_arguments_exit_2_with_a_message(args: list[str]) -> None:
    done = _run(*args)
    assert done.returncode == 2
    assert done.stdout == ""
    assert done.stderr.strip() != ""


def test_an_empty_shard_is_an_error_not_an_empty_list(tmp_path: Path) -> None:
    """An empty list on the pytest command line would run the whole suite in that shard."""
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_one.py").write_text("def test_x():\n    pass\n")
    done = _run("--shards", "2", "--index", "2", root=tmp_path)
    assert done.returncode == 2
    assert done.stdout == ""
    assert "empty" in done.stderr


def _ci() -> dict[str, object]:
    loaded = yaml.safe_load(CI_FILE.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


def _unit_job() -> dict[str, object]:
    jobs = _ci()["jobs"]
    assert isinstance(jobs, dict)
    matches = [
        job for job in jobs.values()
        if isinstance(job, dict) and "matrix" in (job.get("strategy") or {})
    ]
    assert len(matches) == 1, "expected exactly one matrix job for the unit tests"
    return matches[0]


def _run_text(job: dict[str, object]) -> str:
    steps = job["steps"]
    assert isinstance(steps, list)
    return "\n".join(str(step.get("run", "")) for step in steps)


def test_ci_matrix_size_matches_the_shards_argument() -> None:
    job = _unit_job()
    strategy = job["strategy"]
    assert isinstance(strategy, dict)
    assert strategy.get("fail-fast") is False
    matrix = strategy["matrix"]
    assert isinstance(matrix, dict)
    assert matrix["shard"] == list(range(1, len(matrix["shard"]) + 1))
    text = _run_text(job)
    counts = re.findall(r"--shards\s+(\d+)", text)
    assert counts == [str(len(matrix["shard"]))]
    assert "--index ${{ matrix.shard }}" in text
    assert "scripts/ci_shard.py" in text


def test_ci_failed_shard_listing_cannot_widen_into_the_whole_suite() -> None:
    """`pytest $(failing command)` would run everything, so the list goes through a file."""
    text = _run_text(_unit_job())
    assert "$(python scripts/ci_shard.py" not in text
    assert re.search(r"ci_shard\.py[^\n]*>\s*\S+", text)
    assert "-m \"not docker\"" in text


def test_ci_keeps_checks_in_their_own_job_and_docker_waits_for_every_shard() -> None:
    jobs = _ci()["jobs"]
    assert isinstance(jobs, dict)
    unit_ids = [k for k, v in jobs.items() if "matrix" in (v.get("strategy") or {})]
    lint_ids = [k for k, v in jobs.items() if "ruff" in _run_text(v)]
    assert len(unit_ids) == 1 and len(lint_ids) == 1 and unit_ids != lint_ids
    lint_text = _run_text(jobs[lint_ids[0]])
    assert "mypy --strict src/sandfort" in lint_text
    assert "lint-imports" in lint_text
    assert "pytest" not in lint_text
    docker_needs = jobs["docker"]["needs"]
    assert set(docker_needs) == {unit_ids[0], lint_ids[0]}


def test_ci_unit_shards_have_a_timeout_and_tag_history() -> None:
    job = _unit_job()
    timeout = job["timeout-minutes"]
    assert isinstance(timeout, int) and 20 <= timeout <= 45
    steps = job["steps"]
    assert isinstance(steps, list)
    checkout = next(s for s in steps if str(s.get("uses", "")).startswith("actions/checkout"))
    assert checkout["with"]["fetch-depth"] == 0
    assert "B264" in CI_FILE.read_text(encoding="utf-8")


def test_ci_concurrency_and_paths_ignore_are_unchanged() -> None:
    ci = _ci()
    assert ci["concurrency"] == {"group": "ci-${{ github.ref }}", "cancel-in-progress": True}
    triggers = ci.get("on", ci.get(True))
    assert isinstance(triggers, dict)
    ignored = triggers["push"]["paths-ignore"]
    # The public export drops the private entries of this list, so only the shared part
    # can be pinned: the list still ends with the changelog and never hides a path that
    # tests read.
    assert ignored[-1] == "CHANGELOG.md"
    for entry in ignored:
        assert not entry.startswith(("tests", "src", "docs", "site", "scripts", "README"))

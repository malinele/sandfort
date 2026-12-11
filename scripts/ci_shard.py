#!/usr/bin/env python3
"""Print the test files of one CI shard, one path per line (B264).

    python scripts/ci_shard.py --shards 3 --index 1

Every ``test_*.py`` under ``tests/`` (subfolders included) is assigned to exactly one of N
shards. The weight of a file is the number of lines that start, after indentation, with
``def test_`` or ``async def test_``, each multiplied by the length of its
``@pytest.mark.parametrize`` lists when those are literals (or module-level names bound to
literals): an estimate of the collected test count that needs no import. Plain definition
counting left shards 26 percent apart on the real tree, this estimate about 13. A file that
does not parse falls back to the definition count, and an empty file weighs 1. Files are
placed heaviest first on the lightest shard so far (ties go to the lower index, equal
weights to the lower path), so the result depends only on the tree and the two numbers.
Paths are printed relative to ``--root`` (default: the repository root), sorted.

Exit codes: 0 listed, 2 bad arguments or an empty shard (an empty list on the pytest
command line would run the whole suite in that shard, so it is refused).
"""

from __future__ import annotations

import argparse
import ast
import re
import sys
from pathlib import Path

DEFAULT_ROOT = Path(__file__).resolve().parents[1]
TEST_DEF = re.compile(r"^\s*(?:async\s+)?def\s+test_", re.MULTILINE)


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        self.exit(2, f"ci_shard: {message}\n")


def _length(node: ast.expr, names: dict[str, int]) -> int:
    """Length of a literal sequence, a name bound to one, or 1 when unknown."""
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return max(1, len(node.elts))
    if isinstance(node, ast.Dict):
        return max(1, len(node.keys))
    if isinstance(node, ast.Name):
        return names.get(node.id, 1)
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in ("list", "tuple", "sorted")
        and node.args
    ):
        return _length(node.args[0], names)
    return 1


def _cases(func: ast.FunctionDef | ast.AsyncFunctionDef, names: dict[str, int]) -> int:
    count = 1
    for deco in func.decorator_list:
        is_param = (
            isinstance(deco, ast.Call)
            and isinstance(deco.func, ast.Attribute)
            and deco.func.attr == "parametrize"
            and len(deco.args) >= 2
        )
        if is_param and isinstance(deco, ast.Call):
            count *= _length(deco.args[1], names)
    return count


def file_weight(path: Path) -> int:
    """Estimated number of collected tests in ``path``, at least 1."""
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return max(1, len(TEST_DEF.findall(text)))
    names: dict[str, int] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            if isinstance(target, ast.Name):
                names[target.id] = _length(node.value, names)
    total = 0
    for found in ast.walk(tree):
        if isinstance(found, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if found.name.startswith("test_"):
                total += _cases(found, names)
    return max(1, total)


def list_test_files(root: Path) -> list[str]:
    """Every ``test_*.py`` under ``root/tests``, as sorted POSIX paths relative to root."""
    tests = root / "tests"
    found = {
        path.relative_to(root).as_posix()
        for path in tests.rglob("test_*.py")
        if "__pycache__" not in path.parts and path.is_file()
    }
    return sorted(found)


def assign(weights: dict[str, int], shards: int) -> list[list[str]]:
    """Greedy balanced assignment: heaviest file first, onto the lightest shard so far."""
    totals = [0] * shards
    buckets: list[list[str]] = [[] for _ in range(shards)]
    for name in sorted(weights, key=lambda n: (-weights[n], n)):
        target = min(range(shards), key=lambda i: (totals[i], i))
        totals[target] += weights[name]
        buckets[target].append(name)
    return [sorted(bucket) for bucket in buckets]


def _positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"not an integer: {value!r}") from exc
    if number < 1:
        raise argparse.ArgumentTypeError(f"must be at least 1: {value!r}")
    return number


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(description="List the test files of one CI shard.")
    parser.add_argument("--shards", type=_positive_int, required=True, help="number of shards")
    parser.add_argument("--index", type=_positive_int, required=True, help="shard, 1-based")
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT, help="repository root")
    args = parser.parse_args(argv)
    if args.index > args.shards:
        print(f"ci_shard: --index {args.index} is above --shards {args.shards}", file=sys.stderr)
        return 2
    root: Path = args.root
    weights = {name: file_weight(root / name) for name in list_test_files(root)}
    shard = assign(weights, args.shards)[args.index - 1]
    if not shard:
        print(
            f"ci_shard: shard {args.index} of {args.shards} is empty "
            f"({len(weights)} test files)",
            file=sys.stderr,
        )
        return 2
    print("\n".join(shard))
    return 0


if __name__ == "__main__":
    sys.exit(main())

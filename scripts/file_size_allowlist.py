#!/usr/bin/env python3
"""File size ratchet for git-tracked source files (B101c, B47 policy).

Every tracked ``*.py``, ``*.ts`` and ``*.sh`` file outside ``site/``,
``node_modules`` and the EXCLUDES of the public export script stays at or under
400 lines. Files that predate the rule are recorded with their line count in
``tests/file_size_allowlist.json`` and may not grow.

``--check`` (the default) lists violations and exits 1. It writes nothing.
``--write`` regenerates the allowlist from the current tree. The result depends
only on the tree, so rerunning it gives the same bytes. Once an allowlist
exists, ``--write`` refuses to add a file or raise a count unless
``--allow-growth`` is given. Standard library only.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

LIMIT = 400
EXTENSIONS = (".py", ".ts", ".sh")
ALLOWLIST_RELATIVE = "tests/file_size_allowlist.json"
EXPORT_SCRIPT_RELATIVE = "scripts/export_public.sh"
REGENERATE_HINT = (
    "Split the file or move the added code into a new module. Do not raise a "
    "recorded count. After other files shrank or were split, regenerate with "
    "`.venv/bin/python scripts/file_size_allowlist.py --write` and review the "
    f"diff of {ALLOWLIST_RELATIVE}."
)


class AllowlistError(Exception):
    """The allowlist file is missing a valid shape."""


def parse_excludes(text: str) -> tuple[str, ...]:
    """Return the EXCLUDES entries of the export script ``text``."""
    match = re.search(r"^EXCLUDES=\(\n(.*?)^\)", text, re.M | re.S)
    if match is None:
        raise AllowlistError(f"no EXCLUDES list found in {EXPORT_SCRIPT_RELATIVE}")
    entries = (line.split("#", 1)[0].split() for line in match.group(1).splitlines())
    return tuple(token for tokens in entries for token in tokens)


def export_excludes(root: Path) -> tuple[str, ...]:
    """Return the EXCLUDES entries of the public export script, or ``()`` without it.

    The allowlist ships in the public tree, so it may not name paths the export
    leaves out. The public tree has no export script and no such paths, so an
    empty result there is correct.
    """
    script = root / EXPORT_SCRIPT_RELATIVE
    if not script.is_file():
        return ()
    return parse_excludes(script.read_text(encoding="utf-8"))


def _excluded(path: str, excludes: tuple[str, ...] = ()) -> bool:
    parts = path.split("/")
    if parts[0] == "site" or "node_modules" in parts:
        return True
    return any(path == e or (e.endswith("/") and path.startswith(e)) for e in excludes)


def tracked_files(root: Path) -> list[str]:
    """Return tracked source paths relative to ``root``, sorted."""
    out = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=root,
        capture_output=True,
        check=True,
    ).stdout
    names = (n.decode("utf-8") for n in out.split(b"\0") if n)
    excludes = export_excludes(root)
    return sorted(
        n for n in names if n.endswith(EXTENSIONS) and not _excluded(n, excludes)
    )


def count_data_lines(data: bytes) -> int:
    """Count lines like ``wc -l``, plus a last line without a newline."""
    count = data.count(b"\n")
    if data and not data.endswith(b"\n"):
        count += 1
    return count


def count_lines(path: Path) -> int:
    """Count the lines of the file at ``path`` (see ``count_data_lines``)."""
    return count_data_lines(path.read_bytes())


def measure(root: Path) -> dict[str, int]:
    """Return ``{path: lines}`` for tracked files over the limit."""
    measured: dict[str, int] = {}
    for name in tracked_files(root):
        target = root / name
        if not target.is_file() or target.is_symlink():
            continue
        lines = count_lines(target)
        if lines > LIMIT:
            measured[name] = lines
    return measured


def load_allowlist(path: Path) -> dict[str, int]:
    """Read the recorded counts. A missing file means an empty allowlist."""
    if not path.exists():
        return {}
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, ValueError) as exc:
        raise AllowlistError(f"{path.name} cannot be read: {exc}") from exc
    return parse_allowlist(text, path.name)


def parse_allowlist(text: str, name: str) -> dict[str, int]:
    """Parse allowlist JSON ``text``; ``name`` only labels the error messages."""
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise AllowlistError(f"{name} cannot be read: {exc}") from exc
    files = data.get("files") if isinstance(data, dict) else None
    if not isinstance(files, dict) or not all(
        isinstance(k, str) and isinstance(v, int) and not isinstance(v, bool)
        for k, v in files.items()
    ):
        raise AllowlistError(f'{name} must be {{"limit": N, "files": {{path: lines}}}}')
    return dict(files)


def find_violations(measured: dict[str, int], allowed: dict[str, int]) -> list[str]:
    """Return one message per unlisted over-limit file or listed file that grew."""
    problems: list[str] = []
    for name in sorted(measured):
        lines = measured[name]
        if name not in allowed:
            problems.append(f"{name}: {lines} lines, over the {LIMIT} line limit and not listed")
        elif lines > allowed[name]:
            problems.append(
                f"{name}: {lines} lines, recorded {allowed[name]}, listed files may not grow"
            )
    return problems


def render_allowlist(measured: dict[str, int]) -> str:
    payload = {"limit": LIMIT, "files": {k: measured[k] for k in sorted(measured)}}
    return json.dumps(payload, indent=2) + "\n"


def _run_check(root: Path, allow_path: Path) -> int:
    try:
        allowed = load_allowlist(allow_path)
        measured = measure(root)
    except AllowlistError as exc:
        print(f"file_size_allowlist: {exc}", file=sys.stderr)
        return 2
    problems = find_violations(measured, allowed)
    if not problems:
        return 0
    print("File size ratchet violated:", file=sys.stderr)
    for line in problems:
        print(f"  {line}", file=sys.stderr)
    print(REGENERATE_HINT, file=sys.stderr)
    return 1


def _run_write(root: Path, allow_path: Path, allow_growth: bool) -> int:
    try:
        allowed = load_allowlist(allow_path)
        measured = measure(root)
    except AllowlistError as exc:
        print(f"file_size_allowlist: {exc}", file=sys.stderr)
        return 2
    problems = find_violations(measured, allowed) if allow_path.exists() else []
    if problems and not allow_growth:
        print("Refusing to write, these entries would grow or be added:", file=sys.stderr)
        for line in problems:
            print(f"  {line}", file=sys.stderr)
        print(f"{REGENERATE_HINT} Pass --allow-growth only for a reviewed exception.",
              file=sys.stderr)
        return 1
    allow_path.parent.mkdir(parents=True, exist_ok=True)
    allow_path.write_text(render_allowlist(measured), encoding="utf-8")
    dropped = sorted(set(allowed) - set(measured))
    print(f"wrote {len(measured)} entries to {allow_path.name}, dropped {len(dropped)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--check", action="store_true", help="report violations, write nothing (default)"
    )
    mode.add_argument(
        "--write", action="store_true", help="regenerate the allowlist from the tree"
    )
    parser.add_argument(
        "--allow-growth", action="store_true", help="with --write, accept new or grown entries"
    )
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--allowlist", type=Path, default=None)
    args = parser.parse_args(argv)
    root = args.root.resolve()
    allow_path = args.allowlist or root / ALLOWLIST_RELATIVE
    if args.write:
        return _run_write(root, allow_path, args.allow_growth)
    return _run_check(root, allow_path)


if __name__ == "__main__":
    raise SystemExit(main())

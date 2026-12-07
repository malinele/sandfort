"""Leftover process mode of scripts/check_lane.py.

A process is a leftover when its command line names the marker as a whole path (the next
character is not a letter, digit, dot, dash or underscore, so ``wf_x-1`` does not match
``wf_x-10``) or, for an absolute marker, when its working directory is the marker or below it
(a dev server started with relative paths has no worktree path in its command line). The check
itself and its ancestors are never listed. The working directory comes from
``/proc`` where it exists and from ``lsof`` otherwise. Where neither works, only command lines
are matched. Standard library only.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

from check_lane_git import UsageError

LSOF_TIMEOUT_SECONDS = 60


def _ps_rows() -> dict[int, tuple[int, str]]:
    try:
        listing = subprocess.run(["ps", "-ww", "-axo", "pid=,ppid=,command="], capture_output=True,
                                 text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        raise UsageError(f"cannot list processes: {exc}") from exc
    rows: dict[int, tuple[int, str]] = {}
    for line in listing.splitlines():
        parts = line.split(None, 2)
        if len(parts) == 3 and parts[0].isdigit() and parts[1].isdigit():
            rows[int(parts[0])] = (int(parts[1]), parts[2])
    return rows


def _proc_cwds() -> dict[int, str]:
    found: dict[int, str] = {}
    for entry in Path("/proc").iterdir():
        if entry.name.isdigit():
            try:
                found[int(entry.name)] = os.readlink(entry / "cwd")
            except OSError:
                continue
    return found


def _lsof_cwds() -> dict[int, str]:
    try:
        out = subprocess.run(["lsof", "-a", "-d", "cwd", "-Fpn"], capture_output=True, text=True,
                             check=False, timeout=LSOF_TIMEOUT_SECONDS).stdout
    except (OSError, subprocess.TimeoutExpired):
        return {}
    found: dict[int, str] = {}
    pid = -1
    for line in out.splitlines():
        if line.startswith("p") and line[1:].isdigit():
            pid = int(line[1:])
        elif line.startswith("n") and pid >= 0:
            found[pid] = line[1:]
    return found


def process_cwds() -> dict[int, str]:
    return _proc_cwds() if Path("/proc/self/cwd").exists() else _lsof_cwds()


def _excluded_pids(rows: dict[int, tuple[int, str]]) -> set[int]:
    """This process and its ancestors (the shell that runs the check)."""
    skip = {os.getpid()}
    pid = os.getpid()
    while pid in rows and rows[pid][0] not in skip:
        pid = rows[pid][0]
        skip.add(pid)
    return skip


def _in_tree(cwd: str, roots: set[str]) -> bool:
    return any(cwd == root or cwd.startswith(root + "/") for root in roots)


def leftover_processes(marker: str) -> list[tuple[int, str]]:
    """Live processes that name ``marker`` in their command line or sit in it as their cwd."""
    marker = marker.rstrip("/") if marker.strip("/") else ""
    if not marker:
        raise UsageError("--leftover-processes needs a non-empty marker")
    absolute = marker.startswith("/")
    roots = {marker, os.path.realpath(marker)} if absolute else {marker}
    named = re.compile(
        r"(?<![\w.-])(?:" + "|".join(re.escape(r) for r in sorted(roots)) + r")(?![\w.-])"
    )
    rows = _ps_rows()
    skip = _excluded_pids(rows)
    cwds = process_cwds() if absolute else {}
    hits: list[tuple[int, str]] = []
    for pid, (_, command) in rows.items():
        if pid in skip:
            continue
        if named.search(command):
            hits.append((pid, command))
        elif pid in cwds and _in_tree(cwds[pid], roots):
            hits.append((pid, f"{command} [cwd {cwds[pid]}]"))
    return sorted(hits)

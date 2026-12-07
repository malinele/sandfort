"""Git access for scripts/check_lane.py: running git, raw diffs, added lines and commits.

Standard library only. Every call runs ``git --literal-pathspecs`` so that a file name such as
``:(icase)K.py`` is a name and never pathspec magic.
"""

from __future__ import annotations

import re
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

HUNK_RE = re.compile(rb"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
AddedLines = list[tuple[int, str]]


class UsageError(Exception):
    """Bad arguments or unreadable input, exit code 2."""


@dataclass(frozen=True)
class Change:
    status: str
    paths: tuple[str, ...]
    old_mode: str
    new_mode: str


@dataclass(frozen=True)
class Commit:
    sha: str
    parent: str  # the first parent, or the empty tree for a root commit
    message: str


def git(repo: Path, *args: str, ok: tuple[int, ...] = (0,)) -> subprocess.CompletedProcess[bytes]:
    try:
        done = subprocess.run(["git", "--literal-pathspecs", *args], cwd=repo,
                              capture_output=True, check=False)
    except OSError as exc:
        raise UsageError(f"cannot run git in {repo}: {exc}") from exc
    if done.returncode not in ok:
        message = done.stderr.decode("utf-8", "replace").strip()
        raise UsageError(f"git {' '.join(args)} failed: {message}")
    return done


def resolve(repo: Path, ref: str) -> str:
    done = git(repo, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}", ok=(0, 1))
    if done.returncode != 0:
        raise UsageError(f"{ref} is not a commit in {repo}")
    return done.stdout.decode().strip()


def show(repo: Path, rev: str, path: str) -> bytes | None:
    """The content of ``path`` at ``rev``, or None when the file is not there."""
    done = git(repo, "show", f"{rev}:{path}", ok=(0, 128))
    return None if done.returncode else done.stdout


def parse_raw(raw: bytes) -> list[Change]:
    """Parse ``git diff --raw -z`` output into changes."""
    tokens = raw.split(b"\0")
    changes: list[Change] = []
    index = 0
    while index < len(tokens) and tokens[index].startswith(b":"):
        fields = tokens[index][1:].decode().split(" ")
        status = fields[4][0]
        count = 2 if status in "RC" else 1
        paths = tuple(t.decode("utf-8", "replace") for t in tokens[index + 1 : index + 1 + count])
        changes.append(Change(status, paths, fields[0], fields[1]))
        index += 1 + count
    return changes


def raw_changes(repo: Path, *revs: str) -> list[Change]:
    done = git(repo, "diff", "--raw", "-M", "--no-abbrev", "-z", *revs)
    return parse_raw(done.stdout)


def parse_added(diff: bytes) -> AddedLines:
    """Added lines of a ``-U0`` diff as (line number at the new side, text).

    A line belongs to a hunk body while the counts of its header are not used up, so an added
    line that starts with ``++`` or a removed line that starts with ``--`` is never taken for a
    file header.
    """
    added: AddedLines = []
    old_left = new_left = number = 0
    for raw in diff.split(b"\n"):
        if old_left or new_left:
            if raw.startswith(b"+"):
                added.append((number, raw[1:].decode("utf-8", "replace")))
                number += 1
                new_left -= 1
            elif raw.startswith(b"-"):
                old_left -= 1
            continue
        header = HUNK_RE.match(raw)
        if header:
            old_left = 1 if header.group(1) is None else int(header.group(1))
            number = int(header.group(2))
            new_left = 1 if header.group(3) is None else int(header.group(3))
    return added


def added_lines(repo: Path, revs: Sequence[str], change: Change) -> AddedLines:
    """The added lines of ``change`` between ``revs`` (``A...B``, or two revisions)."""
    diff = git(repo, "diff", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--text",
               "-M", *revs, "--", *change.paths).stdout
    return parse_added(diff)


def commits(repo: Path, base: str, branch: str) -> list[Commit]:
    """The commits in ``base..branch``, oldest first."""
    log = git(repo, "log", "--reverse", "--no-show-signature", "--encoding=UTF-8",
              "--format=%H%x1f%P%x1f%B%x1e", f"{base}..{branch}").stdout.decode("utf-8", "replace")
    found: list[Commit] = []
    empty_tree = ""
    for record in log.split("\x1e"):
        if not record.strip():
            continue
        sha, parents, message = record.lstrip("\n").split("\x1f", 2)
        if parents:
            parent = parents.split()[0]
        else:
            empty_tree = empty_tree or git(repo, "hash-object", "-t", "tree", "/dev/null"
                                           ).stdout.decode().strip()
            parent = empty_tree
        found.append(Commit(sha, parent, message))
    return found

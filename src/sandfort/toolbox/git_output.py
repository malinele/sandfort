"""Pure helpers of the git toolbox: result types, argv builders, status parsing, failures.

Split out of ``toolbox.git`` (B123a) with no behaviour change. ``toolbox.git`` re-exports
every name that other modules and tests import from it. The internal constants and helpers
(``ERROR_EXCERPT_CHARS``, ``COMMAND_NOT_FOUND_EXIT_CODE``, ``_excerpt``, ``_parse_branch``)
live only here.
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from sandfort.drivers.base import ExecResult
from sandfort.errors import OPERATION_FAILED, Conflict, Unprocessable
from sandfort.toolbox.git_credentials import redact

GIT = "git"
ERROR_EXCERPT_CHARS = 500
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
# Commit runs with untranslated messages so the English markers below always match.
COMMIT_LOCALE_ENV: Mapping[str, str] = {"LC_ALL": "C", "LANGUAGE": "C"}
# Lowercase fragments of git's "who are you" failures (stderr text, never echoed back).
IDENTITY_MARKERS = (
    "author identity unknown",
    "committer identity unknown",
    "unable to auto-detect email address",
    "empty ident name",
    "no name was given and auto-detection is disabled",  # user.useConfigOnly
    "no email was given and auto-detection is disabled",  # user.useConfigOnly
)
MISSING_IDENTITY_MESSAGE = (
    "git needs an author for this commit: pass author_name and author_email, "
    "or set user.name and user.email in the sandbox"
)

GIT_MISSING = "git_missing"
GIT_MISSING_MESSAGE = (
    "git is not installed in this sandbox's image (the default python:3.12-slim has no git); "
    "create the sandbox from an image that has git, for example snapshot python:3.12"
)
COMMAND_NOT_FOUND_EXIT_CODE = 127
# The runner's own line, a shell's ("sh: 1: git: not found", "bash: git: command not found"),
# or the isolating ``env`` prefix's (coreutils, busybox and BSD wording).
_GIT_NOT_FOUND = re.compile(
    r"^(?:command not found: git|(?:[^:\n]+: )*git: (?:command )?not found"
    r"|env: (?:can't execute )?'?git'?: No such file or directory)$",
    re.MULTILINE,
)


@dataclass(frozen=True, slots=True)
class FileStatus:
    path: str
    index: str
    worktree: str


@dataclass(frozen=True, slots=True)
class RepoStatus:
    branch: str | None
    ahead: int
    behind: int
    files: tuple[FileStatus, ...]


@dataclass(frozen=True, slots=True)
class GitOutput:
    """Path the operation ran on and its scrubbed stdout."""

    path: str
    output: str


# -- validation ----------------------------------------------------------------------


def _check_text(value: str | None, field: str) -> None:
    if value is not None and _CONTROL.search(value):
        message = f"{field} must not contain control characters"
        raise Unprocessable(message, details={"field": field})


def _check_files(files: Sequence[str]) -> list[str]:
    if not files or any(not name or "\x00" in name for name in files):
        raise Unprocessable("files must be non-empty names without NUL bytes")
    return list(files)


# -- argv builders -------------------------------------------------------------------


def clone_argv(
    url: str, target: str, *, branch: str | None, depth: int | None, overrides: Sequence[str] = ()
) -> list[str]:
    """A credentialed clone (``overrides`` given) copies no template dir into the new repo."""
    argv = [GIT, *overrides, "clone", *(["--template="] if overrides else [])]
    if branch is not None:
        argv += ["--branch", branch]
    if depth is not None:
        argv += ["--depth", str(depth)]
    return [*argv, "--", url, target]


def commit_argv(
    repo: str, message: str, *, author_name: str | None, author_email: str | None
) -> list[str]:
    identity: list[str] = []
    if author_name is not None:
        identity += ["-c", f"user.name={author_name}"]
    if author_email is not None:
        identity += ["-c", f"user.email={author_email}"]
    return [GIT, "-C", repo, *identity, "commit", "-m", message]


# -- status parsing ------------------------------------------------------------------


def _parse_branch(header: str) -> tuple[str | None, int, int]:
    """``## main...origin/main [ahead 1, behind 2]`` -> ``("main", 1, 2)``."""
    text, tracking = header[3:], ""
    if text.endswith("]") and " [" in text:
        text, _, tracking = text[:-1].rpartition(" [")
    for prefix in ("No commits yet on ", "Initial commit on "):
        text = text.removeprefix(prefix)
    branch = text.split("...", 1)[0]
    counts = {"ahead": 0, "behind": 0}
    for item in tracking.split(","):
        word, _, count = item.strip().partition(" ")
        if word in counts and count.isdigit():
            counts[word] = int(count)
    detached = not branch or branch.startswith("HEAD (")
    return (None if detached else branch), counts["ahead"], counts["behind"]


def parse_status(stdout: bytes) -> RepoStatus:
    """Parse ``git status --porcelain=v1 --branch -z`` output."""
    records = stdout.decode(errors="replace").split("\x00")
    branch: str | None = None
    ahead = behind = 0
    files: list[FileStatus] = []
    index = 0
    while index < len(records):
        record = records[index]
        index += 1
        if record.startswith("## "):
            branch, ahead, behind = _parse_branch(record)
        elif len(record) > 3:
            files.append(FileStatus(path=record[3:], index=record[0], worktree=record[1]))
            if record[0] in "RC":
                index += 1  # -z puts the rename/copy source in the next record
    return RepoStatus(branch=branch, ahead=ahead, behind=behind, files=tuple(files))


def _text(result: ExecResult, hidden: Sequence[str] = ()) -> str:
    return redact(result.stdout.decode(errors="replace"), *hidden, truncated=result.truncated)


def _excerpt(result: ExecResult, hidden: Sequence[str]) -> str:
    raw = (result.stderr or result.stdout).decode(errors="replace")
    return redact(raw, *hidden, truncated=result.truncated).strip()[:ERROR_EXCERPT_CHARS]


def is_missing_identity(result: ExecResult) -> bool:
    """True when git refused to commit because no author or committer identity is set.

    Only stderr is scanned: a hook printing the phrase on stdout is not git's complaint.
    """
    text = result.stderr.decode(errors="replace").lower()
    return any(marker in text for marker in IDENTITY_MARKERS)


def is_git_missing(result: ExecResult) -> bool:
    """True when the exec failed because the image has no ``git`` binary.

    Needs the not-found exit code and a not-found line for git on stderr; a different missing
    program, another exit code, or the phrase on stdout is not this failure.
    """
    if result.exit_code != COMMAND_NOT_FOUND_EXIT_CODE:
        return False
    return _GIT_NOT_FOUND.search(result.stderr.decode(errors="replace")) is not None


def _missing_identity_field(author_name: str | None, author_email: str | None) -> str:
    """The request field the caller should supply: the email when only it is missing."""
    return "author_email" if author_name is not None and author_email is None else "author_name"


def _failure(action: str, result: ExecResult, hidden: Sequence[str]) -> Conflict:
    if is_git_missing(result):
        return Conflict(GIT_MISSING_MESSAGE, reason=GIT_MISSING, details={"action": action})
    excerpt = _excerpt(result, hidden)
    message = f"git {action} failed: {excerpt}" if excerpt else f"git {action} failed"
    return Conflict(message, reason=OPERATION_FAILED, details={"exit_code": result.exit_code})

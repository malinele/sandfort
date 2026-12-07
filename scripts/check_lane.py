#!/usr/bin/env python3
"""Mechanical acceptance check for a lane branch (round 118).

Lanes run in git worktrees through multi-agent workflows. What ``cco run`` enforced is checked
here before a lane branch is merged::

    scripts/check_lane.py --base REF --branch REF --plan plan.json --lane "NAME" \\
        [--exception path=reason ...] [--json] [--repo DIR]
    scripts/check_lane.py --leftover-processes MARKER

The plan is ``{"final": {"lanes": [{"name", "allowed_files": [...]}]}}``. The lane is chosen by
its exact name. The net diff is ``git diff --raw -M base...branch`` (the changes since the merge
base). Every commit in ``base..branch`` is checked as well, against its first parent, so a
secret, a link or a stray file that a later commit removes is still found. A violation that only
a commit shows names the commit (12 characters of its sha) in its detail. Rules, one line each in
the output:

* ``allowed_files``  a changed path is not in the lane's list (CHANGELOG.md is always allowed,
  a rename counts for both paths).
* ``link``           the diff adds, changes or removes a symlink (mode 120000) or a gitlink
  (mode 160000). Never waived.
* ``file_size``      a changed path the ratchet of scripts/file_size_allowlist.py measures
  (``*.py``, ``*.ts`` or ``*.sh`` outside site/, node_modules and the export EXCLUDES) is over
  the limit at the branch and not recorded with a count at least as large. The recorded counts
  and the EXCLUDES are read at the base, never at the branch. A branch that adds a key to
  tests/file_size_allowlist.json or raises a recorded count is a violation too, reported on the
  path of the key, so one ``--exception`` for the file covers the file and its listing.
* ``protected_path`` the diff touches .github/, deploy/redeploy-beta.sh, partners/,
  node_modules/, .venv/, AGENTS.md, CLAUDE.md, a file named .env or .env.* (except .env.example,
  .env.sample and .env.template), id_rsa, id_dsa, id_ecdsa or id_ed25519, or a file ending in
  .pem, .key, .p12 or .pfx. Names are compared without regard to case.
* ``secret``         an added line or a line of a commit message matches the redaction rules of
  ``sandfort.services.issue_text`` or a provider token shape (``check_lane_secrets.py``). Files
  are read as text even when git treats them as binary. Each line is matched alone, so a token
  split over lines or built from parts is not seen. The line number is reported, the secret is
  not. A commit message violation is on the path ``commit:<12 characters of the sha>``.
  A modified or renamed file that is a known generated copy (``site/docs/openapi.json``) or
  whose base version is one line is reported only for a match that is not in its base version
  (the merge base for the net diff, the parent for a commit). Every other file, a new file
  included, is scanned in full.
* ``ancestry``       the branch is not a descendant of the base. Never waived.

``--exception path=reason`` waives the path rules (allowed_files, file_size, protected_path,
secret) for exactly that path. Every exception is printed with the rules it waived, so it lands
in the integration log. Exit codes: 0 clean, 1 violations, 2 usage error.

``--leftover-processes MARKER`` lists live processes that name MARKER as a whole path in their
command line or run in a directory under MARKER (``check_lane_procs.py``) and exits 1 if there
are any. It cannot be combined with a lane check, which is a usage error. Standard library only,
no network.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from check_lane_git import (  # noqa: E402
    Change,
    Commit,
    UsageError,
    commits,
    git,
    parse_raw,  # noqa: F401  (part of the module interface the tests use)
    raw_changes,
    resolve,
    show,
)
from check_lane_procs import leftover_processes  # noqa: E402
from check_lane_secrets import (  # noqa: E402
    Redact,
    change_findings,
    load_redact,
    message_findings,
)

ALWAYS_ALLOWED = frozenset({"CHANGELOG.md"})
LINK_MODES = {"120000": "symlink", "160000": "gitlink"}
PROTECTED_PREFIXES = (".github/", "partners/")
PROTECTED_COMPONENTS = frozenset({"node_modules", ".venv"})
PROTECTED_NAMES = frozenset(
    {".env", "agents.md", "claude.md", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}
)
PROTECTED_SUFFIXES = (".pem", ".key", ".p12", ".pfx")
ENV_TEMPLATE_SUFFIXES = (".example", ".sample", ".template")
PROTECTED_FILES = frozenset({"deploy/redeploy-beta.sh"})
WAIVABLE_RULES = ("allowed_files", "file_size", "protected_path", "secret")
ALLOWLIST_PATH = "tests/file_size_allowlist.json"
EXPORT_SCRIPT_PATH = "scripts/export_public.sh"
SHA_SHOWN = 12


@dataclass(frozen=True)
class Violation:
    rule: str
    path: str
    detail: str


def load_lane_allowed(plan: Path, lane: str) -> frozenset[str]:
    try:
        data = json.loads(plan.read_text(encoding="utf-8"))
        lanes = data["final"]["lanes"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise UsageError(f"plan {plan} cannot be read as final.lanes: {exc}") from exc
    named = [x for x in lanes if isinstance(x, dict) and x.get("name") == lane]
    if len(named) != 1:
        raise UsageError(f"lane {lane!r} is named {len(named)} times in {plan}, expected once")
    allowed = named[0].get("allowed_files")
    if not isinstance(allowed, list) or not all(isinstance(p, str) for p in allowed):
        raise UsageError(f"lane {lane!r} has no allowed_files list of strings")
    return frozenset(allowed)


def parse_exceptions(items: list[str]) -> dict[str, str]:
    found: dict[str, str] = {}
    for item in items:
        path, sep, reason = item.partition("=")
        if not sep or not path.strip() or not reason.strip():
            raise UsageError(f"--exception needs path=reason, got {item!r}")
        found[path.strip()] = reason.strip()
    return found


def is_protected(path: str) -> bool:
    lowered = path.lower()
    parts = lowered.split("/")
    name = parts[-1]
    env_file = name.startswith(".env.") and not name.endswith(ENV_TEMPLATE_SUFFIXES)
    return (
        lowered in PROTECTED_FILES
        or lowered.startswith(PROTECTED_PREFIXES)
        or bool(PROTECTED_COMPONENTS.intersection(parts))
        or name in PROTECTED_NAMES
        or name.endswith(PROTECTED_SUFFIXES)
        or env_file
    )


def _load_module(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise UsageError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def check_ancestry(repo: Path, base: str, branch: str) -> list[Violation]:
    done = git(repo, "merge-base", "--is-ancestor", base, branch, ok=(0, 1))
    if done.returncode == 0:
        return []
    return [Violation("ancestry", branch, "the branch is not a descendant of the base")]


def check_changes(changes: list[Change], allowed: frozenset[str]) -> list[Violation]:
    found: list[Violation] = []
    for change in changes:
        for kind in {LINK_MODES[m] for m in (change.old_mode, change.new_mode) if m in LINK_MODES}:
            found.append(Violation("link", change.paths[-1], f"the diff changes a {kind}"))
        for path in change.paths:
            if path not in allowed and path not in ALWAYS_ALLOWED:
                found.append(Violation("allowed_files", path, "not in the lane's allowed_files"))
            if is_protected(path):
                found.append(Violation("protected_path", path, "protected path"))
    return found


def _recorded(fsa: ModuleType, repo: Path, rev: str) -> dict[str, int]:
    blob = show(repo, rev, ALLOWLIST_PATH)
    try:
        if blob is None:
            return {}
        return dict(fsa.parse_allowlist(blob.decode("utf-8"), ALLOWLIST_PATH))
    except (fsa.AllowlistError, ValueError) as exc:
        raise UsageError(f"file size allowlist at {rev}: {exc}") from exc


def _excludes(fsa: ModuleType, repo: Path, rev: str) -> tuple[str, ...]:
    blob = show(repo, rev, EXPORT_SCRIPT_PATH)
    try:
        return () if blob is None else tuple(fsa.parse_excludes(blob.decode("utf-8")))
    except (fsa.AllowlistError, ValueError) as exc:
        raise UsageError(f"export excludes at {rev}: {exc}") from exc


def listing_growth(base: dict[str, int], branch: dict[str, int]) -> list[Violation]:
    found: list[Violation] = []
    for key in sorted(branch):
        if key not in base:
            detail = f"{ALLOWLIST_PATH} adds {key} with {branch[key]} lines"
        elif branch[key] > base[key]:
            detail = f"{ALLOWLIST_PATH} raises the count of {key} from {base[key]} to {branch[key]}"
        else:
            continue
        found.append(Violation("file_size", key, detail))
    return found


def check_sizes(repo: Path, base: str, branch: str, changes: list[Change]) -> list[Violation]:
    fsa = _load_module("file_size_allowlist", SCRIPT_DIR / "file_size_allowlist.py")
    excludes, recorded = _excludes(fsa, repo, base), _recorded(fsa, repo, base)
    found = listing_growth(recorded, _recorded(fsa, repo, branch))
    for change in changes:
        path = change.paths[-1]
        if change.status == "D" or change.new_mode in LINK_MODES:
            continue
        if not path.endswith(fsa.EXTENSIONS) or fsa._excluded(path, excludes):
            continue
        count = fsa.count_data_lines(git(repo, "show", f"{branch}:{path}").stdout)
        lines = {path: count} if count > fsa.LIMIT else {}
        found.extend(Violation("file_size", path, m.split(": ", 1)[1])
                     for m in fsa.find_violations(lines, recorded))
    return found


def check_secrets(repo: Path, revs: tuple[str, ...], base_rev: str, changes: list[Change],
                  redact: Redact) -> list[Violation]:
    """Secret rule over ``changes``. ``base_rev`` is the revision the changed files come from."""
    found: list[Violation] = []
    for change in changes:
        if change.status == "D" or change.new_mode in LINK_MODES:
            continue
        found.extend(Violation("secret", change.paths[-1], detail)
                     for detail in change_findings(repo, revs, base_rev, change, redact))
    return found


def check_history(repo: Path, history: list[Commit], allowed: frozenset[str],
                  redact: Redact, seen: set[tuple[str, str]]) -> list[Violation]:
    """Rules of every commit, without what the net diff or an earlier commit already reported."""
    found: list[Violation] = []
    for commit in history:
        short = commit.sha[:SHA_SHOWN]
        changes = raw_changes(repo, commit.parent, commit.sha)
        found_here = check_changes(changes, allowed)
        found_here += check_secrets(repo, (commit.parent, commit.sha), commit.parent, changes,
                                    redact)
        for item in found_here:
            if (item.rule, item.path) not in seen:
                seen.add((item.rule, item.path))
                found.append(Violation(item.rule, item.path, f"{item.detail} (commit {short})"))
        found.extend(Violation("secret", f"commit:{short}", detail)
                     for detail in message_findings(commit.message, redact))
    return found


def apply_exceptions(
    violations: list[Violation], exceptions: dict[str, str]
) -> tuple[list[Violation], dict[str, list[str]]]:
    kept: list[Violation] = []
    waived: dict[str, list[str]] = {path: [] for path in exceptions}
    for item in violations:
        if item.path in exceptions and item.rule in WAIVABLE_RULES:
            if item.rule not in waived[item.path]:
                waived[item.path].append(item.rule)
        else:
            kept.append(item)
    return kept, waived


def check_lane(repo: Path, base: str, branch: str, allowed: frozenset[str],
               exceptions: dict[str, str]) -> tuple[list[Violation], dict[str, list[str]]]:
    base_sha, branch_sha = resolve(repo, base), resolve(repo, branch)
    changes = raw_changes(repo, f"{base_sha}...{branch_sha}")
    redact = load_redact(SCRIPT_DIR.parent / "src")
    found = check_ancestry(repo, base_sha, branch_sha) + check_changes(changes, allowed)
    found += check_sizes(repo, base_sha, branch_sha, changes)
    merge_base = git(repo, "merge-base", base_sha, branch_sha, ok=(0, 1)).stdout.decode().strip()
    found += check_secrets(repo, (f"{base_sha}...{branch_sha}",), merge_base or base_sha,
                           changes, redact)
    seen = {(v.rule, v.path) for v in found}
    found += check_history(repo, commits(repo, base_sha, branch_sha), allowed, redact, seen)
    return apply_exceptions(found, exceptions)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Acceptance check for a lane branch.")
    parser.add_argument("--base")
    parser.add_argument("--branch")
    parser.add_argument("--plan")
    parser.add_argument("--lane")
    parser.add_argument("--exception", action="append", default=[], metavar="PATH=REASON")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--repo", default=".")
    parser.add_argument("--leftover-processes", metavar="MARKER")
    return parser


def render(args: argparse.Namespace, violations: list[Violation],
           waived: dict[str, list[str]], reasons: dict[str, str]) -> str:
    exceptions = [{"path": p, "reason": reasons[p], "waived": waived[p]} for p in reasons]
    if args.json:
        payload = {"lane": args.lane, "base": args.base, "branch": args.branch,
                   "violations": [v.__dict__ for v in violations], "exceptions": exceptions}
        return json.dumps(payload, indent=2)
    lines = [f"VIOLATION {v.rule} {v.path}: {v.detail}" for v in violations]
    lines += [f"exception accepted {e['path']}: {e['reason']} "
              f"(waived: {', '.join(e['waived']) or 'nothing'})" for e in exceptions]
    verdict = f"{len(violations)} violation(s)" if violations else "clean"
    lines.append(f"check_lane: lane {args.lane!r} {args.branch} on {args.base}: {verdict}")
    return "\n".join(lines)


def run(args: argparse.Namespace) -> int:
    lane_options = ("base", "branch", "plan", "lane")
    if args.leftover_processes is not None:
        if args.exception or any(getattr(args, n) is not None for n in lane_options):
            raise UsageError("--leftover-processes cannot be combined with a lane check")
        hits = leftover_processes(args.leftover_processes)
        for pid, command in hits:
            print(f"{pid} {command}")
        return 1 if hits else 0
    missing = [n for n in lane_options if getattr(args, n) is None]
    if missing:
        raise UsageError("missing arguments: " + ", ".join(f"--{n}" for n in missing))
    allowed = load_lane_allowed(Path(args.plan), args.lane)
    reasons = parse_exceptions(args.exception)
    violations, waived = check_lane(Path(args.repo).resolve(), args.base, args.branch,
                                    allowed, reasons)
    print(render(args, violations, waived, reasons))
    return 1 if violations else 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return run(args)
    except UsageError as exc:
        print(f"check_lane: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

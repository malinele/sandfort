"""Round 114 (B97a): the pure resolver that turns a pull into a merge or a rebase.

B97b (round 115) splits a credentialed pull into a credentialed fetch and this merge or
rebase. The units pin git's rules (``builtin/pull.c``, ``git_parse_maybe_bool``). The parity
table runs real host git in the form a credentialed ``_sync`` pull uses: ``git pull <url>
main`` in one clone, ``git fetch <url> main`` plus the resolver's steps in a twin, then
compares HEAD, tree, parents, subjects and exit status class (file remotes, no network).
"""

import ast
import os
import shutil
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from sandfort.errors import Unprocessable
from sandfort.toolbox import git_pull
from sandfort.toolbox.git_hardening import HARDENING_OVERRIDES
from sandfort.toolbox.git_pull import (
    INVALID_PULL_CONFIG_MESSAGE,
    PullMode,
    ancestry_argvs,
    config_entries,
    merge_argv,
    pull_mode,
)

MERGE = PullMode(rebase=False)
MERGE_FF = PullMode(rebase=False, ff="--ff")
# Neither a rebase key nor pull.ff: git refuses a diverged history, else merges with no ff
# flag, so the repository's merge.ff and branch.<b>.mergeoptions still decide (no --ff-only).
MERGE_UNSET = PullMode(rebase=False, refuse_divergent=True)
MERGE_FF_ONLY = PullMode(rebase=False, ff="--ff-only")
MERGE_NO_FF = PullMode(rebase=False, ff="--no-ff")
REBASE = PullMode(rebase=True)
REBASE_MERGES = PullMode(rebase=True, rebase_merges=True)
SECRET = "s3cr3t-value"

Entries = Sequence[tuple[str, str | None]]


# --- pull_mode: precedence and values -------------------------------------------------


@pytest.mark.parametrize(
    ("entries", "branch", "expected"),
    [
        ([], "main", MERGE_UNSET),
        ([], None, MERGE_UNSET),
        ([("pull.rebase", "false")], "main", MERGE),
        ([("pull.rebase", "true")], "main", REBASE),
        ([("pull.rebase", "interactive")], "main", REBASE),
        ([("pull.rebase", "i")], "main", REBASE),
        ([("pull.rebase", "merges")], "main", REBASE_MERGES),
        ([("pull.rebase", "m")], "main", REBASE_MERGES),
        # git_parse_maybe_bool: case-insensitive words, integers, a key with no value is true
        ([("pull.rebase", "yes")], "main", REBASE),
        ([("pull.rebase", "On")], "main", REBASE),
        ([("pull.rebase", "TRUE")], "main", REBASE),
        ([("pull.rebase", "1")], "main", REBASE),
        ([("pull.rebase", "2")], "main", REBASE),
        ([("pull.rebase", "-1")], "main", REBASE),
        ([("pull.rebase", "0x10")], "main", REBASE),
        ([("pull.rebase", "1k")], "main", REBASE),
        ([("pull.rebase", "1g")], "main", REBASE),
        ([("pull.rebase", " 010")], "main", REBASE),  # leading space, octal 8
        ([("pull.rebase", None)], "main", REBASE),
        ([("pull.rebase", "no")], "main", MERGE),
        ([("pull.rebase", "OFF")], "main", MERGE),
        ([("pull.rebase", "0")], "main", MERGE),
        ([("pull.rebase", "00")], "main", MERGE),
        ([("pull.rebase", "")], "main", MERGE),
        # branch.<HEAD branch>.rebase wins over pull.rebase, in both directions
        ([("pull.rebase", "true"), ("branch.main.rebase", "false")], "main", MERGE),
        ([("branch.main.rebase", "true"), ("pull.rebase", "false")], "main", REBASE),
        ([("pull.rebase", "false"), ("branch.main.rebase", "merges")], "main", REBASE_MERGES),
        # only the checked-out branch counts, and a detached HEAD has none
        ([("branch.other.rebase", "true")], "main", MERGE_UNSET),
        ([("branch.main.rebase", "true")], None, MERGE_UNSET),
        ([("branch.main.rebase", "true"), ("pull.rebase", "false")], None, MERGE),
        # section and variable names are case-insensitive, the subsection is not
        ([("PULL.REBASE", "true")], "main", REBASE),
        ([("Branch.main.Rebase", "true")], "main", REBASE),
        ([("branch.Main.rebase", "true")], "main", MERGE_UNSET),
        ([("branch.feature/x.rebase", "true")], "feature/x", REBASE),
        # a later duplicate key wins, like git
        ([("pull.rebase", "true"), ("pull.rebase", "false")], "main", MERGE),
        ([("branch.main.rebase", "false"), ("branch.main.rebase", "true")], "main", REBASE),
        ([("pull.ff", "only"), ("pull.ff", "false")], "main", MERGE_NO_FF),
        # pull.ff
        ([("pull.rebase", "false"), ("pull.ff", "only")], "main", MERGE_FF_ONLY),
        ([("pull.rebase", "false"), ("pull.ff", "false")], "main", MERGE_NO_FF),
        # pull.ff=true puts --ff on the merge argv, which beats merge.ff=false (B97a review)
        ([("pull.rebase", "false"), ("pull.ff", "true")], "main", MERGE_FF),
        ([("pull.ff", "only")], "main", MERGE_FF_ONLY),
        ([("pull.ff", "false")], "main", MERGE_NO_FF),
        ([("pull.ff", "true")], "main", MERGE_FF),  # pull.ff set: a diverged history merges
        ([("pull.ff", None)], "main", MERGE_FF),
        # configured ff-only beats a configured rebase, a rebase ignores the other ff values
        ([("pull.rebase", "true"), ("pull.ff", "only")], "main", MERGE_FF_ONLY),
        ([("branch.main.rebase", "true"), ("pull.ff", "only")], "main", MERGE_FF_ONLY),
        ([("pull.rebase", "true"), ("pull.ff", "false")], "main", REBASE),
        ([("pull.rebase", "true"), ("pull.ff", "true")], "main", REBASE),
        # git parses only the value it uses: a shadowed pull.rebase is never read
        ([("pull.rebase", SECRET), ("branch.main.rebase", "true")], "main", REBASE),
        ([("branch.other.rebase", SECRET)], "main", MERGE_UNSET),
        # unrelated keys do not matter
        ([("core.bare", "false"), ("rebase.autosquash", "x")], "main", MERGE_UNSET),
    ],
)
def test_pull_mode_follows_git(entries: Entries, branch: str | None, expected: PullMode) -> None:
    assert pull_mode(entries, branch) == expected


@pytest.mark.parametrize(
    "entries",
    [
        [("pull.rebase", SECRET)],
        [("pull.rebase", "preserve")],  # removed in git 2.34, refused since
        [("pull.rebase", "p")],
        [("pull.rebase", "Merges")],  # mode words are case-sensitive
        [("pull.rebase", "I")],
        [("pull.rebase", "0x")],
        [("pull.rebase", "1x")],
        [("pull.rebase", "99999999999999999999")],  # git parses booleans as int
        [("pull.rebase", "3g")],  # 3 * 2^30 > INT_MAX
        [("pull.rebase", "08")],  # octal digits only after a leading 0
        [("pull.rebase", "1 ")],  # a trailing space is a unit git does not know
        [("branch.main.rebase", SECRET), ("pull.rebase", "true")],
        [("pull.ff", SECRET)],
        [("pull.ff", "Only")],
        [("pull.ff", SECRET), ("pull.rebase", "true")],
    ],
)
def test_an_unknown_value_is_refused_without_echoing_it(entries: Entries) -> None:
    with pytest.raises(Unprocessable) as raised:
        pull_mode(entries, "main")
    error = raised.value
    assert error.status == 422
    assert error.message == INVALID_PULL_CONFIG_MESSAGE
    assert error.details == {"field": "path"}
    rendered = f"{error!s} {error.args!r} {error.details!r}"
    assert SECRET not in rendered
    for _, value in entries:
        assert value is None or f"'{value}'" not in rendered


@pytest.mark.parametrize(
    "value",
    [
        "2147483647",  # INT_MAX itself is a valid int, so a boolean: true
        "0x7fffffff",
        "017777777777",  # INT_MAX in octal, 17777777777 would overflow if read as decimal
        "2097151k",
        "0X10",  # an upper-case hex prefix
        "1K",  # unit letters are case-insensitive
        "1M",
        "1G",
    ],
)
def test_integer_booleans_at_the_int_max_edge_and_in_other_spellings_are_true(value: str) -> None:
    assert pull_mode([("pull.rebase", value)], "main") == REBASE


@pytest.mark.parametrize("value", ["2147483648", "2048m", "2g", "020000000000"])
def test_integer_booleans_past_int_max_are_refused(value: str) -> None:
    with pytest.raises(Unprocessable):
        pull_mode([("pull.rebase", value)], "main")


# --- config_entries: the guard's listing, with the subsection case kept -----------------


def test_config_entries_reads_the_z_listing() -> None:
    listing = (
        b"pull.rebase\ntrue\x00branch.Main.rebase\nfalse\x00pull.ff\x00core.bare\n\x00"
        b"alias.x\nline one\nline two\x00"
    )
    assert config_entries(listing) == [
        ("pull.rebase", "true"),
        ("branch.Main.rebase", "false"),
        ("pull.ff", None),
        ("core.bare", ""),
        ("alias.x", "line one\nline two"),
    ]
    assert config_entries(b"") == []


# --- merge_argv ------------------------------------------------------------------------


OVERRIDES = ("-c", "commit.gpgSign=false", "-c", "core.hooksPath=/dev/null")


@pytest.mark.parametrize(
    ("mode", "target", "tail"),
    [
        (MERGE, "FETCH_HEAD", ["merge", "--no-edit", "FETCH_HEAD"]),
        (MERGE_UNSET, "FETCH_HEAD", ["merge", "--no-edit", "FETCH_HEAD"]),
        (MERGE_FF, "FETCH_HEAD", ["merge", "--no-edit", "--ff", "FETCH_HEAD"]),
        (MERGE_FF_ONLY, "FETCH_HEAD", ["merge", "--no-edit", "--ff-only", "FETCH_HEAD"]),
        (MERGE_NO_FF, "FETCH_HEAD", ["merge", "--no-edit", "--no-ff", "FETCH_HEAD"]),
        (REBASE, "refs/remotes/origin/main", ["rebase", "refs/remotes/origin/main"]),
        (REBASE_MERGES, "FETCH_HEAD", ["rebase", "--rebase-merges", "FETCH_HEAD"]),
    ],
)
def test_merge_argv_puts_overrides_before_the_subcommand(
    mode: PullMode, target: str, tail: list[str]
) -> None:
    argv = merge_argv("git", "/workspace/repo", mode, OVERRIDES, target)
    assert argv == ["git", "-C", "/workspace/repo", *OVERRIDES, *tail]


def test_ancestry_argvs_ask_both_directions_with_the_overrides() -> None:
    head_in_target, target_in_head = ancestry_argvs("git", "/r", OVERRIDES, "FETCH_HEAD")
    base = ["git", "-C", "/r", *OVERRIDES, "merge-base", "--is-ancestor"]
    assert head_in_target == [*base, "HEAD", "FETCH_HEAD"]
    assert target_in_head == [*base, "FETCH_HEAD", "HEAD"]


# --- module shape ----------------------------------------------------------------------


def test_the_module_is_small_and_does_not_import_the_git_toolbox() -> None:
    source = Path(git_pull.__file__).read_text()
    assert len(source.splitlines()) < 150
    imported: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imported.add(node.module)
            imported.update(f"{node.module}.{alias.name}" for alias in node.names)
    assert "sandfort.toolbox.git" not in imported
    assert "sandfort.toolbox" not in imported  # ``from sandfort.toolbox import git``
    sandfort_imports = {name for name in imported if name.split(".")[0] == "sandfort"}
    assert sandfort_imports <= {"sandfort.errors", "sandfort.errors.Unprocessable"}


# --- parity with real host git ---------------------------------------------------------

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
DATE = "2026-01-01T00:00:00+0000"
LOG = "--format=%H %T %P %s"
HISTORIES = ("up_to_date", "ff", "ahead", "diverged", "conflict", "local_merge", "rewritten")
CONFIGS: Mapping[str, Entries] = {
    "unset": [],
    "rebase_false": [("pull.rebase", "false")],
    "rebase_true": [("pull.rebase", "true")],
    "rebase_merges": [("pull.rebase", "merges")],
    "rebase_interactive": [("pull.rebase", "interactive")],
    "branch_true_over_pull_false": [("pull.rebase", "false"), ("branch.main.rebase", "true")],
    "branch_false_over_pull_true": [("pull.rebase", "true"), ("branch.main.rebase", "false")],
    "ff_only": [("pull.ff", "only")],
    "ff_false": [("pull.ff", "false")],
    "ff_true": [("pull.ff", "true")],
    "rebase_true_ff_only": [("pull.rebase", "true"), ("pull.ff", "only")],
    # merge keys that a flag on the merge argv would override (B97a review)
    "merge_ff_false": [("merge.ff", "false")],
    "merge_ff_only": [("merge.ff", "only")],
    "mergeoptions_no_ff": [("branch.main.mergeoptions", "--no-ff")],
    "merge_ff_false_pull_ff_true": [("merge.ff", "false"), ("pull.ff", "true")],
}


ENV_PINS = (
    "LC_ALL=C GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 "
    "GIT_EDITOR=: GIT_SEQUENCE_EDITOR=: GIT_MERGE_AUTOEDIT=no"
)
IDENTITY = {"NAME": "Sandfort Test", "EMAIL": "test@example.invalid", "DATE": DATE}


def _env(home: Path) -> dict[str, str]:
    pins = dict(pin.split("=", 1) for pin in ENV_PINS.split())
    who = {f"GIT_{role}_{k}": v for role in ("AUTHOR", "COMMITTER") for k, v in IDENTITY.items()}
    return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home), **pins, **who}


def _run(argv: Sequence[str], env: Mapping[str, str]) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(list(argv), env=dict(env), capture_output=True, check=False)


def _git(repo: Path, *args: str, env: Mapping[str, str]) -> str:
    done = _run(["git", "-C", str(repo), *args], env)
    assert done.returncode == 0, (args, done.stderr.decode(errors="replace"))
    return done.stdout.decode()


def _commit(repo: Path, name: str, text: str, subject: str, env: Mapping[str, str]) -> None:
    (repo / name).write_text(text)
    _git(repo, "add", name, env=env)
    _git(repo, "commit", "-q", "-m", subject, env=env)


def _build(root: Path, history: str, env: Mapping[str, str]) -> Path:
    """``root/origin.git`` and ``root/clone`` in ``history``'s state. ``rewritten``: the clone
    has A, U-old, C, and upstream force-pushed B-new over U-old (still in the clone's reflog)."""
    seed, clone = root / "seed", root / "clone"
    _run(["git", "init", "-q", "-b", "main", str(seed)], env)
    _commit(seed, "f", "base\n", "A", env)
    _run(["git", "clone", "-q", "--bare", str(seed), str(root / "origin.git")], env)
    _git(seed, "remote", "add", "origin", str(root / "origin.git"), env=env)
    if history == "rewritten":
        _commit(seed, "u", "old\n", "U-old", env)
        _git(seed, "push", "-q", "origin", "main", env=env)
    _run(["git", "clone", "-q", str(root / "origin.git"), str(clone)], env)
    if history == "rewritten":
        _commit(clone, "l", "local\n", "C", env)
        _git(seed, "reset", "-q", "--hard", "HEAD~1", env=env)
        _commit(seed, "r", "remote\n", "B-new", env)
    if history in ("ahead", "diverged", "local_merge"):
        if history == "local_merge":
            _git(clone, "checkout", "-q", "-b", "side", env=env)
            _commit(clone, "s", "side\n", "S", env)
            _git(clone, "checkout", "-q", "main", env=env)
        _commit(clone, "l", "local\n", "C", env)
        if history == "local_merge":
            _git(clone, "merge", "-q", "--no-ff", "-m", "Merge side", "side", env=env)
    if history == "conflict":
        _commit(clone, "f", "local\n", "C", env)
        _commit(seed, "f", "remote\n", "B", env)
    elif history in ("ff", "diverged", "local_merge"):
        _commit(seed, "r", "remote\n", "B", env)
    _git(seed, "push", "-q", "-f", "origin", "main", env=env)
    return clone


@pytest.fixture(scope="module")
def templates(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    if shutil.which("git") is None:
        pytest.skip("git is not installed")
    env = _env(tmp_path_factory.mktemp("home"))
    return {h: _build(tmp_path_factory.mktemp(h), h, env) for h in HISTORIES}


def _state(repo: Path, env: Mapping[str, str], fmt: str = LOG) -> str:
    return _git(repo, "log", "--topo-order", "-n", "8", fmt, "HEAD", env=env)


TRACKING_FETCH = ("origin", "+refs/heads/main:refs/remotes/origin/main")
DIVERGED = 128  # git pull dies: "Need to specify how to reconcile divergent branches"


def _twin(repo: Path, fetch: Sequence[str], target: str, env: Mapping[str, str]) -> int:
    """What B97b runs: fetch, refuse a diverged history if the mode says so, merge or rebase."""
    _git(repo, "fetch", "-q", *fetch, env=env)
    listing = _run(["git", "-C", str(repo), "config", "--list", "--no-includes", "-z"], env)
    branch = _git(repo, "symbolic-ref", "--short", "-q", "HEAD", env=env).strip() or None
    mode = pull_mode(config_entries(listing.stdout), branch)
    if mode.refuse_divergent:
        checks = ancestry_argvs("git", str(repo), HARDENING_OVERRIDES, target)
        if all(_run(argv, env).returncode == 1 for argv in checks):
            return DIVERGED
    return _run(merge_argv("git", str(repo), mode, HARDENING_OVERRIDES, target), env).returncode


def _pair(
    templates: dict[str, Path], tmp_path: Path, history: str, config: str
) -> tuple[Path, Path, dict[str, str], str]:
    """Two copies of ``history``'s clone with ``config``, their env and the origin's url."""
    env = _env(tmp_path)
    pulled, twin = tmp_path / "pulled", tmp_path / "twin"
    for repo in (pulled, twin):
        shutil.copytree(templates[history], repo, symlinks=True)
        for key, value in CONFIGS[config]:
            _git(repo, "config", key, "true" if value is None else value, env=env)
    return pulled, twin, env, (templates[history].parent / "origin.git").as_uri()


@needs_git
@pytest.mark.parametrize("history", HISTORIES)
@pytest.mark.parametrize("config", list(CONFIGS))
def test_fetch_then_merge_argv_matches_git_pull_of_a_url(
    templates: dict[str, Path], tmp_path: Path, history: str, config: str
) -> None:
    pulled, twin, env, url = _pair(templates, tmp_path, history, config)
    pull_status = _run(["git", "-C", str(pulled), "pull", "-q", url, "main"], env).returncode

    twin_status = _twin(twin, (url, "main"), "FETCH_HEAD", env)

    assert (twin_status == 0) == (pull_status == 0)
    assert _state(twin, env) == _state(pulled, env)


@needs_git
def test_a_named_remote_rebase_drops_a_rewritten_commit_that_fetch_head_replays(
    templates: dict[str, Path], tmp_path: Path
) -> None:
    """``git pull origin main`` rebases from the tracking ref's fork point and drops U-old,
    which upstream rewrote. ``rebase FETCH_HEAD`` replays it, like ``git pull <url> main``
    (the form ``_sync`` runs). A named remote would need ``merge-base --fork-point``."""
    pulled, twin, env, _ = _pair(templates, tmp_path, "rewritten", "rebase_true")
    assert _run(["git", "-C", str(pulled), "pull", "-q", "origin", "main"], env).returncode == 0

    assert _twin(twin, TRACKING_FETCH, "FETCH_HEAD", env) == 0

    assert _state(pulled, env, "--format=%s").split() == ["C", "B-new", "A"]
    assert _state(twin, env, "--format=%s").split() == ["C", "U-old", "B-new", "A"]


@needs_git
@pytest.mark.parametrize("history", ["diverged", "local_merge"])
def test_a_tracking_ref_target_merges_the_same_trees_under_another_subject(
    templates: dict[str, Path], tmp_path: Path, history: str
) -> None:
    """Merging ``refs/remotes/origin/main`` gives git pull's tree and parents, under "Merge
    remote-tracking branch '...'" instead of "Merge branch 'main' of <url>" (as FETCH_HEAD)."""
    pulled, twin, env, _ = _pair(templates, tmp_path, history, "rebase_false")
    assert _run(["git", "-C", str(pulled), "pull", "-q", "origin", "main"], env).returncode == 0

    assert _twin(twin, TRACKING_FETCH, "refs/remotes/origin/main", env) == 0

    assert _state(twin, env, "--format=%T %P") == _state(pulled, env, "--format=%T %P")
    subjects = [_git(r, "log", "-1", "--format=%s", env=env).strip() for r in (pulled, twin)]
    assert subjects[0].startswith("Merge branch 'main' of ")
    assert subjects[1] == "Merge remote-tracking branch 'refs/remotes/origin/main'"

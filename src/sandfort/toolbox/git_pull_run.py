"""The merge or rebase step of a credentialed pull, after the askpass helper is gone (B97b).

A credentialed pull used to be one ``git pull`` inside the helper's lifetime, so a filter, a
merge driver or anything else git runs while it merges or rebases had the helper in reach.
Since round 115 ``toolbox.git`` runs ``git fetch`` with the helper (the old pull's pins,
flags, url and refspec, so the fetched commit lands in ``FETCH_HEAD``), removes the helper,
and then calls ``merge_fetched``, which does what ``git pull`` does after its fetch:

1. ``git symbolic-ref -q HEAD`` names the checked-out branch: a ``refs/heads/<b>`` target
   gives ``<b>`` (``--short`` would print ``heads/<b>`` next to a tag ``<b>``), exit 1, no
   output or any other target is no branch, as git's ``branch_get``. Other failures answer 409.
2. ``toolbox.git_pull.pull_mode`` picks merge or rebase from the config listing the guard read,
   with ``branch.<HEAD branch>.rebase`` before ``pull.rebase``.
3. ``git rev-parse -q --verify HEAD`` exiting 1 is an unborn HEAD. git pull then pulls into
   the void whatever the mode: here ``merge --ff-only``, which an unborn HEAD takes as a
   checkout of ``FETCH_HEAD`` and which beats ``merge.ff=false``. (git pull with a rebase mode
   also dies on an unborn HEAD whose index has entries, this step checks them out over it.)
4. With neither a rebase key nor ``pull.ff``, both ``merge-base --is-ancestor`` checks exiting
   1 is a diverged history: git pull's own refusal (409, exit code 128), nothing is merged.
5. ``git merge --no-edit [ff]`` or ``git rebase [--rebase-merges]`` of ``FETCH_HEAD``.

Every step runs under the ``env -u`` prefix with ``HARDENING_OVERRIDES``, whose empty
``http.proxy`` pin also holds on an allowlisted sandbox (the step needs no network), with the
null global and system config, the no-op editor, the fixed exec env and no ``GIT_ASKPASS``.
So a smudge filter (Git LFS included) runs without the credential, and a private LFS endpoint
answers it with an error. Git 2.39 merge and rebase do not read ``submodule.recurse`` (a
superproject merge moves the gitlink and leaves the submodule checkout alone), so no pin is
added for it.

``pull_entries`` runs right after the config guard, before the helper exists, and answers 422
there when git pull would die on a value whatever branch HEAD names. A value that only the
HEAD branch's ``branch.<b>.rebase`` reaches answers 422 in step 2, after the fetch. Steps 1, 3
and 4 read local refs and get 60 s each, only step 5 keeps the single pull's 600 s.
"""

from collections.abc import Awaitable, Iterable, Sequence
from typing import Protocol

from sandfort.domain.sandbox import Sandbox
from sandfort.drivers.base import ExecResult
from sandfort.errors import Unprocessable
from sandfort.toolbox.git_hardening import (
    HARDENING_OVERRIDES,
    egress_proxy_env,
    egress_proxy_secrets,
    isolated,
)
from sandfort.toolbox.git_output import GIT, _failure, _text
from sandfort.toolbox.git_pull import (
    FF_ONLY,
    PullMode,
    ancestry_argvs,
    config_entries,
    merge_argv,
    pull_mode,
)

type Entries = list[tuple[str, str | None]]


class Exec(Protocol):
    """Runs one argv in the sandbox with the merge step's env; returns any exit code."""

    def __call__(self, argv: Sequence[str], *, timeout_s: float) -> Awaitable[ExecResult]: ...


ACTION = "pull"  # failures read "git pull failed", as before the split
# The single ``git pull`` had this budget, and a smudge filter (Git LFS) may download.
TIMEOUT_S = 600.0
LOCAL_TIMEOUT_S = 60.0  # symbolic-ref, rev-parse and merge-base read local refs only
TARGET = "FETCH_HEAD"
HEAD_ARGS = ("symbolic-ref", "-q", "HEAD")
BORN_ARGS = ("rev-parse", "-q", "--verify", "HEAD")
VOID = PullMode(rebase=False, ff=FF_ONLY)  # git pull's pull into void (an unborn HEAD)
_HEADS = "refs/heads/"
DIVERGENT_EXIT_CODE = 128
# git pull's own text (git 2.39), kept under the 500-character error excerpt.
DIVERGENT_STDERR = (
    "hint: You have divergent branches and need to specify how to reconcile them.\n"
    "hint:   git config pull.rebase false  # merge\n"
    "hint:   git config pull.rebase true   # rebase\n"
    "hint:   git config pull.ff only       # fast-forward only\n"
    "fatal: Need to specify how to reconcile divergent branches.\n"
)
_BRANCH, _REBASE = "branch.", ".rebase"


def _rebase_branches(entries: Iterable[tuple[str, str | None]]) -> list[str]:
    """The ``<b>`` of every ``branch.<b>.rebase`` key (section and variable in any case)."""
    return [
        key[len(_BRANCH) : -len(_REBASE)]
        for key, _ in entries
        if key.count(".") >= 2 and key.lower().startswith(_BRANCH) and key.lower().endswith(_REBASE)
    ]


def _dies(entries: Entries, head: str | None) -> bool:
    try:
        pull_mode(entries, head)
    except Unprocessable:
        return True
    return False


def pull_entries(listing: bytes) -> Entries:
    """The listing's config entries; 422 now when git pull dies on them for any HEAD.

    HEAD is either a branch with its own ``branch.<b>.rebase`` key or reads like a detached
    one, so trying ``None`` and each such branch covers every HEAD the sandbox can have.
    """
    entries = config_entries(listing)
    if all(_dies(entries, head) for head in (None, *_rebase_branches(entries))):
        pull_mode(entries, None)  # raises git's refusal as the 422
    return entries


def _local(repo: str, *args: str) -> list[str]:
    return isolated([GIT, "-C", repo, *HARDENING_OVERRIDES, *args])


def _branch(head: ExecResult) -> str | None:
    """The ``<b>`` of a ``refs/heads/<b>`` HEAD target, else None (no current branch)."""
    target = head.stdout.decode(errors="replace").strip() if head.exit_code == 0 else ""
    return (target.removeprefix(_HEADS) or None) if target.startswith(_HEADS) else None


async def _checked(
    run: Exec,
    argv: Sequence[str],
    hidden: Sequence[str],
    ok: tuple[int, ...] = (0,),
    timeout_s: float = LOCAL_TIMEOUT_S,
) -> ExecResult:
    result = await run(argv, timeout_s=timeout_s)
    if result.exit_code not in ok:
        raise _failure(ACTION, result, hidden)
    return result


async def merge_fetched(
    run: Exec, sandbox: Sandbox, repo: str, entries: Entries, token: str
) -> str:
    """Steps 1 to 5 above; the output with the token and the sandbox's proxy secrets redacted."""
    hidden = (token, *egress_proxy_secrets(egress_proxy_env(sandbox)))
    head = await _checked(run, _local(repo, *HEAD_ARGS), hidden, ok=(0, 1))
    mode = pull_mode(entries, _branch(head))
    born = await _checked(run, _local(repo, *BORN_ARGS), hidden, ok=(0, 1))
    if born.exit_code == 1:
        mode = VOID
    if mode.refuse_divergent:
        argvs = ancestry_argvs(GIT, repo, HARDENING_OVERRIDES, TARGET)
        exits = [(await _checked(run, isolated(a), hidden, ok=(0, 1))).exit_code for a in argvs]
        if exits == [1, 1]:
            refused = ExecResult(exit_code=DIVERGENT_EXIT_CODE, stderr=DIVERGENT_STDERR.encode())
            raise _failure(ACTION, refused, hidden)
    step = isolated(merge_argv(GIT, repo, mode, HARDENING_OVERRIDES, TARGET))
    return _text(await _checked(run, step, hidden, timeout_s=TIMEOUT_S), hidden)

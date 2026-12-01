"""Merge or rebase after a credentialed fetch: git pull's own choice (round 114, B97a).

B97b (round 115) splits a credentialed pull into a credentialed fetch and this merge or rebase,
chosen from the ``git config --list --no-includes -z`` listing the config guard reads.
Rules (``builtin/pull.c``, ``rebase.c``, git 2.34 and newer):

- ``branch.<HEAD branch>.rebase`` wins over ``pull.rebase``, and only the winner is parsed.
  A boolean (a nonzero integer, or a key with no value, is true) gives rebase or merge,
  ``merges``/``m`` give ``--rebase-merges``, ``interactive``/``i`` a plain rebase (what
  ``rebase -i`` does under the pinned no-op editor).
- ``pull.ff``: ``only`` gives ``--ff-only`` and beats a configured rebase, ``false``
  ``--no-ff``, ``true`` ``--ff``. A flag beats the repo's ``merge.ff`` and ``mergeoptions``.
- With neither a rebase key nor ``pull.ff``, git refuses a diverged history (both
  ``ancestry_argvs`` exit 1) and otherwise merges with no flag: ``refuse_divergent``.
- A later duplicate key wins. A value git dies on answers 422 without echoing it.

The target is ``FETCH_HEAD`` of ``git fetch <url> <b>``, the form ``_sync`` pulls: it keeps
the merge subject ("Merge branch '<b>' of <url>"), and a url has no fork point. A named
remote rebases from ``merge-base --fork-point``, which ``rebase FETCH_HEAD`` does not.
"""

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from sandfort.errors import Unprocessable

FF, FF_ONLY, NO_FF = "--ff", "--ff-only", "--no-ff"
INVALID_PULL_CONFIG_MESSAGE = (
    "the repository's git config sets pull.rebase, branch.<name>.rebase or pull.ff to a "
    "value git does not accept. Fix or remove the key, then pull again."
)
_TRUE_WORDS = frozenset({"true", "yes", "on"})
_FALSE_WORDS = frozenset({"false", "no", "off"})
_C_SPACE = " \t\n\v\f\r"
# ``strtoimax(value, &end, 0)`` then a unit, as ``git_parse_int`` reads a boolean.
_INTEGER = re.compile(r"[+-]?(0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)([kKmMgG]?)")
_UNIT_FACTOR = {"": 1, "k": 1 << 10, "m": 1 << 20, "g": 1 << 30}
_INT_MAX = (1 << 31) - 1


@dataclass(frozen=True, slots=True)
class PullMode:
    """A rebase or a merge (ff flag optional), ``refuse_divergent`` first refuses divergence."""

    rebase: bool
    rebase_merges: bool = False
    ff: str | None = None
    refuse_divergent: bool = False


def _invalid() -> Unprocessable:
    return Unprocessable(INVALID_PULL_CONFIG_MESSAGE, details={"field": "path"})


def _integer_truth(value: str) -> bool | None:
    match = _INTEGER.fullmatch(value.lstrip(_C_SPACE))
    if match is None:
        return None
    digits, unit = match.groups()
    base = 16 if digits[1:2] in ("x", "X") else 8 if digits.startswith("0") else 10
    number = int(digits, base)
    if number * _UNIT_FACTOR[unit.lower()] > _INT_MAX:
        return None
    return number != 0


def _maybe_bool(value: str | None) -> bool | None:
    """``git_parse_maybe_bool``: True, False, or None when the value is not a boolean."""
    if value is None:
        return True
    if not value:
        return False
    word = value.lower() if value.isascii() else value
    if word in _TRUE_WORDS or word in _FALSE_WORDS:
        return word in _TRUE_WORDS
    return _integer_truth(value)


def _rebase(value: str | None) -> PullMode:
    flag = _maybe_bool(value)
    if flag is not None:
        return PullMode(rebase=flag)
    if value in ("merges", "m", "interactive", "i"):  # mode words are case-sensitive
        return PullMode(rebase=True, rebase_merges=value in ("merges", "m"))
    raise _invalid()


def _ff(value: str | None) -> str:
    flag = _maybe_bool(value)
    if flag is not None:
        return FF if flag else NO_FF
    if value == "only":
        return FF_ONLY
    raise _invalid()


def _canonical(key: str) -> str:
    """Section and variable names are case-insensitive, a subsection is not."""
    section, _, rest = key.partition(".")
    subsection, dot, variable = rest.rpartition(".")
    if not dot:
        return key.lower()
    return f"{section.lower()}.{subsection}.{variable.lower()}"


def config_entries(stdout: bytes) -> list[tuple[str, str | None]]:
    """``(key, value)`` pairs of ``git config --list -z``; a key printed alone has None."""
    entries = stdout.decode(errors="replace").split("\x00")
    pairs = (entry.partition("\n") for entry in entries if entry)
    return [(key, value if newline else None) for key, newline, value in pairs]


def pull_mode(entries: Iterable[tuple[str, str | None]], branch: str | None) -> PullMode:
    """What ``git pull`` would run, from config ``entries`` and the checked-out ``branch``.

    ``branch`` is the branch HEAD names (None when detached), not the pulled one: git reads
    ``branch.<HEAD branch>.rebase``. Raises 422 where git would die on a value.
    """
    config = {_canonical(key): value for key, value in entries}  # a later key wins
    ff = _ff(config["pull.ff"]) if "pull.ff" in config else None
    keys = [f"branch.{branch}.rebase"] if branch is not None else []
    key = next((k for k in [*keys, "pull.rebase"] if k in config), None)
    rebase = None if key is None else _rebase(config[key])
    if ff == FF_ONLY:
        return PullMode(rebase=False, ff=FF_ONLY)
    if rebase is not None and rebase.rebase:
        return rebase
    return PullMode(rebase=False, ff=ff, refuse_divergent=rebase is None and ff is None)


def merge_argv(
    git: str, repo: str, mode: PullMode, overrides: Sequence[str], target: str
) -> list[str]:
    """``merge --no-edit [ff]`` or ``rebase [--rebase-merges]`` of ``target`` (service-built,
    ``FETCH_HEAD``), the ``overrides`` before the step."""
    if mode.rebase:
        step = ["rebase", *(["--rebase-merges"] if mode.rebase_merges else [])]
    else:
        step = ["merge", "--no-edit", *([mode.ff] if mode.ff is not None else [])]
    return [git, "-C", repo, *overrides, *step, target]


def ancestry_argvs(
    git: str, repo: str, overrides: Sequence[str], target: str
) -> tuple[list[str], list[str]]:
    """HEAD into ``target`` and back. Both exiting 1 is a diverged history (git pull's check)."""
    base = [git, "-C", repo, *overrides, "merge-base", "--is-ancestor"]
    return [*base, "HEAD", target], [*base, target, "HEAD"]

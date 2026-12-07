"""Where a git push or pull goes and which refs it names (round 112, B109).

Git handed the caller's ``remote_url`` instead of a remote name has no configured fetch
refspec for it. A pull without a ref then merges the remote's default branch, a push
without a ref sends whatever the repository's ``push.default`` picks, and neither updates
``refs/remotes/<remote>/*``. So with ``remote_url`` the caller must name ``branch`` as a
plain branch name, and the refspecs are explicit: a push sends
``refs/heads/<b>:refs/heads/<b>`` and is followed, after the askpass helper is gone, by
``git update-ref --no-deref refs/remotes/<remote>/<b> refs/heads/<b>``. A pull fetches
``+refs/heads/<b>:refs/remotes/<remote>/<b>``. Before either one the tracking ref is deleted
without following it (``git update-ref --no-deref -d``, B120 for the pull, B109 for the push:
git 2.56 and newer update the tracking ref of the one configured remote whose push url equals
the pushed url, through a symref), so a symbolic ref planted there before the call cannot make
the fetch or push move another branch (a process still running in the sandbox can plant it
again between the delete and the call, the live-process class, B13). A planted
``remote.<x>.fetch`` that is not the identity mapping into ``refs/remotes/<x>/`` could make a
git 2.56 push update another ref the same way, so the config guard refuses it before the call
(B130). A remote given as a url has no tracking ref.

A credentialed push or pull also sweeps the other remotes (round 116, B132), after the config
check and before the remote call: ``sweep_remote_refs`` deletes, never through a symref,
``refs/remotes/<y>/<b>`` of every other configured remote ``y`` whose ``url`` or ``pushurl``
may name the same repository (``same_target``, looser than the bound-url check on purpose)
and every symbolic ref under ``refs/remotes/`` that ``git for-each-ref`` lists, including
a remote's ``HEAD``. So a symref planted under a second remote with the pushed url cannot be
followed by a git 2.56 push. More than 16 matching remotes, more than 64 symrefs, a cut
listing or a matching name or listing that is not UTF-8 answer 422 (field ``remote_url``)
before any delete. Not covered: an uncredentialed
push or pull with ``remote_url`` has no config listing and runs no sweep, and a process still
running in the sandbox can plant a symref again between the sweep and the call (the
live-process class, B13).
Calls without ``remote_url`` keep handing git the remote name and the branch as given.
"""

import re
from collections.abc import Awaitable, Sequence
from dataclasses import dataclass
from typing import Protocol

from sandfort.drivers.base import ExecResult
from sandfort.errors import Unprocessable
from sandfort.toolbox.git_credentials import (
    Credential,
    remote_base,
    same_target,
    strip_userinfo,
    validate_credential,
)
from sandfort.toolbox.git_hardening import HARDENING_OVERRIDES, isolated

GIT = "git"
MAX_SWEPT_REMOTES = 16
MAX_SWEPT_SYMREFS = 64
REMOTES = "refs/remotes/"
# One line per ref under refs/remotes/: the name for a symref, empty for any other ref.
SYMREF_FORMAT = "--format=%(if)%(symref)%(then)%(refname)%(end)"
_URL_VARIABLES = (b"url", b"pushurl")
_TOO_MANY_REMOTES = (
    f"more than {MAX_SWEPT_REMOTES} configured remotes name remote_url. Remove some before a "
    "credentialed push or pull"
)
_TOO_MANY_SYMREFS = (
    f"more than {MAX_SWEPT_SYMREFS} symbolic refs under refs/remotes/. Remove some before a "
    "credentialed push or pull"
)
_SYMREFS_CUT = "the list of refs under refs/remotes/ was cut by the output cap"
_NOT_UTF8 = "a remote name or a ref under refs/remotes/ is not valid UTF-8"
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
# What ``git check-ref-format --branch`` refuses in a name, plus ``:`` (refspec syntax; a
# leading ``+``, the force marker, is refused in ``check_ref_name``): space, ``~ ^ ? * [ \``,
# ``..``, ``@{``, ``//``, a component that starts with ``.`` or ends with ``.lock``.
_NOT_A_REF_NAME = re.compile(r"[\x00-\x20\x7f~^:?*\[\\]|\.\.|@\{|//|/\.|\.lock(?:/|$)")
BRANCH_REQUIRED_MESSAGE = "branch is required with remote_url"
_NOT_A_NAME_MESSAGE = "{field} must be a plain branch or remote name with remote_url"


def check_arg(value: str | None, field: str) -> None:
    """A value git could parse as an option: non-empty, no leading ``-``, no control chars."""
    if value is None:
        return
    if not value or value.startswith("-") or _CONTROL.search(value):
        raise Unprocessable(
            f"{field} must be non-empty, must not start with '-' and must not contain "
            "control characters",
            details={"field": field},
        )


def _is_ref_name(value: str) -> bool:
    return not (
        not value
        or _NOT_A_REF_NAME.search(value) is not None
        or value in ("HEAD", "@")
        or value.startswith(("/", ".", "+", "-", "refs/"))
        or value.endswith(("/", "."))
    )


def _is_remote_ref(ref: str) -> bool:
    """A full ref under ``refs/remotes/`` that git accepts (``git check-ref-format``).

    A leading ``-`` or ``+`` in a component is allowed here, unlike in ``_is_ref_name``: the
    argv always starts with ``refs/remotes/``, so git cannot read it as an option or a force
    marker, and git accepts such remote names and their tracking refs (B132 review).
    """
    rest = ref.removeprefix(REMOTES)
    return not (
        rest == ref
        or not rest
        or _NOT_A_REF_NAME.search(ref) is not None
        or ref.endswith(("/", "."))
    )


def check_ref_name(value: str, field: str) -> None:
    """One name under ``refs/heads/`` or ``refs/remotes/``: no refspec, no full ref."""
    if not _is_ref_name(value):
        raise Unprocessable(_NOT_A_NAME_MESSAGE.format(field=field), details={"field": field})


@dataclass(frozen=True, slots=True)
class SyncTarget:
    """Where a push or pull goes: remote name or url, branch, credential, caller's url."""

    remote: str
    branch: str | None
    credential: Credential | None
    remote_url: str | None

    def validated(self) -> str | None:
        """Check every field; return the caller's url without userinfo, if one was given."""
        check_arg(self.remote, "remote")
        check_arg(self.branch, "branch")
        if self.credential is not None:
            validate_credential(self.credential)
            if self.remote_url is None:
                raise Unprocessable(
                    "remote_url is required with a credential", details={"field": "remote_url"}
                )
        if self.remote_url is None:
            return None
        check_arg(self.remote_url, "remote_url")
        remote_base(self.remote_url)  # 422 before anything runs when it is not http(s)
        if self.branch is None:
            raise Unprocessable(BRANCH_REQUIRED_MESSAGE, details={"field": "branch"})
        check_ref_name(self.branch, "branch")
        if not self._remote_is_url():
            check_ref_name(self.remote, "remote")
        return strip_userinfo(self.remote_url)

    def _remote_is_url(self) -> bool:
        return ":" in self.remote  # ref names cannot contain ':', so this is a url

    def _tracking_ref(self) -> str | None:
        if self.remote_url is None or self.branch is None or self._remote_is_url():
            return None
        return f"refs/remotes/{self.remote}/{self.branch}"

    def refspecs(self, action: str) -> list[str]:
        """The ref arguments after the remote or url (call ``validated`` first)."""
        if self.branch is None:
            return []
        if self.remote_url is None:
            return [self.branch]
        source = f"refs/heads/{self.branch}"
        if action == "push":
            return [f"{source}:{source}"]
        tracking = self._tracking_ref()
        return [source if tracking is None else f"+{source}:{tracking}"]

    def tracking_update_argv(self, action: str, repo: str) -> list[str] | None:
        """After a push to the bound url, move the tracking ref (never through a symref)."""
        tracking = self._tracking_ref()
        if action != "push" or tracking is None:
            return None
        update = ["update-ref", "--no-deref", tracking, f"refs/heads/{self.branch}"]
        return isolated([GIT, "-C", repo, *HARDENING_OVERRIDES, *update])

    def tracking_delete_argv(self, action: str, repo: str) -> list[str] | None:
        """Before a push or pull, delete the tracking ref (never through a symref).

        A pull fetches into it. Git 2.56 and newer also update it during a push to a url that
        is the push url of exactly one configured remote, through a symref (B109).
        """
        tracking = self._tracking_ref()
        if tracking is None:
            return None
        delete = ["update-ref", "--no-deref", "-d", tracking]
        return isolated([GIT, "-C", repo, *HARDENING_OVERRIDES, *delete])


class Run(Protocol):
    """Runs one git argv in the sandbox with the listing env; raises on a non-zero exit."""

    def __call__(self, argv: Sequence[str], *, action: str) -> Awaitable[ExecResult]: ...


def _git(repo: str, *args: str) -> list[str]:
    return isolated([GIT, "-C", repo, *HARDENING_OVERRIDES, *args])


def _strict(raw: bytes) -> str:
    try:
        return raw.decode()
    except UnicodeDecodeError:
        raise Unprocessable(_NOT_UTF8, details={"field": "remote_url"}) from None


def sibling_remotes(listing: bytes, remote_url: str, named: str | None) -> list[str]:
    """Configured remotes other than ``named`` whose url or pushurl may name ``remote_url``.

    ``listing`` is the ``git config --list -z`` output the guard read, parsed as bytes. Names
    keep their case (``remote.<name>.url``), a leading ``-`` or ``+`` and a ``refs/`` prefix,
    and only a name no tracking ref can have (``a b``, ``x.lock``) is skipped. A matching name
    that is not UTF-8, or more than ``MAX_SWEPT_REMOTES`` matches, answer 422 before anything
    runs. The name finds a dangling symref too, which ``git for-each-ref`` does not list.
    """
    found: dict[str, None] = {}
    for raw_key, _, raw_value in (entry.partition(b"\n") for entry in listing.split(b"\x00")):
        section, _, rest = raw_key.partition(b".")
        raw_name, _, variable = rest.rpartition(b".")
        if section.lower() != b"remote" or variable.lower() not in _URL_VARIABLES:
            continue
        if not same_target(raw_value.decode(errors="replace"), remote_url):
            continue
        name = _strict(raw_name)  # 422: a replaced byte would name another, missing ref
        if name != named and _is_remote_ref(f"{REMOTES}{name}/x"):
            found[name] = None
    if len(found) > MAX_SWEPT_REMOTES:
        raise Unprocessable(_TOO_MANY_REMOTES, details={"field": "remote_url"})
    return list(found)


def listed_symrefs(listed: ExecResult) -> list[str]:
    """The full symref names ``SYMREF_FORMAT`` printed under ``refs/remotes/``.

    422 when the listing is cut, is not UTF-8 or is over the cap.
    """
    if listed.truncated:
        raise Unprocessable(_SYMREFS_CUT, details={"field": "remote_url"})
    lines = _strict(listed.stdout).split("\n")  # not splitlines: U+2028 may be in a ref
    found = list(dict.fromkeys(line for line in lines if _is_remote_ref(line)))
    if len(found) > MAX_SWEPT_SYMREFS:
        raise Unprocessable(_TOO_MANY_SYMREFS, details={"field": "remote_url"})
    return found


async def sweep_remote_refs(run: Run, repo: str, target: SyncTarget, listing: bytes) -> None:
    """Before a credentialed push or pull, delete what a git 2.56 call could follow (B132).

    That is ``refs/remotes/<y>/<branch>`` of every other remote with the same target, then
    every symref under ``refs/remotes/``, each once and never through a symref. The named
    remote's own tracking ref is left to ``tracking_delete_argv``.
    """
    if target.remote_url is None or target.branch is None:
        return
    named = None if target._remote_is_url() else target.remote
    siblings = sibling_remotes(listing, target.remote_url, named)
    listed = await run(_git(repo, "for-each-ref", SYMREF_FORMAT, REMOTES), action="for-each-ref")
    refs = [f"{REMOTES}{name}/{target.branch}" for name in siblings] + listed_symrefs(listed)
    own = target._tracking_ref()
    for ref in dict.fromkeys(ref for ref in refs if ref != own):
        await run(_git(repo, "update-ref", "--no-deref", "-d", ref), action="update-ref")

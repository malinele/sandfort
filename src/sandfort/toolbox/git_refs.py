"""Where a git push or pull goes and which refs it names (round 112, B109).

Git handed the caller's ``remote_url`` instead of a remote name has no configured fetch
refspec for it. A pull without a ref then merges the remote's default branch, a push
without a ref sends whatever the repository's ``push.default`` picks, and neither updates
``refs/remotes/<remote>/*``. So with ``remote_url`` the caller must name ``branch`` as a
plain branch name, and the refspecs are explicit: a push sends
``refs/heads/<b>:refs/heads/<b>`` and is followed, after the askpass helper is gone, by
``git update-ref --no-deref refs/remotes/<remote>/<b> refs/heads/<b>``. A pull fetches
``+refs/heads/<b>:refs/remotes/<remote>/<b>``. A remote given as a url has no tracking ref.
Calls without ``remote_url`` keep handing git the remote name and the branch as given.
"""

import re
from dataclasses import dataclass

from sandfort.errors import Unprocessable
from sandfort.toolbox.git_credentials import (
    Credential,
    remote_base,
    strip_userinfo,
    validate_credential,
)
from sandfort.toolbox.git_hardening import HARDENING_OVERRIDES, isolated

GIT = "git"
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


def check_ref_name(value: str, field: str) -> None:
    """One name under ``refs/heads/`` or ``refs/remotes/``: no refspec, no full ref."""
    if (
        _NOT_A_REF_NAME.search(value) is not None
        or value in ("HEAD", "@")
        or value.startswith(("/", ".", "+", "refs/"))
        or value.endswith(("/", "."))
    ):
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

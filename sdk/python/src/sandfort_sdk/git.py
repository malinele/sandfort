"""Git toolbox facade (``sandbox.git``): clone, status, add, commit, push and pull.

A :class:`GitCredential` is passed per call and only ever serialized into that request's
JSON body: the facade keeps no reference to it and its token is excluded from ``repr``.
A credentialed ``push`` or ``pull`` also needs ``remote_url``, and a call with ``remote_url``
must also name ``branch``, a plain branch name (a refspec, a full ref or ``HEAD`` is refused
with 422, and a tag name fails with 409). A push then sends
``refs/heads/<branch>:refs/heads/<branch>`` and moves ``refs/remotes/<remote>/<branch>``.
A credentialed pull is two steps. The fetch of
``+refs/heads/<branch>:refs/remotes/<remote>/<branch>`` runs under the credential helper.
The merge or rebase of the fetched commit runs after the helper is removed, and picks its
mode as ``git pull`` does: ``branch.<current>.rebase`` before ``pull.rebase``, then
``pull.ff``. A diverged history with none of them set answers 409 with
``exit_code`` 128 (the fetch has already run). Filters, the Git LFS smudge, merge drivers and
anything else git runs in that second step get no credential, so an LFS object behind an
endpoint that needs the token fails the pull with 409. Without ``remote_url`` the remote name
and the branch are handed to git as given. The server refuses (422)
when the repository's remote names another scheme, host or path, or when the repository's
own git config sets url, http, protocol, credential, include or gpg keys or other keys
that run a program during the call (``filter.*`` excepted, Git LFS sets it), and it runs git
against that url without recursing into submodules. Config written in the sandbox before the
call therefore cannot point git itself at another host or proxy. The token can still leave
the bound url: code running in the sandbox during the call can read it. The helper answers
only git's prompt for the bound path, so a partial clone's promisor remote at another path on
the same host gets no token. A submodule checkout cannot be pushed or pulled with a
credential (422).

``allowed_host`` (``host`` or ``host:port``, lowercased before it is sent) names the one host
the credential may be used for. The SDK checks its shape before any request. An ``http://``
url to a host that is not loopback with a credential warns :class:`InsecureGitUrlWarning` once
per call and still runs, unless ``allow_insecure_http=True`` is passed (sent only when true).
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from sandfort_sdk._requests import area_path
from sandfort_sdk._transport import AsyncTransport, SyncTransport
from sandfort_sdk.insecure_git_url import warn_if_insecure_git_url
from sandfort_sdk.models import _as_dict, _as_list, _required

# Server-side budgets (``toolbox.git``): local commands vs. network operations.
LOCAL_WAIT_S = 60.0
REMOTE_WAIT_S = 600.0
DEFAULT_REMOTE = "origin"
# Warning frame, remote body, clone or sync body, public method, then the caller.
WARN_STACKLEVEL = 5
MAX_PORT = 65535
MAX_HOST_CHARS = 255
# One way to split a name into labels (a dot is required between labels), so a failed match
# cannot backtrack exponentially.
_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_HOST_PART = _LABEL + r"(?:\." + _LABEL + r")*\.?|\[[0-9a-f:.]{2,39}\]"
_ALLOWED_HOST = re.compile(r"(?P<host>" + _HOST_PART + r")(?::(?P<port>[0-9]{1,5}))?")


def _normalize_allowed_host(value: str) -> str:
    """Lowercase ``host[:port]``; userinfo, a scheme, a path or a bad port raise ValueError."""
    lowered = value.lower()
    match = None if len(lowered) > MAX_HOST_CHARS else _ALLOWED_HOST.fullmatch(lowered)
    port = match.group("port") if match else None
    if match is None or (port is not None and not 1 <= int(port) <= MAX_PORT):
        raise ValueError(
            "git credential allowed_host must be host or host:port, with no userinfo, "
            "scheme or path, at most 255 characters and a port from 1 to 65535"
        )
    return lowered


@dataclass(frozen=True, slots=True)
class GitCredential:
    """HTTPS credential for one git call; the token never appears in ``repr`` or ``str``.

    ``allowed_host`` is optional (B87): ``host`` or ``host:port``, lowercased, the only host
    the server may use the credential for.
    """

    username: str
    token: str = field(repr=False)
    allowed_host: str | None = None

    def __post_init__(self) -> None:
        if not self.username or not self.token:
            raise ValueError("git credential username and token must not be empty")
        if self.allowed_host is not None:
            object.__setattr__(self, "allowed_host", _normalize_allowed_host(self.allowed_host))

    def to_payload(self) -> dict[str, str]:
        payload = {"username": self.username, "token": self.token}
        if self.allowed_host is not None:
            payload["allowed_host"] = self.allowed_host
        return payload


@dataclass(frozen=True, slots=True)
class GitFileStatus:
    path: str
    index: str
    worktree: str

    @classmethod
    def from_payload(cls, data: Any) -> "GitFileStatus":
        raw = _as_dict(data, "git file status")
        return cls(*_required(raw, "git file status", "path", "index", "worktree"))


@dataclass(frozen=True, slots=True)
class GitStatus:
    branch: str | None
    ahead: int = 0
    behind: int = 0
    files: tuple[GitFileStatus, ...] = ()

    @property
    def is_clean(self) -> bool:
        return not self.files

    @classmethod
    def from_payload(cls, data: Any) -> "GitStatus":
        raw = _as_dict(data, "git status")
        files = _as_list(raw.get("files") or [], "git status files")
        return cls(
            branch=raw.get("branch"),
            ahead=raw.get("ahead", 0),
            behind=raw.get("behind", 0),
            files=tuple(GitFileStatus.from_payload(item) for item in files),
        )


@dataclass(frozen=True, slots=True)
class GitResult:
    """Outcome of clone, add, push and pull; ``output`` is credential-scrubbed by the server."""

    path: str
    output: str = ""

    @classmethod
    def from_payload(cls, data: Any) -> "GitResult":
        raw = _as_dict(data, "git result")
        (path,) = _required(raw, "git result", "path")
        return cls(path, raw.get("output") or "")


@dataclass(frozen=True, slots=True)
class GitCommitResult:
    sha: str

    @classmethod
    def from_payload(cls, data: Any) -> "GitCommitResult":
        return cls(*_required(_as_dict(data, "git commit"), "git commit", "sha"))


def _git_path(sandbox_id: str, tail: str) -> str:
    return area_path(sandbox_id, "git", f"/{tail}")


def _body(fields: dict[str, Any], credential: GitCredential | None = None) -> dict[str, Any]:
    body = {key: value for key, value in fields.items() if value is not None}
    if credential is None:
        return body
    return {**body, "credential": credential.to_payload()}


def _remote_body(
    fields: dict[str, Any],
    credential: GitCredential | None,
    url: str | None,
    allow_insecure_http: bool,
) -> dict[str, Any]:
    """Body of a call that reaches a remote: warns on a credentialed insecure ``url`` (B74)."""
    if not isinstance(allow_insecure_http, bool):
        raise TypeError("allow_insecure_http must be a bool")
    flag = True if allow_insecure_http else None
    body = _body({**fields, "allow_insecure_http": flag}, credential)
    warn_if_insecure_git_url(
        url,
        has_credential=credential is not None,
        allow_insecure_http=allow_insecure_http,
        stacklevel=WARN_STACKLEVEL,
    )
    return body


def _clone_body(
    url: str,
    path: str,
    branch: str | None,
    depth: int | None,
    credential: GitCredential | None,
    allow_insecure_http: bool,
) -> dict[str, Any]:
    fields = {"url": url, "path": path, "branch": branch, "depth": depth}
    return _remote_body(fields, credential, url, allow_insecure_http)


def _add_body(path: str, files: str | Sequence[str]) -> dict[str, Any]:
    names = [files] if isinstance(files, str) else list(files)
    if not names:
        raise ValueError("files must not be empty")
    return {"path": path, "files": names}


def _commit_body(
    path: str, message: str, author_name: str | None, author_email: str | None
) -> dict[str, Any]:
    if not message.strip():
        raise ValueError("commit message must not be empty")
    fields = {
        "path": path,
        "message": message,
        "author_name": author_name,
        "author_email": author_email,
    }
    return _body(fields)


def _sync_body(
    path: str,
    remote: str,
    branch: str | None,
    credential: GitCredential | None,
    remote_url: str | None,
    allow_insecure_http: bool,
) -> dict[str, Any]:
    """Push/pull body; a credential is bound to the caller's ``remote_url`` (required)."""
    if credential is not None and not remote_url:
        raise ValueError("remote_url is required when a credential is given")
    fields = {"path": path, "remote": remote, "branch": branch, "remote_url": remote_url}
    return _remote_body(fields, credential, remote_url, allow_insecure_http)


class Git:
    """Synchronous git toolbox of one sandbox."""

    def __init__(self, sandbox_id: str, transport: SyncTransport) -> None:
        self._sandbox_id = sandbox_id
        self._transport = transport

    def clone(
        self,
        url: str,
        path: str,
        *,
        branch: str | None = None,
        depth: int | None = None,
        credential: GitCredential | None = None,
        allow_insecure_http: bool = False,
    ) -> GitResult:
        body = _clone_body(url, path, branch, depth, credential, allow_insecure_http)
        return GitResult.from_payload(self._post("clone", body, REMOTE_WAIT_S))

    def status(self, path: str) -> GitStatus:
        reply = self._transport.request(
            "GET", _git_path(self._sandbox_id, "status"), params={"path": path}
        )
        return GitStatus.from_payload(reply.data)

    def add(self, path: str, files: str | Sequence[str] = (".",)) -> GitResult:
        return GitResult.from_payload(self._post("add", _add_body(path, files), LOCAL_WAIT_S))

    def commit(
        self,
        path: str,
        message: str,
        *,
        author_name: str | None = None,
        author_email: str | None = None,
    ) -> GitCommitResult:
        body = _commit_body(path, message, author_name, author_email)
        return GitCommitResult.from_payload(self._post("commit", body, LOCAL_WAIT_S))

    def push(
        self,
        path: str,
        *,
        remote: str = DEFAULT_REMOTE,
        branch: str | None = None,
        credential: GitCredential | None = None,
        remote_url: str | None = None,
        allow_insecure_http: bool = False,
    ) -> GitResult:
        body = _sync_body(path, remote, branch, credential, remote_url, allow_insecure_http)
        return GitResult.from_payload(self._post("push", body, REMOTE_WAIT_S))

    def pull(
        self,
        path: str,
        *,
        remote: str = DEFAULT_REMOTE,
        branch: str | None = None,
        credential: GitCredential | None = None,
        remote_url: str | None = None,
        allow_insecure_http: bool = False,
    ) -> GitResult:
        body = _sync_body(path, remote, branch, credential, remote_url, allow_insecure_http)
        return GitResult.from_payload(self._post("pull", body, REMOTE_WAIT_S))

    def _post(self, tail: str, body: dict[str, Any], wait_s: float) -> Any:
        path = _git_path(self._sandbox_id, tail)
        return self._transport.request("POST", path, json=body, server_wait_s=wait_s).data


class AsyncGit:
    """Asynchronous git toolbox of one sandbox."""

    def __init__(self, sandbox_id: str, transport: AsyncTransport) -> None:
        self._sandbox_id = sandbox_id
        self._transport = transport

    async def clone(
        self,
        url: str,
        path: str,
        *,
        branch: str | None = None,
        depth: int | None = None,
        credential: GitCredential | None = None,
        allow_insecure_http: bool = False,
    ) -> GitResult:
        body = _clone_body(url, path, branch, depth, credential, allow_insecure_http)
        return GitResult.from_payload(await self._post("clone", body, REMOTE_WAIT_S))

    async def status(self, path: str) -> GitStatus:
        reply = await self._transport.request(
            "GET", _git_path(self._sandbox_id, "status"), params={"path": path}
        )
        return GitStatus.from_payload(reply.data)

    async def add(self, path: str, files: str | Sequence[str] = (".",)) -> GitResult:
        body = _add_body(path, files)
        return GitResult.from_payload(await self._post("add", body, LOCAL_WAIT_S))

    async def commit(
        self,
        path: str,
        message: str,
        *,
        author_name: str | None = None,
        author_email: str | None = None,
    ) -> GitCommitResult:
        body = _commit_body(path, message, author_name, author_email)
        return GitCommitResult.from_payload(await self._post("commit", body, LOCAL_WAIT_S))

    async def push(
        self,
        path: str,
        *,
        remote: str = DEFAULT_REMOTE,
        branch: str | None = None,
        credential: GitCredential | None = None,
        remote_url: str | None = None,
        allow_insecure_http: bool = False,
    ) -> GitResult:
        body = _sync_body(path, remote, branch, credential, remote_url, allow_insecure_http)
        return GitResult.from_payload(await self._post("push", body, REMOTE_WAIT_S))

    async def pull(
        self,
        path: str,
        *,
        remote: str = DEFAULT_REMOTE,
        branch: str | None = None,
        credential: GitCredential | None = None,
        remote_url: str | None = None,
        allow_insecure_http: bool = False,
    ) -> GitResult:
        body = _sync_body(path, remote, branch, credential, remote_url, allow_insecure_http)
        return GitResult.from_payload(await self._post("pull", body, REMOTE_WAIT_S))

    async def _post(self, tail: str, body: dict[str, Any], wait_s: float) -> Any:
        path = _git_path(self._sandbox_id, tail)
        reply = await self._transport.request("POST", path, json=body, server_wait_s=wait_s)
        return reply.data

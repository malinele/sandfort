"""Request/response models for the ``/git`` toolbox routes (stubs frozen by seed S2).

Credentials are ephemeral: accepted on a request, used for that one operation
and never echoed back (no response model contains a credential, and the token
field is excluded from serialization and ``repr``).
"""

from typing import Self

from pydantic import BaseModel, Field, model_validator

from sandfort.api.schemas.common import NoBool, RequestModel

# Upper bound for ``git clone --depth``: far past any useful shallow clone; omit ``depth``
# for the full history.
MAX_CLONE_DEPTH = 1_000_000


class GitCredential(RequestModel):
    username: str = Field(min_length=1)
    token: str = Field(min_length=1, repr=False, exclude=True)


class GitCloneRequest(RequestModel):
    url: str
    path: str
    branch: str | None = None
    depth: NoBool[int | None] = Field(
        default=None,
        ge=1,
        le=MAX_CLONE_DEPTH,
        description=(
            f"Shallow clone with this many commits (1 to {MAX_CLONE_DEPTH}); "
            "omit for the full history."
        ),
    )
    credential: GitCredential | None = None


class GitStatusRequest(RequestModel):
    path: str


class GitAddRequest(RequestModel):
    path: str
    files: list[str] = Field(default_factory=lambda: ["."], min_length=1)


class GitCommitRequest(RequestModel):
    path: str
    message: str = Field(min_length=1)
    author_name: str | None = None
    author_email: str | None = None


REMOTE_URL_DESCRIPTION = (
    "http(s) url of the remote, supplied by the caller. Required with a credential. The "
    "repository's remote must name the same scheme, host and path (422 otherwise), and git "
    "is run against this url instead of the remote name. A credentialed call is also "
    "refused with 422 when the repository's own git config sets url, http, protocol, "
    "credential, include or gpg keys, other keys that run a program during the call "
    "(`filter.*` excepted, see below), or names a remote like a url, and it does not recurse "
    "into submodules. Config written in the sandbox before the call therefore cannot point "
    "git itself at another host or proxy. The credential can still leave the bound url: "
    "`filter.*` drivers are not refused, because Git LFS sets them, so a filter command in "
    "the repository config runs during a pull with the credential in reach and can send it "
    "to any host the sandbox reaches; and code running in the sandbox during the call can read "
    "it. The helper answers only git's prompt for the bound path, so a partial clone's "
    "promisor remote at another path on the same host gets no token. A submodule checkout "
    "cannot be pushed or pulled with a credential (422). A call with `remote_url` must also "
    "name `branch` (422 otherwise)."
)

BRANCH_DESCRIPTION = (
    "Branch to push or pull. Required with `remote_url` (422 with field `branch` when it is "
    "missing), and then it must be a plain branch name: a refspec, a full ref or `HEAD` "
    "answers 422, and a name that is no branch under `refs/heads/` (a tag, for one) fails in "
    "git with 409. A push sends `refs/heads/<branch>:refs/heads/<branch>` and then moves "
    "`refs/remotes/<remote>/<branch>` to the pushed commit. A pull fetches "
    "`+refs/heads/<branch>:refs/remotes/<remote>/<branch>` and merges it into the current "
    "branch, or rebases onto it when the repository sets `pull.rebase`. A remote given as a "
    "url has no tracking ref. Without `remote_url` the remote name and the branch are handed "
    "to git as given and `branch` may be omitted."
)


class _GitSyncRequest(RequestModel):
    path: str
    remote: str = "origin"
    branch: str | None = Field(default=None, description=BRANCH_DESCRIPTION)
    credential: GitCredential | None = None
    remote_url: str | None = Field(default=None, min_length=1, description=REMOTE_URL_DESCRIPTION)

    @model_validator(mode="after")
    def credential_needs_remote_url(self) -> Self:
        if self.credential is not None and self.remote_url is None:
            raise ValueError("remote_url is required when a credential is given")
        return self


class GitPushRequest(_GitSyncRequest):
    pass


class GitPullRequest(_GitSyncRequest):
    pass


class GitFileStatus(BaseModel):
    path: str
    index: str
    worktree: str


class GitStatusResponse(BaseModel):
    branch: str | None
    ahead: int = 0
    behind: int = 0
    files: list[GitFileStatus] = Field(default_factory=list)


class GitCommitResponse(BaseModel):
    sha: str


class GitOperationResponse(BaseModel):
    """Result of clone, add, push and pull; ``output`` is credential-scrubbed."""

    path: str
    output: str = ""

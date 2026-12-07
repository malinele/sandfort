"""Git toolbox facade used by the ``/git`` routes: clone, status, add, commit, push, pull.

Every operation runs ``git`` through the driver exec primitive as an argv list (never a
shell string). Repository paths are validated like fs toolbox paths and handed to git with
``-C`` (clone takes its target as the final argument). Each call guards the sandbox and
writes its audit row before the driver is touched (intent-then-act); audit details carry
the url or remote with any userinfo stripped and never a credential. A credentialed clone,
push, or pull's fetch runs inside ``ephemeral_askpass`` (the helper exists only around that
one exec, sandbox credential helpers are off, surfaced text is ``redact``-ed), and the pull
then merges or rebases with the helper gone (``toolbox.git_pull_run``, B97b). Credentialed
execs run under the ``env -u`` prefix and the command-line pins of ``toolbox.git_hardening``
(hooks, fsmonitor, proxy, TLS, alternate refs, signing, gpg programs, maintenance,
transports, a no-op editor, a null global and system config; a clone also skips templates),
and each sets ``PINNED_EXEC_ENV`` (Docker's default ``PATH``, empty ``LD_*`` names) so the
image cannot pick its programs, except the driver's timeout kill exec. Url-scoped repository
keys beat ``-c``, so a credentialed push or pull first lists the repository config and
refuses (422) keys that can redirect the credential or run a program
(``toolbox.git_config_guard``). It is bound to the caller's ``remote_url``: the remote must
name the same scheme, host and path, git receives that url and never recurses into
submodules, the branch is required, the refspecs are explicit, and a push then moves
``refs/remotes/<remote>/<branch>`` itself (``toolbox.git_refs``, B109).
"""

from collections.abc import Callable, Mapping, Sequence
from functools import partial
from typing import Any

from sandfort.clock import Clock
from sandfort.db.repositories.ports import UnitOfWorkPort
from sandfort.domain.events import ActorType
from sandfort.domain.sandbox import Sandbox, visible_stop_cause
from sandfort.drivers.base import ExecRequest, ExecResult, SandboxDriver
from sandfort.drivers.errors import DriverTimeout
from sandfort.errors import Unprocessable, no_container_conflict
from sandfort.toolbox.fs import Actor, AuditSink
from sandfort.toolbox.git_config_guard import config_list_argv, refuse_unsafe_config
from sandfort.toolbox.git_credentials import (
    PINNED_EXEC_ENV,
    Credential,
    ephemeral_askpass,
    remote_base,
    require_same_target,
    strip_userinfo,
    validate_credential,
)
from sandfort.toolbox.git_hardening import (
    EDITOR_ENV,
    HARDENING_OVERRIDES,
    ISOLATED_CONFIG_ENV,
    credential_overrides,
    egress_proxy_env,
    egress_proxy_secrets,
    isolated,
)

# isort: off
# Explicit re-exports (name as name) so strict typed importers of toolbox.git keep working.
from sandfort.toolbox.git_output import (
    COMMIT_LOCALE_ENV as COMMIT_LOCALE_ENV,
    GIT as GIT,
    GIT_MISSING as GIT_MISSING,
    GIT_MISSING_MESSAGE as GIT_MISSING_MESSAGE,
    IDENTITY_MARKERS as IDENTITY_MARKERS,
    MISSING_IDENTITY_MESSAGE as MISSING_IDENTITY_MESSAGE,
    FileStatus as FileStatus,
    GitOutput as GitOutput,
    RepoStatus as RepoStatus,
    _check_files as _check_files,
    _check_text as _check_text,
    _failure as _failure,
    _missing_identity_field as _missing_identity_field,
    _text as _text,
    clone_argv as clone_argv,
    commit_argv as commit_argv,
    is_git_missing as is_git_missing,
    is_missing_identity as is_missing_identity,
    parse_status as parse_status,
)

# isort: on
from sandfort.toolbox.git_pull_run import merge_fetched, pull_entries
from sandfort.toolbox.git_refs import SyncTarget, check_arg, sweep_remote_refs
from sandfort.toolbox.guards import load_started_sandbox
from sandfort.toolbox.paths import normalize_path

LOCAL_TIMEOUT_S = 60.0
REMOTE_TIMEOUT_S = 600.0
OUTPUT_BYTES = 1024 * 1024
__all__ = [
    "HARDENING_OVERRIDES",
    "ISOLATED_CONFIG_ENV",
    "FileStatus",
    "GitOutput",
    "GitToolbox",
    "RepoStatus",
    "credential_overrides",
]
# Remote operations never wait on a terminal prompt: without a credential they fail fast.
REMOTE_ENV: Mapping[str, str] = {"GIT_TERMINAL_PROMPT": "0"}
_LISTING_ENV: Mapping[str, str] = {**REMOTE_ENV, **ISOLATED_CONFIG_ENV, **PINNED_EXEC_ENV}
_CREDENTIALED_ENV: Mapping[str, str] = {**_LISTING_ENV, **EDITOR_ENV}


class GitToolbox:
    def __init__(self, driver: SandboxDriver, recorder: AuditSink, clock: Clock) -> None:
        self._driver = driver
        self._recorder = recorder
        self._clock = clock

    # -- plumbing ----------------------------------------------------------------------

    async def _begin(
        self,
        uow: UnitOfWorkPort,
        actor: Actor,
        sandbox_id: str,
        action: str,
        details: Mapping[str, Any],
    ) -> Sandbox:
        """Guard the sandbox, then audit the call before the driver is touched."""
        async with uow:
            sandbox = await load_started_sandbox(uow, actor.org_id, sandbox_id, self._clock)
            await self._recorder.record(
                uow,
                org_id=actor.org_id,
                actor_type=ActorType.API_KEY,
                actor_id=actor.key_id,
                action=action,
                target_type="sandbox",
                target_id=sandbox_id,
                details=details,
            )
            await uow.commit()
            return sandbox

    @staticmethod
    def _ref(sandbox: Sandbox) -> str:
        if sandbox.driver_ref is None:
            raise no_container_conflict(sandbox.state.value, visible_stop_cause(sandbox))
        return sandbox.driver_ref

    async def _run(
        self,
        sandbox: Sandbox,
        argv: Sequence[str],
        *,
        action: str,
        timeout_s: float = LOCAL_TIMEOUT_S,
        env: Mapping[str, str] | None = None,
        hidden: Sequence[str] = (),
    ) -> ExecResult:
        result = await self._exec(sandbox, argv, action=action, timeout_s=timeout_s, env=env)
        if result.exit_code != 0:
            raise _failure(action, result, hidden)
        return result

    async def _exec(
        self,
        sandbox: Sandbox,
        argv: Sequence[str],
        *,
        action: str,
        timeout_s: float = LOCAL_TIMEOUT_S,
        env: Mapping[str, str] | None = None,
    ) -> ExecResult:
        """Run git once; a timeout raises, any exit code is returned to the caller."""
        request = ExecRequest(
            argv=list(argv), env=dict(env or {}), timeout_s=timeout_s, max_output_bytes=OUTPUT_BYTES
        )
        result = await self._driver.exec(self._ref(sandbox), request)
        if result.timed_out:
            raise DriverTimeout(f"git {action} timed out", ref=sandbox.driver_ref)
        return result

    async def _remote(
        self,
        sandbox: Sandbox,
        argv_for: Callable[[Sequence[str]], list[str]],
        *,
        action: str,
        credential: Credential | None,
        url: str,
    ) -> str:
        """A network exec (``argv_for`` gets the ``-c`` overrides), in a helper for ``url``."""
        if credential is None:
            result = await self._run(
                sandbox, argv_for(()), action=action, timeout_s=REMOTE_TIMEOUT_S, env=REMOTE_ENV
            )
            return _text(result)
        proxy_env = egress_proxy_env(sandbox)
        overrides = credential_overrides(url, credential.username, via_egress_proxy=bool(proxy_env))
        async with ephemeral_askpass(self._driver, self._ref(sandbox), credential, url) as askpass:
            hidden = (credential.token, askpass.path, *egress_proxy_secrets(proxy_env))
            result = await self._run(
                sandbox,
                isolated(argv_for(overrides)),
                action=action,
                timeout_s=REMOTE_TIMEOUT_S,
                env={**_CREDENTIALED_ENV, **proxy_env, **askpass.env},
                hidden=hidden,
            )
            return _text(result, hidden)

    async def _remote_url(self, sandbox: Sandbox, repo: str, remote: str, action: str) -> str:
        """``remote`` itself or its configured url (sandbox-controlled: only compared)."""
        if ":" in remote:  # ref names cannot contain ':', so this is a url
            return remote
        push = ["--push"] if action == "push" else []
        argv = isolated([GIT, "-C", repo, *HARDENING_OVERRIDES, "remote", "get-url", *push, remote])
        result = await self._run(sandbox, argv, action="remote-url", env=_LISTING_ENV)
        return result.stdout.decode(errors="replace").strip()

    # -- operations ----------------------------------------------------------------------

    async def clone(
        self,
        uow: UnitOfWorkPort,
        actor: Actor,
        sandbox_id: str,
        url: str,
        path: str,
        *,
        branch: str | None = None,
        depth: int | None = None,
        credential: Credential | None = None,
    ) -> GitOutput:
        target = normalize_path(path)
        check_arg(url, "url")
        check_arg(branch, "branch")
        if depth is not None and depth < 1:
            raise Unprocessable("depth must be at least 1")
        if credential is not None:
            validate_credential(credential)
            remote_base(url)  # fail before anything runs when the url is not http(s)
        details = {
            "url": strip_userinfo(url),
            "path": target,
            "branch": branch,
            "depth": depth,
            "authenticated": credential is not None,
        }
        sandbox = await self._begin(uow, actor, sandbox_id, "toolbox.git.clone", details)

        def argv_for(overrides: Sequence[str]) -> list[str]:
            return clone_argv(url, target, branch=branch, depth=depth, overrides=overrides)

        output = await self._remote(
            sandbox, argv_for, action="clone", credential=credential, url=url
        )
        return GitOutput(target, output)

    async def status(
        self, uow: UnitOfWorkPort, actor: Actor, sandbox_id: str, path: str
    ) -> RepoStatus:
        repo = normalize_path(path)
        sandbox = await self._begin(uow, actor, sandbox_id, "toolbox.git.status", {"path": repo})
        argv = [GIT, "-C", repo, "status", "--porcelain=v1", "--branch", "-z"]
        result = await self._run(sandbox, argv, action="status")
        return parse_status(result.stdout)

    async def add(
        self, uow: UnitOfWorkPort, actor: Actor, sandbox_id: str, path: str, files: Sequence[str]
    ) -> GitOutput:
        repo = normalize_path(path)
        names = _check_files(files)
        details = {"path": repo, "files": names}
        sandbox = await self._begin(uow, actor, sandbox_id, "toolbox.git.add", details)
        result = await self._run(sandbox, [GIT, "-C", repo, "add", "--", *names], action="add")
        return GitOutput(repo, _text(result))

    async def commit(
        self,
        uow: UnitOfWorkPort,
        actor: Actor,
        sandbox_id: str,
        path: str,
        message: str,
        *,
        author_name: str | None = None,
        author_email: str | None = None,
    ) -> str:
        """Commit the index and return the new ``HEAD`` sha."""
        repo = normalize_path(path)
        if not message or "\x00" in message:
            raise Unprocessable("message must be non-empty and free of NUL bytes")
        _check_text(author_name, "author_name")
        _check_text(author_email, "author_email")
        details = {
            "path": repo,
            "message_bytes": len(message.encode()),
            "author_configured": author_name is not None or author_email is not None,
        }
        sandbox = await self._begin(uow, actor, sandbox_id, "toolbox.git.commit", details)
        argv = commit_argv(repo, message, author_name=author_name, author_email=author_email)
        result = await self._exec(sandbox, argv, action="commit", env=COMMIT_LOCALE_ENV)
        if result.exit_code != 0:
            if is_missing_identity(result):
                field = _missing_identity_field(author_name, author_email)
                raise Unprocessable(MISSING_IDENTITY_MESSAGE, details={"field": field})
            raise _failure("commit", result, ())
        head = await self._run(sandbox, [GIT, "-C", repo, "rev-parse", "HEAD"], action="rev-parse")
        return head.stdout.decode(errors="replace").strip()

    async def push(
        self,
        uow: UnitOfWorkPort,
        actor: Actor,
        sandbox_id: str,
        path: str,
        *,
        remote: str = "origin",
        branch: str | None = None,
        credential: Credential | None = None,
        remote_url: str | None = None,
    ) -> GitOutput:
        target = SyncTarget(remote, branch, credential, remote_url)
        return await self._sync("push", uow, actor, sandbox_id, path, target)

    async def pull(
        self,
        uow: UnitOfWorkPort,
        actor: Actor,
        sandbox_id: str,
        path: str,
        *,
        remote: str = "origin",
        branch: str | None = None,
        credential: Credential | None = None,
        remote_url: str | None = None,
    ) -> GitOutput:
        target = SyncTarget(remote, branch, credential, remote_url)
        return await self._sync("pull", uow, actor, sandbox_id, path, target)

    async def _sync(
        self,
        action: str,
        uow: UnitOfWorkPort,
        actor: Actor,
        sandbox_id: str,
        path: str,
        target: SyncTarget,
    ) -> GitOutput:
        """``push`` or ``pull`` of ``remote`` (and ``branch`` when given).

        With ``remote_url`` the repository's remote must name the same scheme, host and
        path (422 otherwise) and git is handed the caller's url, so sandbox config cannot
        redirect where the credential goes. A credential requires ``remote_url``.
        """
        repo = normalize_path(path)
        bound = target.validated()
        details: dict[str, Any] = {
            "path": repo,
            "remote": strip_userinfo(target.remote),
            "branch": target.branch,
            "authenticated": target.credential is not None,
        }
        if bound is not None:
            details["remote_url"] = bound
        sandbox = await self._begin(uow, actor, sandbox_id, f"toolbox.git.{action}", details)
        if bound is not None:
            resolved = await self._remote_url(sandbox, repo, target.remote, action)
            require_same_target(resolved, bound)
        entries = None  # a credentialed pull's config, for the merge after the fetch (B97b)
        if target.credential is not None:  # url-scoped repo keys beat ``-c`` (B69)
            listed = await self._run(
                sandbox, config_list_argv(GIT, repo), action="config-check", env=_LISTING_ENV
            )
            refuse_unsafe_config(listed.stdout, truncated=listed.truncated)
            entries = pull_entries(listed.stdout) if action == "pull" else None  # 422 here
            sweep = partial(self._run, sandbox, env=_LISTING_ENV)  # other remotes' refs (B132)
            await sweep_remote_refs(sweep, repo, target, listed.stdout)

        def argv_for(overrides: Sequence[str]) -> list[str]:
            where = target.remote if bound is None else bound
            # A submodule's own config is never listed, so a credentialed call never recurses.
            flags = ["--no-recurse-submodules"] if target.credential is not None else []
            verb = action if entries is None else "fetch"  # the merge runs without the helper
            return [GIT, "-C", repo, *overrides, verb, *flags, where, *target.refspecs(action)]

        dropped = target.tracking_delete_argv(action, repo)  # no update via a symref (B120, B109)
        if dropped is not None:
            await self._run(sandbox, dropped, action="update-ref", env=_LISTING_ENV)
        output = await self._remote(
            sandbox, argv_for, action=action, credential=target.credential, url=bound or ""
        )
        if entries is not None and target.credential is not None:  # the helper is gone now
            run = partial(self._exec, sandbox, action=action, env=_CREDENTIALED_ENV)
            output += await merge_fetched(run, sandbox, repo, entries, target.credential.token)
        tracking = target.tracking_update_argv(action, repo)  # git left refs/remotes/* alone
        if tracking is not None:  # runs after the helper is removed
            await self._run(sandbox, tracking, action="update-ref", env=_LISTING_ENV)
        return GitOutput(repo, output)

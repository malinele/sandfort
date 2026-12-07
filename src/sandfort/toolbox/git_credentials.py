"""Ephemeral git credentials: one askpass helper per operation, always removed.

The helper is a tiny ``sh`` script answering git's username and password prompts. It is
written by an exec whose argv carries only the script path (the script, and so the token,
travels on stdin) to a per-operation unique path under the private ``ASKPASS_DIR``
(directory and script are mode 700, owned by the exec user). Git finds it through
``GIT_ASKPASS`` set on that one git exec only, and the script is removed in a ``finally``
step whether the operation succeeded or not. The token never reaches an argv, an
environment, an audit row or an error message: ``redact`` scrubs it (and the helper path)
from any text the git service surfaces. Credential objects live for one call only.
Every exec here runs with ``PINNED_EXEC_ENV`` (Docker's default ``PATH``, empty ``LD_*``
loader names), so the ``sh`` and ``cat`` that receive the script on stdin, and ``mkdir`` and
``rm``, come from the system directories and not from a ``PATH`` the sandbox set (B117).

The script answers only git's exact password prompt for the expected host and path (every
credentialed exec pins ``credential.useHttpPath=true``, so git puts the repository path in
the prompt, B98), with the caller's username or with none (for a clone, also with the
username written in the clone url). Each prompt is baked in as a fully quoted literal, with
no wildcard. Every other prompt, including username prompts, prompts for other hosts or
paths and prompts with extra text, prints nothing and exits non-zero. The username travels
as ``credential.username`` config instead (see ``toolbox.git``). For push and pull the
expected host comes from the caller's ``remote_url``, never from the repository config inside
the sandbox, and that config must name the same scheme, host and path
(``require_same_target``).

Residual risk, stated plainly: any process inside the sandbox can still read the token
file during the operation window, because the script (and so the token) lives in the
sandbox filesystem. Tokens must therefore be short-lived and narrowly scoped. This stays
the documented limitation until the token moves out of the container.

The helper is also part of the container root filesystem, so a snapshot committed while it
exists (an operation in flight, or a removal that failed) holds the token. Nothing here
prevents that, because the snapshot job can run in another process than the git call. See
docs/security.md, "Git credentials".
"""

import asyncio
import logging
import re
import secrets
from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import quote, unquote, urlsplit, urlunsplit

from sandfort.drivers.base import ExecRequest, ExecResult, SandboxDriver
from sandfort.drivers.errors import DriverError
from sandfort.errors import Unprocessable

logger = logging.getLogger(__name__)

ASKPASS_DIR = "/tmp/.sandfort-git"
ASKPASS_PREFIX = "askpass-"
ASKPASS_ENV = "GIT_ASKPASS"
HELPER_TIMEOUT_S = 30.0
HELPER_OUTPUT_BYTES = 64 * 1024
REDACTED = "[redacted]"
# Fixed script: stores stdin at "$1" with no group/other bits. Only the path is an argument.
WRITE_SCRIPT = 'umask 077 && cat > "$1" && chmod 700 "$1"'
WRITE_ARGV0 = "sandfort-askpass"
# Docker's default PATH. Every exec of a credentialed call (helper install and removal, remote
# lookup, config listing, git) sets it and empties the loader names in its exec env, so a
# PATH or LD_* name from the image ENV or the create env cannot pick or load the programs it
# runs, the driver's ``sh`` wrapper included (B117).
SYSTEM_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
PINNED_EXEC_ENV: Mapping[str, str] = {
    "PATH": SYSTEM_PATH,
    "LD_PRELOAD": "",
    "LD_LIBRARY_PATH": "",
    "LD_AUDIT": "",
}

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
# curl skips two or three slashes after ``scheme:`` (``https:///tok@host`` carries the user), and
# ``git_url_policy`` skips any run. The pattern takes any run of two or more slashes and, for
# http(s) only, a single slash (``host:/path@v1`` stays a path): a wider reach than git reads, on
# purpose, because it only over-redacts. The slash run is kept as written and only the userinfo
# is dropped (B133). The scheme matches in any case, and a leading blank is kept as written: the
# url fields refuse control characters only, so `` https://tok@host`` reached the audit row.
# ``strip_userinfo`` ends the userinfo at the first ``/``, ``?`` or ``#``, where git, curl and
# ``git_url_policy`` end the authority: ``https://h?@evil/r`` names ``h``, and the url git is
# given must name it too (round 116 review of B87). ``redact`` keeps the wider reach.
_SCHEME_START = r"(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*:/{2,}|(?i:https?):/)"
_SCHEME_USERINFO = re.compile(rf"^(?P<lead>\s*){_SCHEME_START}[^/?#]*@")
_SCP_USERINFO = re.compile(r"^[^/:]*@(?=[^/]*:)")
_TEXT_USERINFO = re.compile(rf"{_SCHEME_START}[^/\s'\"]*@")


class Credential(Protocol):
    """What a git operation needs from the request credential (``GitCredential``)."""

    @property
    def username(self) -> str: ...

    @property
    def token(self) -> str: ...


@dataclass(frozen=True, slots=True)
class Askpass:
    """A materialized helper; ``env`` is set on the single git exec that uses it."""

    path: str

    @property
    def env(self) -> dict[str, str]:
        return {ASKPASS_ENV: self.path}


def validate_credential(credential: Credential) -> None:
    """Reject values the helper cannot answer verbatim; the values are never echoed."""
    if not credential.username or not credential.token:
        raise Unprocessable("credential username and token must be non-empty")
    if _CONTROL.search(credential.username) or _CONTROL.search(credential.token):
        raise Unprocessable("credential username and token must not contain control characters")


def _shell_quote(value: str) -> str:
    return "'" + value.replace("'", "'\\''") + "'"


def _target(url: str) -> tuple[str, str]:
    """``(scheme, host[:port])`` of an http(s) remote url, userinfo dropped."""
    try:
        parts = urlsplit(url)
    except ValueError:
        parts = urlsplit("")
    host = parts.netloc.rpartition("@")[2]
    if parts.scheme not in ("http", "https") or not host or _CONTROL.search(host):
        raise Unprocessable("a credentialed git operation needs an http(s) remote url")
    return parts.scheme, host


def remote_base(url: str) -> str:
    """``scheme://host[:port]/`` of ``url``: the prefix the credential may be used for."""
    scheme, host = _target(url)
    return f"{scheme}://{host}/"


def require_same_target(resolved: str, expected: str) -> None:
    """Refuse unless ``resolved`` (read from the sandbox) names the caller's url.

    ``expected`` is the caller's ``remote_url``; ``resolved`` is what the repository config
    inside the sandbox says the remote is, which sandbox code controls. Scheme and
    ``host[:port]`` compare case-insensitively, the path compares exactly (no ``.git`` or
    trailing-slash normalization) and userinfo is ignored. The resolved value is never
    echoed.
    """
    scheme, host = _target(expected)
    try:
        found_scheme, found_host = _target(resolved)
        found_path = urlsplit(resolved).path
    except (Unprocessable, ValueError):
        found_scheme = found_host = found_path = ""
    found = (found_scheme, found_host.lower(), found_path)
    if found != (scheme, host.lower(), urlsplit(expected).path):
        raise Unprocessable(
            "the repository's remote url does not match remote_url "
            "(scheme, host and path must be equal)",
            details={"field": "remote_url"},
        )


_DEFAULT_PORTS = {"http": ":80", "https": ":443"}


def _repo_key(url: str) -> tuple[str, str, str] | None:
    """A loose key for "the same repository": ``None`` for a url that is not http(s)."""
    try:
        scheme, host = _target(url)
        path = urlsplit(url).path
    except (Unprocessable, ValueError):
        return None
    host = host.lower().removesuffix(_DEFAULT_PORTS[scheme])
    path = unquote(path).rstrip("/").removesuffix(".git").rstrip("/").lower()
    return scheme, host, path


def same_target(found: str, expected: str) -> bool:
    """True when ``found`` (sandbox config) may name the repository of ``expected``.

    A superset of what ``require_same_target`` accepts, on purpose: it picks the remotes whose
    tracking refs are deleted before a credentialed push or pull (B132), and deleting one too
    many only costs a refetch. Scheme and host compare without case and without the default
    port; userinfo, query and fragment are ignored; the path compares percent-decoded, without
    case, without trailing slashes and without one ``.git`` suffix.
    """
    key = _repo_key(found)
    return key is not None and key == _repo_key(expected)


def _prompt_path(url: str) -> str:
    """The part after the host that git prints in a prompt with ``credential.useHttpPath=true``.

    Git decodes percent escapes, drops leading and trailing slashes and keeps a query and a
    fragment as written (checked on git 2.39), so ``/acme/r%20x.git/`` shows ``acme/r x.git``.
    """
    parts = urlsplit(url)
    rest = urlunsplit(("", "", parts.path, parts.query, parts.fragment))
    return unquote(rest).strip("/")


def _lfs_paths(url: str) -> tuple[str, ...]:
    """Prompt paths of the Git LFS API endpoint of the bound repository.

    git-lfs derives it as ``<remote>/info/lfs``, or ``<remote>.git/info/lfs`` when the remote
    has no ``.git`` suffix, and asks for its credential with that path in the prompt. A url
    with a query or a fragment gets none: git-lfs builds its endpoint differently there.
    """
    parts = urlsplit(url)
    base = unquote(parts.path).strip("/")
    if parts.query or parts.fragment or not base:
        return ()
    if base.endswith(".git"):
        return (f"{base}/info/lfs",)
    return (f"{base}/info/lfs", f"{base}.git/info/lfs")


def _prompt(scheme: str, host: str, username: str | None, path: str) -> str:
    """Git's password prompt for ``scheme://[username@]host[/path]``, byte for byte."""
    user = "" if username is None else f"{username}@"
    return f"Password for '{scheme}://{user}{host}{'/' + path if path else ''}': "


def _url_username(url: str) -> tuple[str, ...]:
    """The percent-decoded username written in ``url``, if any (git prompts with it)."""
    try:
        netloc = urlsplit(url).netloc
    except ValueError:
        return ()
    if "@" not in netloc:
        return ()
    name = unquote(netloc.rpartition("@")[0].partition(":")[0])
    return (name,) if name and not _CONTROL.search(name) else ()


def render_askpass(credential: Credential, url: str) -> bytes:
    """The helper script: git calls it with the prompt text as ``$1``.

    Only the exact prompts ``Password for '<scheme>://<host>/<path>': `` and the same with the
    credential's username (or the username written in ``url``) are answered, for the bound path
    and for the same repository's Git LFS endpoint (``<path>/info/lfs``). The path is there
    because every credentialed exec pins ``credential.useHttpPath=true`` (B98), so a promisor
    remote or any other url at another path of the same host gets no answer. Every
    case pattern is fully quoted, so ``sh`` matches it literally.
    """
    scheme, host = _target(url)
    path = _prompt_path(url)
    names = dict.fromkeys((credential.username, *_url_username(url)))
    paths = (path, *_lfs_paths(url))
    prompts = [_prompt(scheme, host, name, one) for one in paths for name in (None, *names)]
    patterns = "|".join(_shell_quote(prompt) for prompt in prompts)
    lines = [
        "#!/bin/sh",
        'case "$1" in',
        f"  {patterns}) printf '%s\\n' {_shell_quote(credential.token)} ;;",
        "  *) exit 1 ;;",
        "esac",
    ]
    return ("\n".join(lines) + "\n").encode()


def new_askpass_path() -> str:
    return f"{ASKPASS_DIR}/{ASKPASS_PREFIX}{secrets.token_hex(16)}"


def strip_userinfo(url: str) -> str:
    """``url`` without a ``user[:password]@`` part (scheme URLs and scp-like ``user@host:``)."""
    stripped = _SCHEME_USERINFO.sub(r"\g<lead>\g<scheme>", url, count=1)
    if stripped != url or "://" in url:
        return stripped
    return _SCP_USERINFO.sub("", url, count=1)


def redact(text: str, *hidden: str | None, truncated: bool = False) -> str:
    """Scrub every ``hidden`` value (raw and URL-encoded) and any URL userinfo from ``text``.

    ``truncated`` says the text was cut by an output cap; its tail is then dropped too,
    because the cut may have split a secret whose prefix would otherwise survive.
    """
    values = {value for value in hidden if value}
    variants = values | {quote(value, safe="") for value in values}
    scrubbed = text
    for value in sorted(variants, key=len, reverse=True):
        scrubbed = scrubbed.replace(value, REDACTED)
    if truncated and values:
        scrubbed = scrubbed[: max(0, len(scrubbed) - max(len(value) for value in variants))]
    return _TEXT_USERINFO.sub(r"\g<scheme>", scrubbed)


async def _exec(
    driver: SandboxDriver, ref: str, argv: Sequence[str], stdin: bytes | None = None
) -> ExecResult:
    request = ExecRequest(
        argv=list(argv),
        env=dict(PINNED_EXEC_ENV),
        stdin=stdin,
        timeout_s=HELPER_TIMEOUT_S,
        max_output_bytes=HELPER_OUTPUT_BYTES,
    )
    return await driver.exec(ref, request)


async def _install(driver: SandboxDriver, ref: str, path: str, script: bytes) -> None:
    prepared = await _exec(driver, ref, ["mkdir", "-p", "-m", "700", ASKPASS_DIR])
    if prepared.exit_code != 0 or prepared.timed_out:
        raise DriverError("could not prepare the git credential directory", ref=ref)
    written = await _exec(driver, ref, ["sh", "-c", WRITE_SCRIPT, WRITE_ARGV0, path], script)
    if written.exit_code != 0 or written.timed_out:
        raise DriverError("could not install the git credential helper", ref=ref)


async def _remove(driver: SandboxDriver, ref: str, path: str) -> None:
    removed = await _exec(driver, ref, ["rm", "-f", path])
    if removed.exit_code != 0 or removed.timed_out:
        raise DriverError("could not remove the git credential helper", ref=ref)


async def _cleanup(driver: SandboxDriver, ref: str, path: str, *, strict: bool) -> None:
    """Remove the helper; shielded so a cancelled request still finishes the removal."""
    try:
        await asyncio.shield(_remove(driver, ref, path))
    except DriverError:
        if strict:
            raise
        # The operation's own error is already propagating and stays the one reported.
        logger.warning("git credential helper cleanup failed in sandbox instance %s", ref)


@asynccontextmanager
async def ephemeral_askpass(
    driver: SandboxDriver, ref: str, credential: Credential, url: str
) -> AsyncIterator[Askpass]:
    """Materialize the helper for one git exec on ``url`` and always remove it afterwards.

    A cleanup failure after a successful operation raises ``DriverError`` (a helper may
    be left behind); after a failed operation it is logged and the original error wins.
    """
    validate_credential(credential)
    askpass = Askpass(new_askpass_path())
    script = render_askpass(credential, url)
    succeeded = False
    try:
        await _install(driver, ref, askpass.path, script)
        yield askpass
        succeeded = True
    finally:
        await _cleanup(driver, ref, askpass.path, strict=succeeded)

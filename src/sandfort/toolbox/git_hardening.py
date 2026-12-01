"""Command-line pins and env isolation for the git execs that hold a credential (B69).

Sandbox code writes the repository config, the template dir, files on ``PATH`` and, through
the image or the create request, the container env. Every git exec on a credentialed path
therefore runs as ``env -u <name>... git -c <pin>... <subcommand>``:

- ``ISOLATING_ENV_PREFIX`` unsets env names that would hide config from the listing
  (``GIT_CONFIG``), add config that is never listed (``GIT_CONFIG_COUNT``,
  ``GIT_CONFIG_PARAMETERS``), replace git's own helpers (``GIT_EXEC_PATH``), seed a new
  repository (``GIT_TEMPLATE_DIR``), override a pin (``GIT_ALLOW_PROTOCOL``,
  ``GIT_SSL_NO_VERIFY``, ``GIT_TRACE_REDACT``) or change which repository git works on and
  so which ``config`` it reads (``GIT_DIR``, ``GIT_WORK_TREE``, ``GIT_COMMON_DIR``,
  ``GIT_OBJECT_DIRECTORY``, ``GIT_ALTERNATE_OBJECT_DIRECTORIES``, ``GIT_INDEX_FILE``,
  ``GIT_NAMESPACE``, ``GIT_CEILING_DIRECTORIES``, ``GIT_DISCOVERY_ACROSS_FILESYSTEM``) or
  make glibc load code or files from a place the sandbox picks (``GCONV_PATH``, ``LOCPATH``,
  ``NLSPATH``, ``LD_DEBUG_OUTPUT``, ``LD_BIND_NOW``, B121). The service sets none of these
  on a credentialed exec: it names the repository with ``-C``.
  ``env`` is coreutils or busybox ``env``.
- ``HARDENING_OVERRIDES`` are ``-c`` pins, which beat repository config for plain keys: no
  credential helper, hooks under ``/dev/null`` (a path a root sandbox cannot create, unlike
  ``/nonexistent/...``), no fsmonitor, TLS verification on, no proxy at all (an empty
  ``http.proxy`` also makes git ignore ``https_proxy``), except on an allowlisted sandbox,
  where ``egress_proxy_env`` gives the exec the proxy variables the server stored and the
  pin is left out, so the call goes through the sandbox's own egress proxy (B99), no
  ``core.alternateRefsCommand``, no signing and no signature checks, every gpg program set
  to ``/dev/null`` (so a ``gpg`` planted on ``PATH`` never runs, also when a signed tag is
  merged), no automatic gc or maintenance and ``transfer.bundleURI=false``, which stops git
  from following a bundle uri the server advertises. It does not stop ``fetch.bundleURI``
  from the repository config (checked on git 2.54), which the config guard refuses.
  ``push.followTags=false`` and an empty ``push.pushOption`` (empty clears the list, checked
  on git 2.39) keep repository config from adding a tag or a push option to a credentialed
  push (B119).
- ``EDITOR_ENV`` sets ``GIT_EDITOR`` and ``GIT_SEQUENCE_EDITOR`` to ``:``, git's no-op
  editor, which beats ``core.editor``, ``sequence.editor`` and the container env, so an
  interactive rebase pull runs no planted editor.
- ``PINNED_EXEC_ENV`` (``toolbox.git_credentials``) sets Docker's default ``PATH`` and empty
  ``LD_PRELOAD``, ``LD_LIBRARY_PATH`` and ``LD_AUDIT`` in the exec env of every credentialed
  exec, so the driver's ``sh`` wrapper, ``env`` and ``git`` come from the system directories
  and load no injected code (B117). These names are set, not cleared: ``env`` itself is
  found through ``PATH`` (and the loader reads them before ``env`` runs).
- ``credential_overrides`` adds the target pins: ``credential.username``,
  ``credential.useHttpPath=true`` (git then shows the repository path in the askpass prompt
  and the helper answers only the prompt for the bound path, so a partial clone's promisor
  remote at another path of the host gets no token, B98), an identity ``insteadOf`` for the
  target's prefix and ``protocol_pins``.

Url-scoped repository keys beat ``-c``, so ``toolbox.git_config_guard`` refuses those
before a credentialed push or pull. ``filter.*`` drivers are neither pinned nor refused
(Git LFS sets them), see ``docs/security.md``.
"""

from collections.abc import Mapping, Sequence
from urllib.parse import unquote, urlsplit

from sandfort.domain.sandbox import Sandbox
from sandfort.toolbox.git_credentials import remote_base

NO_CREDENTIAL_HELPER = ("-c", "credential.helper=")
# No file can exist under /dev/null, and a root sandbox cannot turn it into a directory.
NO_HOOKS_PATH = "/dev/null"
NO_PROGRAM = "/dev/null"
_PROXY_PIN = "http.proxy="
_PINS = (
    f"core.hooksPath={NO_HOOKS_PATH}",
    "core.fsmonitor=false",
    "http.sslVerify=true",
    _PROXY_PIN,
    "core.alternateRefsCommand=",
    "commit.gpgSign=false",
    "tag.gpgSign=false",
    "push.gpgSign=false",
    "push.followTags=false",
    "push.pushOption=",
    "merge.verifySignatures=false",
    f"gpg.program={NO_PROGRAM}",
    f"gpg.openpgp.program={NO_PROGRAM}",
    f"gpg.x509.program={NO_PROGRAM}",
    f"gpg.ssh.program={NO_PROGRAM}",
    "gc.auto=0",
    "maintenance.auto=false",
    "transfer.bundleURI=false",
)
# Config overrides for every credentialed exec (before the target-specific ones below).
HARDENING_OVERRIDES: tuple[str, ...] = (
    *NO_CREDENTIAL_HELPER,
    *(arg for pin in _PINS for arg in ("-c", pin)),
)
# The same pins without the empty proxy: for a sandbox whose only way out is its egress proxy.
EGRESS_HARDENING_OVERRIDES: tuple[str, ...] = (
    *NO_CREDENTIAL_HELPER,
    *(arg for pin in _PINS if pin != _PROXY_PIN for arg in ("-c", pin)),
)
# Mirrors ``sandfort.egress.env.PROXY_VARIABLES`` and ``NO_PROXY_VARIABLES`` (a test keeps the
# two equal), not imported so that toolbox stays off the egress package.
PROXY_ENV_NAMES = ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "no_proxy", "NO_PROXY")
# Sandbox-written global config and the system config must not inject settings.
ISOLATED_CONFIG_ENV: Mapping[str, str] = {
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_NOSYSTEM": "1",
}
# ``:`` is git's no-op editor; the env names beat core.editor and sequence.editor.
EDITOR_ENV: Mapping[str, str] = {"GIT_EDITOR": ":", "GIT_SEQUENCE_EDITOR": ":"}
CLEARED_ENV = (
    "GIT_CONFIG",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_ALLOW_PROTOCOL",
    "GIT_SSL_NO_VERIFY",
    "GIT_TRACE_REDACT",
    # Repo-locating names: git reads ``<common dir>/config`` and walks the object stores of
    # whatever these point at, so a sandbox-picked repository would supply its config.
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_INDEX_FILE",
    "GIT_NAMESPACE",
    "GIT_CEILING_DIRECTORIES",
    "GIT_DISCOVERY_ACROSS_FILESYSTEM",
    # glibc names that load code or files (B121): ``GCONV_PATH`` loads the gconv modules of a
    # directory the sandbox picks, git reaches iconv for ``i18n.commitEncoding`` and the like.
    "GCONV_PATH",
    "LOCPATH",
    "NLSPATH",
    "LD_DEBUG_OUTPUT",
    "LD_BIND_NOW",
)
ISOLATING_ENV_PREFIX: tuple[str, ...] = (
    "env",
    *(arg for name in CLEARED_ENV for arg in ("-u", name)),
)
_DENIED_TRANSPORTS = ("ext", "file", "ssh", "git")


def isolated(argv: Sequence[str]) -> list[str]:
    """``argv`` run under ``env -u`` for every name in ``CLEARED_ENV``."""
    return [*ISOLATING_ENV_PREFIX, *argv]


def protocol_pins(url: str) -> list[str]:
    """``-c`` options that allow only the http(s) transport of ``url``."""
    pins = ["-c", "protocol.allow=never", "-c", "protocol.https.allow=always"]
    if urlsplit(url).scheme == "http":
        pins += ["-c", "protocol.http.allow=always"]
    for transport in _DENIED_TRANSPORTS:
        pins += ["-c", f"protocol.{transport}.allow=never"]
    return pins


def egress_proxy_env(sandbox: Sandbox) -> dict[str, str]:
    """The proxy variables the server stored for an allowlisted sandbox, else ``{}``.

    The rule mirrors ``services.egress_provision.needs_egress_stack`` (toolbox may not import
    services): an ``egress_allowlist`` that is set and a sandbox that is not ``block_all``.
    The values are minted by the server at create or reset, never taken from the request, and
    an empty ``https_proxy`` counts as none.
    """
    if sandbox.egress_allowlist is None or sandbox.network.block_all:
        return {}
    if not sandbox.env.get("https_proxy"):
        return {}
    return {name: sandbox.env[name] for name in PROXY_ENV_NAMES if name in sandbox.env}


def egress_proxy_secrets(proxy_env: Mapping[str, str]) -> tuple[str, ...]:
    """The values to redact for ``proxy_env``: the proxy url and its decoded password."""
    url = proxy_env.get("https_proxy")
    if not url:
        return ()
    password = urlsplit(url).password
    return (url, unquote(password)) if password else (url,)


def credential_overrides(url: str, username: str, *, via_egress_proxy: bool = False) -> list[str]:
    """Config overrides for a credentialed exec against ``url``.

    ``via_egress_proxy`` leaves the empty ``http.proxy`` pin out, so the exec env's proxy
    variables apply (see ``egress_proxy_env``).

    The username is config (not an askpass answer); the target's own url prefix is pinned
    with an identity ``insteadOf`` rule so a shorter rewrite of its scheme cannot win, and
    only the target's http(s) transport is allowed.
    """
    base = remote_base(url)
    return [
        *(EGRESS_HARDENING_OVERRIDES if via_egress_proxy else HARDENING_OVERRIDES),
        "-c",
        f"credential.username={username}",
        "-c",
        "credential.useHttpPath=true",
        "-c",
        f"url.{base}.insteadOf={base}",
        *protocol_pins(url),
    ]

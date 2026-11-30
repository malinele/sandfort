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
  ``GIT_NAMESPACE``, ``GIT_CEILING_DIRECTORIES``, ``GIT_DISCOVERY_ACROSS_FILESYSTEM``). The
  service sets none of these on a credentialed exec: it names the repository with ``-C``.
  ``env`` is coreutils or busybox ``env``.
- ``HARDENING_OVERRIDES`` are ``-c`` pins, which beat repository config for plain keys: no
  credential helper, hooks under ``/dev/null`` (a path a root sandbox cannot create, unlike
  ``/nonexistent/...``), no fsmonitor, TLS verification on, no proxy at all (an empty
  ``http.proxy`` also makes git ignore ``https_proxy``, so on an allowlist sandbox a
  credentialed call goes direct instead of through the egress proxy), no
  ``core.alternateRefsCommand``, no signing and no signature checks, every gpg program set
  to ``/dev/null`` (so a ``gpg`` planted on ``PATH`` never runs, also when a signed tag is
  merged), no automatic gc or maintenance and ``transfer.bundleURI=false``, which stops git
  from following a bundle uri the server advertises. It does not stop ``fetch.bundleURI``
  from the repository config (checked on git 2.54), which the config guard refuses.
- ``EDITOR_ENV`` sets ``GIT_EDITOR`` and ``GIT_SEQUENCE_EDITOR`` to ``:``, git's no-op
  editor, which beats ``core.editor``, ``sequence.editor`` and the container env, so an
  interactive rebase pull runs no planted editor.
- ``credential_overrides`` adds the target pins: ``credential.username``, an identity
  ``insteadOf`` for the target's prefix and ``protocol_pins``.

Url-scoped repository keys beat ``-c``, so ``toolbox.git_config_guard`` refuses those
before a credentialed push or pull. ``filter.*`` drivers are neither pinned nor refused
(Git LFS sets them), see ``docs/security.md``.
"""

from collections.abc import Mapping, Sequence
from urllib.parse import urlsplit

from sandfort.toolbox.git_credentials import remote_base

NO_CREDENTIAL_HELPER = ("-c", "credential.helper=")
# No file can exist under /dev/null, and a root sandbox cannot turn it into a directory.
NO_HOOKS_PATH = "/dev/null"
NO_PROGRAM = "/dev/null"
_PINS = (
    f"core.hooksPath={NO_HOOKS_PATH}",
    "core.fsmonitor=false",
    "http.sslVerify=true",
    "http.proxy=",
    "core.alternateRefsCommand=",
    "commit.gpgSign=false",
    "tag.gpgSign=false",
    "push.gpgSign=false",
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


def credential_overrides(url: str, username: str) -> list[str]:
    """Config overrides for a credentialed exec against ``url``.

    The username is config (not an askpass answer); the target's own url prefix is pinned
    with an identity ``insteadOf`` rule so a shorter rewrite of its scheme cannot win, and
    only the target's http(s) transport is allowed.
    """
    base = remote_base(url)
    return [
        *HARDENING_OVERRIDES,
        "-c",
        f"credential.username={username}",
        "-c",
        f"url.{base}.insteadOf={base}",
        *protocol_pins(url),
    ]

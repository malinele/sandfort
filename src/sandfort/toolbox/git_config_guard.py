"""Repository config checks before a credentialed push or pull (B69).

Command-line ``-c`` settings beat the repository's own config for plain keys, but not for
url-scoped ones: a local ``http.https://host/.proxy`` or ``.sslVerify`` wins over
``-c http.proxy=`` and ``-c http.sslVerify=true``, and a longer local ``url.*.insteadOf``
wins over the identity pin. Sandbox code writes that config, so before a credentialed push
or pull the service lists it and refuses (422, field ``remote_url``) when it sets a key
that can redirect or intercept the credential. The answer never names the key or value.

The listing runs with no ``-c`` options, ``--no-includes`` and the null global and system
config, and under the ``env -u`` prefix that drops env-provided config, so every entry it
prints is repository or worktree config, and every entry is checked. ``include.path``
itself still shows and is refused, while the files it points at are never read. A listing
cut by the output cap is refused too. So is every ``remote.<x>.*`` key whose ``<x>`` holds
a ``:``: git looks a url argument up as a remote name first, so
``remote.<remote_url>.url`` would send the call to another path, and git itself refuses
such names. A submodule's own config is not listed, so a credentialed push or pull runs
with ``--no-recurse-submodules`` instead.

Keys that run a program during the call are refused too: the whole ``hook`` section
(config-based hooks, ``hook.<name>.command`` plus ``hook.<name>.event``, git 2.54 and newer,
which ``core.hooksPath`` does not cover), ``core.alternateRefsCommand``, the whole ``gpg``
section, ``pull.twohead`` and ``pull.octopus`` (a strategy name runs
``git-merge-<name>`` from ``PATH``), ``branch.<x>.mergeOptions`` (``-s <name>`` does the
same) and ``remote.<x>.vcs``. A bundle uri is refused as well (``fetch.bundleURI`` and the
whole ``bundle`` section): git fetches the bundle first, from a path of the sandbox's choice
on the bound host. Since round 113 the askpass helper is bound to the path as well (B98), so
the refusal is a second barrier there.
``toolbox.git_hardening`` also pins most of them on the command line, and runs this listing
under its ``env -u`` prefix, so ``GIT_CONFIG`` or ``GIT_COMMON_DIR`` in the container env
cannot point it at another file or repository and env-provided config is neither listed nor
used.

``core.worktree`` is refused because it can point git at a work tree of the sandbox's
choice and the listing drops values, so the guard cannot tell an in-repo path from another
one. A submodule checkout's git dir (``.git/modules/<name>``) always sets it, so ``path`` set
to a submodule checkout cannot be pushed or pulled with a credential (round 113, B116); the
superproject can, and the 422 message says so.

A fetch refspec is checked too (round 114, B130): git 2.56 and newer update the tracking ref
of the one remote whose url matches the pushed url through that remote's
``remote.<x>.fetch``, so a planted ``+refs/heads/main:refs/heads/victim`` would let a push
move ``victim``. Every ``remote.<x>.fetch`` value must map ``refs/heads/<name>`` to
``refs/remotes/<x>/<name>`` (the ref the service deletes before a push, so a symref planted
there cannot be followed), have no destination at all, or start with ``^`` (negative); a key
with no value is refused. The 422 adds a fixed hint and never echoes the value.
Residual, not closed here (open backlog item from the round 114 review): the service deletes
only the tracking ref of the remote the caller named. A second remote whose url equals the
pushed url, with a planted symref under its own ``refs/remotes/<y>/``, is not seen by this
listing check, because it does not know the named remote or the bound url.

Limits, stated plainly: a process running in the sandbox can change the config after the
check (the live-process class, B13), and ``filter.*`` is not refused because Git LFS repos
set it, so a filter command can run during a pull as the sandbox user. ``core.hooksPath``,
``core.fsmonitor``, ``core.editor`` and ``sequence.editor`` are not refused because the
command-line and env pins win for them.
"""

from collections.abc import Mapping

from sandfort.errors import Unprocessable
from sandfort.toolbox.git_hardening import isolated

CONFIG_LIST_ARGS = ("config", "--list", "--no-includes", "-z")
REFUSED_SECTIONS = frozenset(
    {"url", "http", "protocol", "credential", "include", "includeif", "gpg", "hook", "bundle"}
)
REFUSED_KEYS = frozenset(
    {
        "core.askpass",
        "core.gitproxy",
        "core.sshcommand",
        "core.worktree",
        "core.alternaterefscommand",
        "fetch.bundleuri",
        "pull.twohead",
        "pull.octopus",
    }
)
# Variables refused only under a subsection (``merge.<x>.driver``, ``remote.<x>.proxy``).
REFUSED_SUBSECTION_VARIABLES: Mapping[str, frozenset[str]] = {
    "merge": frozenset({"driver"}),
    "remote": frozenset({"proxy", "receivepack", "uploadpack", "vcs"}),
    "branch": frozenset({"mergeoptions"}),
}
UNSAFE_CONFIG_MESSAGE = (
    "the repository's git config sets keys that can redirect a credentialed push or pull "
    "or run a program during it (url, http, protocol, credential, include, gpg, hook or "
    "bundle settings, core.alternateRefsCommand, fetch.bundleURI, a merge strategy or merge "
    "options, a work tree setting, or a remote named like a url). A submodule checkout always "
    "sets a work tree in its git dir, so it cannot be pushed or pulled with a credential. "
    "Remove the keys, or run the call without a credential."
)
REMOTES_PREFIX = "refs/remotes/"
HEADS_PREFIX = "refs/heads/"
FETCH_REFSPEC_HINT = (
    " A fetch refspec in the repository's config must map refs/heads/<name> to "
    "refs/remotes/<its remote>/<name>, or have no destination, or be negative."
)


def config_list_argv(git: str, repo: str) -> list[str]:
    """``env -u ... git -C <repo> config --list --no-includes -z``, without any ``-c``."""
    return isolated([git, "-C", repo, *CONFIG_LIST_ARGS])


def _raw_entries(stdout: bytes) -> list[tuple[str, str | None]]:
    """``(key as printed, value)`` pairs; a key with no value has ``None``."""
    entries = stdout.decode(errors="replace").split("\x00")
    pairs = [entry.partition("\n") for entry in entries if entry]
    return [(key, value if sep else None) for key, sep, value in pairs]


def config_entries(stdout: bytes) -> list[tuple[str, str | None]]:
    """``(lowercased key, value)`` pairs of ``git config --list -z`` output.

    An entry is ``key\nvalue\0``, or ``key\0`` for a key with no value (``None``). A value may
    hold newlines and is kept whole.
    """
    return [(key.lower(), value) for key, value in _raw_entries(stdout)]


def config_keys(stdout: bytes) -> list[str]:
    """Lowercased keys of ``git config --list -z`` output (``key\nvalue\0`` or ``key\0``)."""
    return [key for key, _ in config_entries(stdout)]


def _refused(key: str) -> bool:
    section = key.partition(".")[0]
    if section in REFUSED_SECTIONS or key in REFUSED_KEYS:
        return True
    subsection, _, variable = key.partition(".")[2].rpartition(".")
    if section == "remote" and ":" in subsection:  # git looks a url argument up as this name
        return True
    has_subsection = key.count(".") >= 2
    return has_subsection and variable in REFUSED_SUBSECTION_VARIABLES.get(section, frozenset())


def _fetch_remote(key: str) -> str | None:
    """The remote name of a ``remote.<x>.fetch`` key (subsection case kept), else ``None``."""
    section, _, rest = key.partition(".")
    remote, _, variable = rest.rpartition(".")
    if section.lower() != "remote" or variable.lower() != "fetch" or not remote:
        return None
    return remote


def _stores_outside_remotes(remote: str, value: str | None) -> bool:
    """True for a fetch refspec that can write a ref other than ``refs/remotes/<remote>/<b>``.

    Allowed: negative (``^``), no destination, or an identity mapping from
    ``refs/heads/<tail>`` to ``refs/remotes/<remote>/<tail>`` (B130). The service deletes only
    the tracking ref of the remote the caller named, and only that one name, before a push, so
    a destination under another remote or another name could be a planted symref.
    """
    if value is None:  # ``remote.<x>.fetch`` with no value
        return True
    spec = value.removeprefix("+")
    if value.startswith("^") or ":" not in spec:  # negative, or no destination
        return False
    source, _, destination = spec.partition(":")
    if not destination:  # fetches into FETCH_HEAD only
        return False
    parts = destination.split("/")
    if ".." in parts or "." in parts or not source.startswith(HEADS_PREFIX):
        return True
    own = f"{REMOTES_PREFIX}{remote}/"
    tail = source.removeprefix(HEADS_PREFIX)
    return destination != f"{own}{tail}" or not tail


def refuse_unsafe_config(stdout: bytes, *, truncated: bool) -> None:
    """Raise 422 when the listing was cut or sets a key that can redirect the credential."""
    raw = _raw_entries(stdout)
    if truncated or any(_refused(key.lower()) for key, _ in raw):
        raise Unprocessable(UNSAFE_CONFIG_MESSAGE, details={"field": "remote_url"})
    fetches = [(remote, value) for key, value in raw if (remote := _fetch_remote(key)) is not None]
    if any(_stores_outside_remotes(remote, value) for remote, value in fetches):
        raise Unprocessable(
            f"{UNSAFE_CONFIG_MESSAGE}{FETCH_REFSPEC_HINT}", details={"field": "remote_url"}
        )

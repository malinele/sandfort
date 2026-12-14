"""Runtime, tier, preview and registry settings of ``SANDFORT_*`` (B47), re-exported by config.

This module never imports ``sandfort.config``.
"""

import re
from collections.abc import Mapping

from sandfort.config_parse import (
    ENV_PREFIX,
    GVISOR_RUNTIME_PREFIX,
    KATA_RUNTIME_MARKER,
    MAX_PORT,
)
from sandfort.domain.isolation import (
    GVISOR,
    MICROVM,
    TierRuntimes,
    check_default_tier,
    parse_tier_runtimes,
)

# The preview host parser expects ``<port>-<sandbox-id>.preview.<domain>``.
PREVIEW_DOMAIN_PATTERN = re.compile(r"preview(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+")
PREVIEW_URL_SCHEMES = ("http", "https")
# Where browsers reach the API: scheme, authority and an optional path prefix, no query.
PUBLIC_API_URL_PATTERN = re.compile(r"(?:https?|wss?)://[^\s/?#]+(?:/[^\s?#]*)?", re.IGNORECASE)
# A systemd slice name: components of letters, digits, "_", "@", ":" and "." (never starting with
# a dot) joined by single hyphens, ending in exactly one ".slice". No "/" (path), no ".." (parent
# reference), no whitespace or control chars; the root slice "-.slice" and a leading, trailing or
# doubled hyphen are rejected.
CGROUP_PARENT_PATTERN = re.compile(
    r"(?!.*\.\.)(?!.*\.slice\.slice)"
    r"[A-Za-z0-9_@:][A-Za-z0-9_@:.]*(?:-[A-Za-z0-9_@:][A-Za-z0-9_@:.]*)*\.slice"
)
BUILD_NETWORK_ENV = ENV_PREFIX + "BUILD_NETWORK"  # also read by the docker build module
BUILD_NETWORK_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]*")
ALLOWED_REGISTRIES_ENV = ENV_PREFIX + "ALLOWED_REGISTRIES"
REGISTRY_LIST_SEPARATOR = ","
REGISTRY_HOST_PATTERN = re.compile(r"[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?(?::[0-9]{1,5})?")
# The single allowlist entry that accepts any registry (still without IP-literal or loopback
# hosts, B278); it may not be combined with another entry.
ANY_REGISTRY = "*"


def parse_allowed_registries(raw: str) -> tuple[str, ...]:
    """The registry hosts of a comma separated allowlist, lowercased, blanks dropped.

    An entry must be a bare ``host[:port]``: a scheme (``https://``), a path or whitespace is a
    ``ValueError`` naming the entry, so a typo fails at startup instead of matching nothing.
    ``*`` alone means any registry and gives ``("*",)``; ``*`` beside another entry is refused.
    """
    entries = [item.strip() for item in raw.split(REGISTRY_LIST_SEPARATOR) if item.strip()]
    if ANY_REGISTRY in entries:
        if len(entries) > 1:
            raise ValueError(
                f"{ALLOWED_REGISTRIES_ENV}: {ANY_REGISTRY!r} (any registry) must be the only"
                f" entry, got {raw.strip()!r}"
            )
        return (ANY_REGISTRY,)
    hosts: list[str] = []
    for entry in entries:
        if "://" in entry:
            raise ValueError(
                f"{ALLOWED_REGISTRIES_ENV} entries are registry hosts such as ghcr.io or"
                f" registry.example.com:5000; remove the scheme from {entry!r}"
            )
        host = entry.lower()
        if REGISTRY_HOST_PATTERN.fullmatch(host) is None:
            raise ValueError(
                f"{ALLOWED_REGISTRIES_ENV} entries must be a registry host with an optional"
                f" port (no path or whitespace), got {entry!r}"
            )
        hosts.append(host)
    return tuple(hosts)


# The env default of REQUIRE_BUILD_RUNTIME. The dataclass field stays False so a Settings built
# directly (tests, tools) does not pick up a prod refusal it never asked for.
DEFAULT_REQUIRE_BUILD_RUNTIME = True
# The env default of ALLOW_ROOT_SHARED_KERNEL; the dataclass field is True for the same reason.
DEFAULT_ALLOW_ROOT_SHARED_KERNEL = False
# The env default of ALLOW_DEFAULT_RUNTIME_TIER; the dataclass field is True for the same reason.
DEFAULT_ALLOW_DEFAULT_RUNTIME_TIER = False
RUNC_VERSION_PATTERN = re.compile(r"[0-9]+\.[0-9]+(?:\.[0-9]+)?")  # MIN_RUNC_VERSION, e.g. 1.1.12
DEFAULT_GVISOR_DNS = "1.1.1.1,8.8.8.8"  # public resolvers written into gVisor sandboxes
# Tiers whose runtime cannot run under daemon-wide user-namespace remapping (Kata): their
# containers opt out per container with the host user namespace mode.
DEFAULT_USERNS_HOST_TIERS: tuple[str, ...] = (MICROVM,)
MAX_PREVIEW_IDLE_S = 86_400


def check_tier_families(tiers: Mapping[str, str]) -> None:
    """Refuse a gvisor tier off a runsc runtime and a microvm tier off a kata runtime."""
    for tier, runtime in tiers.items():
        name = runtime.strip().lower()
        if tier == GVISOR and not name.startswith(GVISOR_RUNTIME_PREFIX):
            wanted = f"a runtime whose name starts with {GVISOR_RUNTIME_PREFIX!r}"
        elif tier == MICROVM and KATA_RUNTIME_MARKER not in name:
            wanted = f"a runtime whose name contains {KATA_RUNTIME_MARKER!r}"
        else:
            continue
        raise ValueError(
            f"isolation tier {tier!r} needs {wanted}, got runtime {runtime!r}"
            f" ('' = the daemon default); fix {ENV_PREFIX}ISOLATION_RUNTIMES"
            f" (or {ENV_PREFIX}CONTAINER_RUNTIME when no tier map is set)"
        )


def _isolation_settings(raw_runtimes: str, raw_default: str) -> tuple[TierRuntimes, str]:
    """Parse the tier map and the default tier; reject a bad pair or an unavailable default."""
    try:
        pairs = parse_tier_runtimes(raw_runtimes)
    except ValueError as exc:
        raise ValueError(f"{ENV_PREFIX}ISOLATION_RUNTIMES: {exc}") from None
    default = raw_default.strip()
    try:
        check_default_tier(pairs, default)
    except ValueError as exc:
        raise ValueError(f"{ENV_PREFIX}DEFAULT_ISOLATION: {exc}") from None
    return pairs, default


def _check_public_preview_url(raw: str, preview_domain: str) -> str:
    """Return the normalized public preview origin, or raise ``ValueError`` when it is not one.

    An origin is ``http(s)://<preview domain>[:<port>]``: the host must be exactly the preview
    domain and nothing may follow the authority. One trailing slash is dropped; scheme and host
    are lower-cased. Empty means "not set".
    """
    name = f"{ENV_PREFIX}PUBLIC_PREVIEW_URL"
    value = raw.strip()
    if not value:
        return ""
    value = value.removesuffix("/")
    scheme, sep, rest = value.partition("://")
    scheme = scheme.lower()
    if not sep or scheme not in PREVIEW_URL_SCHEMES:
        raise ValueError(f"{name} must start with http:// or https://, got {raw!r}")
    if any(char in rest for char in "/?#"):
        raise ValueError(f"{name} must be an origin without a path, query or fragment, got {raw!r}")
    host, has_port, port = rest.partition(":")
    if host.lower() != preview_domain:
        raise ValueError(f"{name} host must be the preview domain {preview_domain!r}, got {raw!r}")
    if not has_port:
        return f"{scheme}://{preview_domain}"
    if not (port.isascii() and port.isdigit() and 1 <= int(port) <= MAX_PORT):
        raise ValueError(f"{name} port must be a number from 1 to {MAX_PORT}, got {raw!r}")
    return f"{scheme}://{preview_domain}:{int(port)}"

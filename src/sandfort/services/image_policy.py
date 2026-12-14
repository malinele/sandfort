"""What a user-supplied raw image reference may name (the service-layer entry point).

A raw reference reaches Docker, which resolves it against the LOCAL image store before any pull
and also resolves image IDs (``sha256:<hex>``, a bare 64-hex id, a short hex prefix). An ID or the
reserved ``sandfort-snapshot`` repository would therefore run another org's committed snapshot
image. ``check_user_image_reference`` refuses both for every user-supplied reference: the sandbox
create path and the build ``base_image``. ``name@sha256:...`` with a repository name stays valid.

An optional allowed-registries list (``Settings.allowed_registries``, loaded and validated once
from ``SANDFORT_ALLOWED_REGISTRIES``; empty or the single entry ``*`` means any registry) refuses a
reference whose registry is not listed, with the same 422. Callers without a ``Settings`` in hand
fall back to the environment, which the startup settings load has already validated.

dockerd pulls from the host network namespace, so "any registry" excludes a registry named by an
IP literal or a loopback name (B278): it gets the same 422 and text as an unlisted registry, and
the operator allows it by listing it. No DNS lookup is made; a name that resolves to a private
address is left to the host guard. ``check_stored_image_reference`` applies the same registry
rules to the image a snapshot row stores (B283), exempting the local ``sandfort-snapshot:<id>``
images that commits and builds write.

The ID and reserved-repository checks live in ``sandfort.images.dockerfile`` because the
``images`` layer sits below ``services`` and must apply them without importing upward; this
module re-exports them so there is exactly one implementation.
"""

import os
import re
from collections.abc import Iterable, Mapping

from sandfort.config import ALLOWED_REGISTRIES_ENV
from sandfort.config_runtime import ANY_REGISTRY
from sandfort.errors import Unprocessable
from sandfort.images.dockerfile import (
    EMPTY_REFERENCE_MESSAGE,
    ID_REFERENCE_MESSAGE,
    RESERVED_IMAGE_MESSAGE,
    SNAPSHOT_REPOSITORY,
    is_image_id_reference,
    is_reserved_image_reference,
)
from sandfort.images.dockerfile import (
    check_user_image_reference as _check_reference_shape,
)

DEFAULT_REGISTRY = "docker.io"
_DOCKER_HUB_ALIASES = frozenset(
    {"index.docker.io", "registry-1.docker.io", "registry.hub.docker.com"}
)
REGISTRY_NOT_ALLOWED_MESSAGE = "images from the registry {registry!r} are not allowed"
_HEX_LABEL = re.compile(r"0x[0-9a-f]*")
# Debian and RHEL-family /etc/hosts loopback names; dockerd's Go resolver reads /etc/hosts.
_LOOPBACK_NAMES = frozenset(
    {
        "localhost",
        "ip6-localhost",
        "ip6-loopback",
        "localhost.localdomain",
        "localhost4",
        "localhost4.localdomain4",
        "localhost6",
        "localhost6.localdomain6",
    }
)
_LOOPBACK_SUFFIX = ".localhost"
# The local tag ``snapshots.snapshot_image_reference`` gives commits and builds: no registry,
# the reserved repository, a tag (Docker's tag grammar).
_LOCAL_SNAPSHOT_IMAGE = re.compile(
    re.escape(SNAPSHOT_REPOSITORY) + r":[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}"
)

__all__ = [
    "ALLOWED_REGISTRIES_ENV",
    "EMPTY_REFERENCE_MESSAGE",
    "ID_REFERENCE_MESSAGE",
    "RESERVED_IMAGE_MESSAGE",
    "SNAPSHOT_REPOSITORY",
    "allowed_registries_from_env",
    "check_stored_image_reference",
    "check_user_image_reference",
    "image_registry",
    "is_image_id_reference",
    "is_literal_or_loopback_host",
    "is_reserved_image_reference",
    "normalize_registry",
]


def normalize_registry(registry: str) -> str:
    """Lowercase registry host (with port), Docker Hub aliases folded to ``docker.io``."""
    host = registry.strip().lower()
    return DEFAULT_REGISTRY if host in _DOCKER_HUB_ALIASES else host


def _is_registry_domain(head: str) -> bool:
    """Docker's test (distribution/reference ``splitDockerDomain``) for a first path component:
    a domain when it contains ``.`` or ``:``, is ``localhost``, or has any uppercase letter
    (``Ip6-localhost/x`` dials the host ``Ip6-localhost``, not Docker Hub, B279)."""
    return "." in head or ":" in head or head == "localhost" or head.lower() != head


def image_registry(reference: str) -> str:
    """The registry dockerd dials for an image reference, normalized: the first path component
    when Docker reads it as a domain (see ``_is_registry_domain``), else Docker Hub
    (``docker.io``)."""
    name = reference.strip().split("@", 1)[0]
    head, separator, _ = name.partition("/")
    if separator and _is_registry_domain(head):
        return normalize_registry(head)
    return DEFAULT_REGISTRY


def _normalized(registries: Iterable[str] | None) -> frozenset[str] | None:
    """The allowlist as normalized hosts, or ``None`` (any registry) when empty or ``*``."""
    if registries is None:
        return None
    names = frozenset(normalize_registry(item) for item in registries if item.strip())
    if ANY_REGISTRY in names:
        return None
    return names or None


def allowed_registries_from_env(environ: Mapping[str, str] | None = None) -> frozenset[str] | None:
    """The configured registry allowlist, or ``None`` (any registry) when unset, empty or ``*``."""
    raw = (os.environ if environ is None else environ).get(ALLOWED_REGISTRIES_ENV, "")
    return _normalized(raw.split(","))


def _host_of(registry: str) -> str:
    """The host part of a normalized ``host[:port]``; a bracketed IPv6 address keeps its ``]``."""
    if registry.startswith("["):
        return registry[: registry.find("]") + 1] if "]" in registry else registry
    return registry.rsplit(":", 1)[0] if ":" in registry else registry


def is_literal_or_loopback_host(registry: str) -> bool:
    """True when the normalized ``registry`` (``host[:port]``) names an IP literal or loopback.

    An IP literal is a bracketed IPv6 address, or a host whose last dot-separated label is all
    ASCII digits or ``0x`` hex (dotted, short, integer and hex IPv4 forms, private or public).
    A loopback name is ``localhost``, ``*.localhost``, ``ip6-localhost``, ``ip6-loopback``,
    ``localhost.localdomain``, ``localhost4``, ``localhost6``, ``localhost4.localdomain4`` or
    ``localhost6.localdomain6``. No DNS lookup is made, and no other /etc/hosts name is known.
    """
    host = _host_of(registry)
    if host.startswith("["):
        return True
    last = host.rsplit(".", 1)[-1]
    if (last.isascii() and last.isdigit()) or _HEX_LABEL.fullmatch(last) is not None:
        return True
    return host in _LOOPBACK_NAMES or host.endswith(_LOOPBACK_SUFFIX)


def _allowed(allowed_registries: Iterable[str] | None) -> frozenset[str] | None:
    if allowed_registries is None:
        return allowed_registries_from_env()
    return _normalized(allowed_registries)


def _check_registry(ref: str, allowed_registries: Iterable[str] | None) -> None:
    """422 unless the registry of ``ref`` is listed, or, with no list, is a named host."""
    registry = image_registry(ref)
    allowed = _allowed(allowed_registries)
    refused = (
        is_literal_or_loopback_host(registry) if allowed is None else registry not in allowed
    )
    if refused:
        raise Unprocessable(REGISTRY_NOT_ALLOWED_MESSAGE.format(registry=registry))


def check_user_image_reference(ref: str, allowed_registries: Iterable[str] | None = None) -> None:
    """Raise ``Unprocessable`` (422) unless ``ref`` is an image name a user may run or build from.

    Applies the ID and reserved-repository rules, then the registry allowlist:
    ``allowed_registries`` when given, else ``SANDFORT_ALLOWED_REGISTRIES``. With neither set (or
    ``*``), any registry is accepted except one named by an IP literal or a loopback name.
    """
    _check_reference_shape(ref)
    _check_registry(ref, allowed_registries)


def check_stored_image_reference(ref: str, allowed_registries: Iterable[str] | None) -> None:
    """Raise ``Unprocessable`` (422) unless the image a snapshot row stores may be pulled.

    No shape check: the row is trusted to hold a well-formed reference. The local
    ``sandfort-snapshot:<id>`` image of a commit or build is exempt; any other reference faces the
    registry rules of ``check_user_image_reference``.
    """
    if _LOCAL_SNAPSHOT_IMAGE.fullmatch(ref) is not None:
        return
    _check_registry(ref, allowed_registries)

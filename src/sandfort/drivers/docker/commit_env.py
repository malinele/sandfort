"""The ``Env`` a snapshot commit stores: the base image's, never the sandbox's values.

``docker commit`` keeps the container's whole ``Env`` (the user's env values and the
platform-injected variables such as the egress proxy URL with its signed token). The daemon
merges a given commit config with the container's config: for the same key the given ``Env``
wins, and a key the given ``Env`` lacks is appended from the container. So a commit can blank a
value but cannot drop a key. ``commit_env`` therefore returns every base image entry unchanged
(which restores a key the container overrode to its base value) plus ``KEY=`` (empty value) for
every key the container added; the stored image holds no value the sandbox set.

One exception: a trust key (``TRUST_KEYS``, the six variables an ``egress_tls`` sandbox gets) the
container added with exactly its platform path keeps that path instead of an empty value. An empty
``SSL_CERT_FILE`` makes OpenSSL clients and git drop their default store, so a snapshot child of an
``egress_tls`` sandbox would lose TLS. Any other value (a plain sandbox whose own ``env`` names a
trust variable) is blanked like every other added key: the platform file does not exist there, and
a blank value falls back to the client's own default store. A trust key the base image defines
keeps its base value. ``TRUST_KEYS`` is a driver-local copy of
``sandfort.egress.trust_bundle.TRUST_ENV`` (drivers do not import the egress package), pinned equal
by a test.
"""

from collections.abc import Iterable, Mapping
from typing import Any

ENV_SEPARATOR = "="
_BUNDLE_PATH = "/etc/sandfort/ca-bundle.pem"
TRUST_KEYS: Mapping[str, str] = {
    "SSL_CERT_FILE": _BUNDLE_PATH,
    "REQUESTS_CA_BUNDLE": _BUNDLE_PATH,
    "CURL_CA_BUNDLE": _BUNDLE_PATH,
    "PIP_CERT": _BUNDLE_PATH,
    "GIT_SSL_CAINFO": _BUNDLE_PATH,
    "NODE_EXTRA_CA_CERTS": "/etc/sandfort/egress-ca.pem",
}


def env_key(entry: str) -> str:
    """The variable name of a ``KEY=VALUE`` entry; only the first ``=`` separates."""
    return entry.partition(ENV_SEPARATOR)[0]


def config_env(attrs: Mapping[str, Any]) -> list[str]:
    """``Config.Env`` of a container or image inspect payload (empty when unset)."""
    config = attrs.get("Config") or {}
    return [str(entry) for entry in config.get("Env") or []]


def commit_env(base_env: Iterable[str], container_env: Iterable[str]) -> list[str]:
    """Base entries unchanged, then ``KEY=`` once per key only the container has, in order.

    A trust key only the container has, and holds at exactly its platform path, keeps that path
    (see the module doc).
    """
    result = [str(entry) for entry in base_env]
    known = {env_key(entry) for entry in result}
    for raw in container_env:
        entry = str(raw)
        key = env_key(entry)
        if key and key not in known:
            known.add(key)
            platform_path = TRUST_KEYS.get(key, "")
            kept = platform_path if entry == f"{key}{ENV_SEPARATOR}{platform_path}" else ""
            result.append(f"{key}{ENV_SEPARATOR}{kept}")
    return result


def base_image_id(container_attrs: Mapping[str, Any]) -> str:
    """The container's image: the ``Image`` id, else the ``Config.Image`` reference."""
    config = container_attrs.get("Config") or {}
    return str(container_attrs.get("Image") or config.get("Image") or "")

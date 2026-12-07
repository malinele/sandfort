"""``SANDFORT_EGRESS_TLS_SECRET``: the secret behind the per-sandbox TLS CA (B13 phase 1b).

A separate secret from ``SANDFORT_EGRESS_SECRET`` (round 114, Q3): the api and the proxy hold it,
no sandbox workload does. Empty means the mode is off. A set value is at least 32 printable ASCII
characters (no space, no control character) and differs from the egress secret. No message
echoes a value.

This module imports nothing from ``sandfort``. ``sandfort.config`` imports it, and the proxy
configuration imports ``sandfort.config``, so any import back would create a cycle.
"""

from collections.abc import Mapping

ENV_EGRESS_SECRET = "SANDFORT_EGRESS_SECRET"
ENV_TLS_SECRET = "SANDFORT_EGRESS_TLS_SECRET"
MIN_TLS_SECRET_CHARS = 32  # equal to sandfort.config.MIN_SESSION_SECRET_CHARS, pinned by a test
FIRST_PRINTABLE = 0x21
LAST_PRINTABLE = 0x7E


def parse_tls_secret(raw: str, *, egress_secret: str, env_name: str) -> str:
    """The TLS secret, or ``""`` when ``raw`` is empty; raise ``ValueError`` when it is invalid."""
    if not raw:
        return ""
    if len(raw) < MIN_TLS_SECRET_CHARS:
        raise ValueError(f"{env_name} must be at least {MIN_TLS_SECRET_CHARS} characters")
    if not all(FIRST_PRINTABLE <= ord(char) <= LAST_PRINTABLE for char in raw):
        raise ValueError(f"{env_name} must contain only printable ASCII characters")
    if raw == egress_secret:
        raise ValueError(f"{env_name} must differ from {ENV_EGRESS_SECRET}")
    return raw


def egress_secrets_from(source: Mapping[str, str]) -> tuple[str, str]:
    """``(egress_secret, tls_secret)`` from the environment, both validated."""
    egress_secret = source.get(ENV_EGRESS_SECRET, "")
    if egress_secret and len(egress_secret) < MIN_TLS_SECRET_CHARS:
        raise ValueError(f"{ENV_EGRESS_SECRET} must be at least {MIN_TLS_SECRET_CHARS} characters")
    tls_secret = parse_tls_secret(
        source.get(ENV_TLS_SECRET, ""), egress_secret=egress_secret, env_name=ENV_TLS_SECRET
    )
    return egress_secret, tls_secret

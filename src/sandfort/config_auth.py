"""Session, routing and audit key settings of ``SANDFORT_*`` (B47), re-exported by config.

This module never imports ``sandfort.config``.
"""

import re
from collections.abc import Mapping
from urllib.parse import urlsplit

from sandfort.audit_signing import AUDIT_SIGNING_KEY_ENV, HeadSigner, signer_from_text
from sandfort.config_parse import ENV_PREFIX, MAX_PORT, parse_boolean

# The word lists moved to config_parse (B214); these are the same objects, kept importable here.
from sandfort.config_parse import FALSE_WORDS as FALSE_WORDS
from sandfort.config_parse import TRUE_WORDS as TRUE_WORDS

MIN_SESSION_SECRET_CHARS = 32
MIN_SESSION_TTL_S = 60
MAX_SESSION_TTL_S = 86400
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")
# Where peer nodes forward toolbox calls: ``http://host:port`` only; no path, query or userinfo.
NODE_INTERNAL_URL_PATTERN = re.compile(
    r"http://(?:[A-Za-z0-9][A-Za-z0-9_.-]*|\[[0-9A-Fa-f:.]+\]):(?P<port>[0-9]{1,5})"
)
AUDIT_CHAIN_KEY_ENV = ENV_PREFIX + "AUDIT_CHAIN_KEY"
AUDIT_CHAIN_ACCEPT_UNKEYED_ENV = ENV_PREFIX + "AUDIT_CHAIN_ACCEPT_UNKEYED"
MIN_AUDIT_CHAIN_KEY_BYTES = 32
METRICS_TOKEN_ENV = ENV_PREFIX + "METRICS_TOKEN"
METRICS_TOKEN_PATTERN = re.compile(r"[\x21-\x7e]+")  # printable ASCII, no whitespace
# Logged by Settings.from_env in prod without a chain key, acknowledged or not (preflight refuses
# the unacknowledged start with its own message).
UNKEYED_AUDIT_CHAIN_WARNING = (
    f"{AUDIT_CHAIN_KEY_ENV} is unset: the audit chain is an unkeyed hash, so anyone who can write"
    " the database can rewrite history consistently, and an audit row written without the key"
    " keeps only the byte length of stdin, command, code, args, cmd and token"
)
SIGNING_WITHOUT_CHAIN_KEY = (
    f"{AUDIT_SIGNING_KEY_ENV} is set without {AUDIT_CHAIN_KEY_ENV}: signing needs the chain"
    f" key, so audit heads would not be signed; set {AUDIT_CHAIN_KEY_ENV} as well"
)


def audit_chain_key_from(source: Mapping[str, str]) -> str:
    """The audit chain HMAC key in ``source`` ("" = unset); at least 32 bytes when set."""
    key = source.get(AUDIT_CHAIN_KEY_ENV, "").strip()
    if key and len(key.encode()) < MIN_AUDIT_CHAIN_KEY_BYTES:
        raise ValueError(
            f"{AUDIT_CHAIN_KEY_ENV} must be at least {MIN_AUDIT_CHAIN_KEY_BYTES} bytes when set"
        )
    return key


def metrics_token_from(source: Mapping[str, str]) -> str:
    """The /metrics bearer token in ``source`` ("" = open); 32+ printable ASCII chars when set."""
    token = source.get(METRICS_TOKEN_ENV, "").strip()
    if not token:
        return ""
    if len(token) < MIN_SESSION_SECRET_CHARS:
        raise ValueError(f"{METRICS_TOKEN_ENV} must be at least {MIN_SESSION_SECRET_CHARS} chars")
    if not METRICS_TOKEN_PATTERN.fullmatch(token):
        raise ValueError(f"{METRICS_TOKEN_ENV} must be printable ASCII without whitespace")
    return token


def audit_signing_key_from(source: Mapping[str, str]) -> str:
    """The audit head signing key in ``source`` ("" = unset); an Ed25519 key when set.

    Only strips the value: ``Settings.__post_init__`` validates it (``audit_signer_of``).
    """
    return source.get(AUDIT_SIGNING_KEY_ENV, "").strip()


def audit_signer_of(text: str) -> HeadSigner | None:
    """The head signer of a signing key value (``None`` when blank).

    Raises ``ValueError`` naming the variable (never the value) when it is malformed.
    """
    try:
        return signer_from_text(text)
    except ValueError as exc:
        raise ValueError(f"{AUDIT_SIGNING_KEY_ENV} {exc}") from None


def audit_chain_accept_unkeyed_from(source: Mapping[str, str]) -> bool:
    """Whether verify accepts unkeyed rows next to keyed ones (default true)."""
    return parse_boolean(source, "AUDIT_CHAIN_ACCEPT_UNKEYED", True)


def _check_session_settings(
    secret: str, ttl_s: int, issuer: str, jwks_url: str, jwks_cache_s: int
) -> None:
    """Reject weak session and sign-on settings at load time."""
    if secret and len(secret) < MIN_SESSION_SECRET_CHARS:
        raise ValueError(
            f"{ENV_PREFIX}SESSION_SECRET must be at least {MIN_SESSION_SECRET_CHARS} characters"
        )
    if not issuer:
        return
    parts = urlsplit(jwks_url)
    local_http = parts.scheme == "http" and parts.hostname in LOCAL_HOSTS
    if parts.scheme != "https" and not local_http:
        raise ValueError(
            f"{ENV_PREFIX}OIDC_JWKS_URL must start with https (http only for localhost),"
            f" got {jwks_url!r}"
        )
    if jwks_cache_s < 1:
        raise ValueError(f"{ENV_PREFIX}OIDC_JWKS_CACHE_S must be at least 1, got {jwks_cache_s}")
    if not MIN_SESSION_TTL_S <= ttl_s <= MAX_SESSION_TTL_S:
        raise ValueError(
            f"{ENV_PREFIX}SESSION_TTL_S must be between {MIN_SESSION_TTL_S} and"
            f" {MAX_SESSION_TTL_S} seconds, got {ttl_s}"
        )


def _check_routing_settings(internal_url: str, secret: str) -> None:
    """Reject a weak routing secret, a malformed node address and an address with no secret.

    The address is never echoed back: a mistyped value can carry userinfo credentials.
    """
    if secret and len(secret) < MIN_SESSION_SECRET_CHARS:
        raise ValueError(
            f"{ENV_PREFIX}ROUTING_SECRET must be at least {MIN_SESSION_SECRET_CHARS} characters"
        )
    if not internal_url:
        return
    match = NODE_INTERNAL_URL_PATTERN.fullmatch(internal_url)
    if match is None or not 1 <= int(match.group("port")) <= MAX_PORT:
        raise ValueError(
            f"{ENV_PREFIX}NODE_INTERNAL_URL must be http://host:port with no path, query or"
            " userinfo"
        )
    if not secret:
        raise ValueError(f"{ENV_PREFIX}NODE_INTERNAL_URL needs {ENV_PREFIX}ROUTING_SECRET")

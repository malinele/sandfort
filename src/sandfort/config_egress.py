"""Egress proxy limits of ``SANDFORT_EGRESS_*`` (B47). ``sandfort.config`` re-exports every name.

This module never imports ``sandfort.config``.
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass

from sandfort.config_parse import ENV_PREFIX, parse_cidrs, parse_ports

# Egress proxy limits (read by the proxy process and by Settings; see sandfort.egress.proxy).
DEFAULT_EGRESS_DENIED_CIDRS: tuple[str, ...] = (
    "127.0.0.0/8",
    "::1/128",
    "169.254.0.0/16",
    "fe80::/10",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
)
DEFAULT_EGRESS_ALLOWED_PORTS: tuple[int, ...] = (443, 80)
DEFAULT_EGRESS_MAX_CONNECTIONS = 64
DEFAULT_EGRESS_IDLE_TIMEOUT_S = 300
DEFAULT_EGRESS_TOKEN_TTL_S = 7 * 24 * 3600
MIN_EGRESS_TOKEN_TTL_S = 60
MAX_EGRESS_TOKEN_TTL_S = 400 * 24 * 3600


@dataclass(frozen=True, slots=True)
class EgressLimits:
    """The egress proxy limits, as read from ``SANDFORT_EGRESS_*`` variables."""

    denied_cidrs: tuple[str, ...]
    allowed_ports: tuple[int, ...]
    max_connections: int
    idle_timeout_s: int
    token_ttl_s: int


def egress_limits_from(source: Mapping[str, str]) -> EgressLimits:
    """Read and validate the egress proxy limits; unset variables take the safe defaults."""

    def number(name: str, default: int, low: int, high: int) -> int:
        raw = source.get(ENV_PREFIX + name)
        if raw is None:
            return default
        text = raw.strip()
        if not (text.isascii() and text.isdigit()) or not low <= int(text) <= high:
            raise ValueError(f"{ENV_PREFIX}{name} must be an integer {low}..{high}, got {raw!r}")
        return int(text)

    def listed[T](name: str, default: T, parse: Callable[[str], T]) -> T:
        raw = source.get(ENV_PREFIX + name)
        if raw is None:
            return default
        try:
            return parse(raw)
        except ValueError as exc:
            raise ValueError(f"{ENV_PREFIX}{name} is invalid: {exc}") from exc

    return EgressLimits(
        denied_cidrs=listed("EGRESS_DENIED_CIDRS", DEFAULT_EGRESS_DENIED_CIDRS, parse_cidrs),
        allowed_ports=listed("EGRESS_ALLOWED_PORTS", DEFAULT_EGRESS_ALLOWED_PORTS, parse_ports),
        max_connections=number(
            "EGRESS_MAX_CONNECTIONS_PER_SANDBOX", DEFAULT_EGRESS_MAX_CONNECTIONS, 1, 100_000
        ),
        idle_timeout_s=number("EGRESS_IDLE_TIMEOUT_S", DEFAULT_EGRESS_IDLE_TIMEOUT_S, 1, 86_400),
        token_ttl_s=number(
            "EGRESS_TOKEN_TTL_S",
            DEFAULT_EGRESS_TOKEN_TTL_S,
            MIN_EGRESS_TOKEN_TTL_S,
            MAX_EGRESS_TOKEN_TTL_S,
        ),
    )

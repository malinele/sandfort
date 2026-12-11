"""Egress proxy limits of ``SANDFORT_EGRESS_*`` (B47). ``sandfort.config`` re-exports every name.

This module never imports ``sandfort.config``.
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass

from sandfort.config_parse import (
    ENV_PREFIX,
    parse_boolean,
    parse_cidrs,
    parse_dns_sink_address,
    parse_ports,
)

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
# Egress summary windows (B5 phase 2b): UTC multiples of one of these sizes, in seconds.
ALLOWED_EGRESS_SUMMARY_WINDOWS_S: tuple[int, ...] = (900, 1800, 3600)
DEFAULT_EGRESS_SUMMARY_WINDOW_S = 3600
DEFAULT_EGRESS_PROBE_IMAGE = "alpine:3.20"  # canary image; needs sh, nc and timeout (busybox)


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


@dataclass(frozen=True, slots=True)
class EgressProbe:
    """The canary probe switch (``None`` = on in prod only), its image and the DNS sink address."""

    enabled: bool | None
    image: str
    dns_sink_address: str


def egress_probe_settings_from(source: Mapping[str, str]) -> EgressProbe:
    """Read the probe settings; a set switch is an explicit choice either way."""
    set_explicitly = ENV_PREFIX + "EGRESS_PROBE" in source
    return EgressProbe(
        enabled=parse_boolean(source, "EGRESS_PROBE", True) if set_explicitly else None,
        image=source.get(ENV_PREFIX + "EGRESS_PROBE_IMAGE", "").strip()
        or DEFAULT_EGRESS_PROBE_IMAGE,
        dns_sink_address=parse_dns_sink_address(
            source.get(ENV_PREFIX + "EGRESS_DNS_SINK_ADDRESS", "")
        ),
    )


@dataclass(frozen=True, slots=True)
class EgressRoutes:
    """The internal egress routes' switches (both default off) and the summary window size.

    ``summary_window_s`` is the size in seconds of the egress summary windows: 900, 1800 or 3600.
    """

    policy_enabled: bool
    report_enabled: bool
    summary_window_s: int


def egress_route_settings_from(source: Mapping[str, str]) -> EgressRoutes:
    """Read the route switches and the summary window; anything but the three sizes fails."""
    raw = source.get(ENV_PREFIX + "EGRESS_SUMMARY_WINDOW_S")
    window = DEFAULT_EGRESS_SUMMARY_WINDOW_S
    if raw is not None:
        text = raw.strip()
        # Compare text, never int(): a digit string of any length must not reach int().
        digits = text.lstrip("0") if text.isascii() and text.isdigit() else ""
        by_text = {str(size): size for size in ALLOWED_EGRESS_SUMMARY_WINDOWS_S}
        if digits not in by_text:
            raise ValueError(
                f"{ENV_PREFIX}EGRESS_SUMMARY_WINDOW_S must be one of 900, 1800 or 3600,"
                f" got {raw!r}"
            )
        window = by_text[digits]
    return EgressRoutes(
        policy_enabled=parse_boolean(source, "EGRESS_POLICY_ROUTE_ENABLED", False),
        report_enabled=parse_boolean(source, "EGRESS_REPORT_ROUTE_ENABLED", False),
        summary_window_s=window,
    )

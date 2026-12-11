"""Pure parse helpers of ``sandfort.config``, split out of it (B47, round 116).

Nothing here reads the environment or imports ``sandfort.config``: ``config`` imports this
module and re-exports every public name below as the same object, so
``from sandfort.config import parse_cidrs`` keeps working.
"""

import ipaddress
from collections.abc import Mapping

from sandfort.domain.isolation import TIERS

ENV_PREFIX = "SANDFORT_"
MAX_PORT = 65535
GVISOR_RUNTIME_PREFIX = "runsc"  # a gvisor tier's runtime name starts with this
KATA_RUNTIME_MARKER = "kata"  # a microvm tier's runtime name contains this
GVISOR_DNS_SEPARATOR = ","
TIER_LIST_SEPARATOR = ","
TRUE_WORDS = ("1", "true", "yes", "on")
FALSE_WORDS = ("0", "false", "no", "off")
# Test hooks of ``SANDFORT_FAULT_INJECTION`` (never for production; see docs/operations.md).
FAULT_RESIZE_COMMIT_FAIL = "resize_commit_fail"  # a DriverError instead of the resize commit
FAULT_RESIZE_CREATE_FAIL = "resize_create_fail"  # a DriverError instead of the create after it
# The docker restore upload stalls after its first piece went to the daemon (extraction began).
FAULT_RESTORE_EXTRACT_HOLD = "restore_extract_hold"
# The start-up restore recovery fails to empty every marked volume, without calling the driver.
FAULT_VOLUME_RECOVERY_CLEAR_FAIL = "volume_recovery_clear_fail"
VALID_FAULTS = (
    FAULT_RESIZE_COMMIT_FAIL,
    FAULT_RESIZE_CREATE_FAIL,
    FAULT_RESTORE_EXTRACT_HOLD,
    FAULT_VOLUME_RECOVERY_CLEAR_FAIL,
)
LIST_SEPARATOR = ","


def parse_boolean(source: Mapping[str, str], name: str, default: bool) -> bool:
    """``SANDFORT_<name>`` as a boolean: ``default`` when unset, else a true or false word.

    Case and surrounding blanks do not matter. Any other value raises ``ValueError`` naming
    the variable and quoting the raw value. ``source`` is the mapping to read (never the
    process environment, which the caller passes in).
    """
    raw = source.get(ENV_PREFIX + name)
    if raw is None:
        return default
    lowered = raw.strip().lower()
    if lowered in TRUE_WORDS:
        return True
    if lowered in FALSE_WORDS:
        return False
    raise ValueError(f"{ENV_PREFIX}{name} must be a boolean, got {raw!r}")


def parse_fault_injection(raw: str) -> tuple[str, ...]:
    """The fault names of a comma separated list, blanks dropped; an unknown name is refused.

    A typo must fail at startup: a hook that silently matches nothing would look like a passing
    fault-injection test.
    """
    faults: list[str] = []
    for item in raw.split(TIER_LIST_SEPARATOR):
        name = item.strip().lower()
        if not name:
            continue
        if name not in VALID_FAULTS:
            raise ValueError(
                f"{ENV_PREFIX}FAULT_INJECTION: unknown fault {name!r}; known: {VALID_FAULTS}"
            )
        if name not in faults:
            faults.append(name)
    return tuple(faults)


def parse_cidrs(raw: str) -> tuple[str, ...]:
    """Parse a comma-separated CIDR list (blank = none) into canonical text forms."""
    entries = [part.strip() for part in raw.split(LIST_SEPARATOR) if part.strip()]
    try:
        return tuple(str(ipaddress.ip_network(entry, strict=False)) for entry in entries)
    except ValueError as exc:
        raise ValueError(f"not a CIDR list: {raw!r}") from exc


def parse_ports(raw: str) -> tuple[int, ...]:
    """Parse a comma-separated port list; every entry must be 1..65535."""
    ports: list[int] = []
    for part in (piece.strip() for piece in raw.split(LIST_SEPARATOR)):
        if not (part.isascii() and part.isdigit() and 1 <= int(part) <= MAX_PORT):
            raise ValueError(f"not a port list: {raw!r}")
        ports.append(int(part))
    return tuple(ports)


DNS_SINK_PORT = "53"  # the sink serves port 53 only, so ``addr:53`` is the one allowed suffix
DNS_SINK_ADDRESS_VAR = ENV_PREFIX + "EGRESS_DNS_SINK_ADDRESS"


def parse_dns_sink_address(raw: str, variable: str = DNS_SINK_ADDRESS_VAR) -> str:
    """The canonical text of one IPv4 sink address; blank = unset. Anything else is refused.

    ``addr`` and ``addr:53`` are accepted (the sink binds port 53 only; deploy/egress-dns-sink.sh
    takes the same two forms). The egress network is IPv4-only (egress v2 design 4.5), so an
    IPv6 address cannot be a sink. ``variable`` names the environment variable in the error.
    """
    value = raw.strip()
    if not value:
        return ""
    host, sep, port = value.partition(":")
    try:
        if sep and port != DNS_SINK_PORT:
            raise ValueError(port)
        return str(ipaddress.IPv4Address(host))
    except ValueError:
        raise ValueError(
            f"{variable} {value!r} is not a single IPv4 address (optionally with :{DNS_SINK_PORT})"
        ) from None


def brings_own_network_stack(runtime: str) -> bool:
    """True for the runtime families ``check_tier_families`` pins to a tier: runsc and kata.

    Those runtimes run their own kernel and network stack, so Docker's embedded resolver does
    not serve them. Every other runtime name (runc, crun, nvidia, a custom alias, anything
    unrecognised) is treated as sharing the host stack, which is the fail-closed side.
    """
    name = runtime.strip().lower()
    return name.startswith(GVISOR_RUNTIME_PREFIX) or KATA_RUNTIME_MARKER in name


def parse_nameservers(raw: str) -> tuple[str, ...]:
    """Parse a comma-separated IPv4/IPv6 list; blank means no entries.

    Each entry is returned in its canonical text form. A bad entry (empty, not an address, or
    an IPv6 zone id) raises ``ValueError`` naming it, so nothing odd reaches ``resolv.conf``.
    """
    if not raw.strip():
        return ()
    nameservers: list[str] = []
    for part in raw.split(GVISOR_DNS_SEPARATOR):
        entry = part.strip()
        try:
            if "%" in entry:
                raise ValueError(entry)
            nameservers.append(str(ipaddress.ip_address(entry)))
        except ValueError:
            raise ValueError(
                f"{ENV_PREFIX}GVISOR_DNS entry {entry!r} is not an IPv4 or IPv6 address"
            ) from None
    return tuple(nameservers)


def parse_tier_list(raw: str, variable: str) -> tuple[str, ...]:
    """Parse a comma-separated list of isolation tier names; blank means none.

    Duplicates collapse (first position wins). An unknown tier raises ``ValueError`` naming
    the variable, so a typo cannot silently leave a tier remapped or opted out.
    """
    tiers: list[str] = []
    for part in raw.split(TIER_LIST_SEPARATOR):
        tier = part.strip().lower()
        if not tier:
            continue
        if tier not in TIERS:
            raise ValueError(
                f"{ENV_PREFIX}{variable} entry {tier!r} is not a tier;"
                f" valid tiers: {', '.join(TIERS)}"
            )
        if tier not in tiers:
            tiers.append(tier)
    return tuple(tiers)


def is_reserved_env_name(name: str) -> bool:
    """True for names in the server-only ``SANDFORT_`` namespace."""
    return name.upper().startswith(ENV_PREFIX)

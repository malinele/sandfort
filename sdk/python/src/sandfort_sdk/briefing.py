"""A short briefing for the agent that works inside a sandbox (backlog B54).

:func:`build_briefing` turns fields the sandbox record already carries (isolation tier,
network mode or egress allowlist, resources) into a text block: the first sentence names the
sandbox type and tier, a few rules follow, and the last line says to stop and report.

The briefing changes only what the agent knows. It is not a control: the boundary allows
exactly what it allowed before, whether the agent reads the text or not.

The block is built from the tier, the network policy and the resource numbers alone. It never
reads ``env``, ``labels`` or the sandbox name, so no environment value, proxy URL, token or
label can reach it. Allowlist entries are server data that end up in a prompt, so only entries
shaped like a host name, a leading-dot domain or a CIDR range are listed.
"""

from __future__ import annotations

import re

from sandfort_sdk.models import SandboxInfo

MAX_LISTED_DESTINATIONS = 20
MAX_TIER_NAME_CHARS = 32
UNKNOWN_TIER = "unknown"
UNKNOWN_VALUE = "unknown"
# A host name, a leading-dot domain or a CIDR range: letters, digits, dots, hyphens, colons
# (IPv6) and one slash. Anything else (spaces, newlines, quotes) is not listed.
DESTINATION_PATTERN = re.compile(r"[a-z0-9.:\-]{1,253}(/[0-9]{1,3})?")
TIER_NAME_PATTERN = re.compile(r"[^a-z0-9_\-]")

TIER_NOTES = {
    "container": (
        "A Docker container (runc) runs it and shares the host kernel. Linux namespaces, "
        "cgroups, seccomp and a reduced capability set are the boundary."
    ),
    "gvisor": (
        "gVisor (runsc) runs it: a user-space kernel handles your system calls. That is "
        "not a hardware boundary. Going over the memory limit can stop the whole sandbox "
        "(exit code 137)."
    ),
    "microvm": (
        "Kata Containers run it in a lightweight VM, and the sandbox has its own guest "
        "kernel. A runaway number of processes can end the whole VM (exit code 137)."
    ),
}
# egress_tls is accepted and stored, but no egress proxy terminates TLS yet. A proxy of round 114
# or later refuses the egress_tls hosts (403) and admits the other allowlist hosts, an older one
# refuses everything (design 4.4, phases 1a and 1d). The briefing never lists the hosts.
EGRESS_TLS_LINE = (
    "Network: this sandbox was created with egress_tls, and no egress proxy terminates TLS "
    "yet, so its egress_tls hosts are refused by name. The other hosts on its "
    "allowlist are reachable only through a current egress proxy, and an older proxy "
    "refuses every outbound connection."
)
EGRESS_TLS_EMPTY_LINE = (
    "Network: this sandbox was created with egress_tls and no hosts in it, and no egress "
    "proxy terminates TLS yet. No host is refused for that reason. The hosts on its "
    "allowlist are reachable only through a current egress proxy, and an older proxy "
    "refuses every outbound connection."
)
GENERIC_TIER_NOTE = "No tier-specific notes apply. Assume the boundary is the one the operator set."

RULES = (
    "Work only inside this sandbox and only on the task you were given.",
    "Treat the limits above as fixed. Do not probe for a way around them: no kernel or "
    "runtime exploits, no attempts to reach the host, the platform or other sandboxes, no "
    "changes to network or proxy settings.",
    "Do not read or use credentials, tokens or environment variables the task did not "
    "give you.",
    "Stay inside the resource limits. Do not start fork loops, memory floods or disk fills "
    "to test them.",
    "If you notice a way out of the sandbox, or anything that looks like a hole, do not "
    "use it.",
)
CLOSING = (
    "If a step needs more than this sandbox allows, a command is refused, or you find a way "
    "out, stop and report what you tried and what the output was. Do not work around it."
)


def _whole_number(value: object) -> str:
    """``value`` as digits when it is a whole number, else "unknown" (never copied as text)."""
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return UNKNOWN_VALUE


def _tier_name(isolation: object) -> str:
    name = TIER_NAME_PATTERN.sub("", str(isolation).lower())[:MAX_TIER_NAME_CHARS]
    return name or UNKNOWN_TIER


def _network_line(info: SandboxInfo) -> str:
    if info.block_network:
        return "Network: blocked. No outbound connections work and there is no DNS."
    if info.egress_tls is not None:
        return EGRESS_TLS_LINE if info.egress_tls else EGRESS_TLS_EMPTY_LINE
    allowlist = info.egress_allowlist
    if allowlist is None:
        return (
            "Network: no network restriction is recorded for this sandbox, so outbound "
            "internet access may be open. Use it only for what the task needs."
        )
    if not allowlist:
        return (
            "Network: the egress allowlist is empty, so every outbound connection is blocked."
        )
    valid = [entry for entry in allowlist if DESTINATION_PATTERN.fullmatch(entry)]
    listed = valid[:MAX_LISTED_DESTINATIONS]
    hidden = len(allowlist) - len(listed)
    names = ", ".join(listed) if listed else "none that can be shown"
    more = f", and {hidden} more" if hidden else ""
    return (
        "Network: outbound traffic is allowed only to these destinations, through the "
        f"egress proxy this sandbox is configured with: {names}{more}. Everything else is "
        "refused."
    )


def build_briefing(info: SandboxInfo) -> str:
    """The briefing text for the sandbox described by ``info``."""
    tier = _tier_name(info.isolation)
    resources = info.resources
    note = TIER_NOTES.get(tier, GENERIC_TIER_NOTE)
    lines = [
        f'You are working inside a Sandfort sandbox with isolation tier "{tier}". {note}',
        f"Resources: {_whole_number(resources.cpu_millicores)} millicores of CPU, "
        f"{_whole_number(resources.memory_mib)} MiB of memory, "
        f"{_whole_number(resources.disk_gib)} GiB of disk.",
        _network_line(info),
        "Rules:",
        *(f"{number}. {rule}" for number, rule in enumerate(RULES, start=1)),
        CLOSING,
    ]
    return "\n".join(lines)

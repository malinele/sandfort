"""Sandfort MCP tools for the sandbox lifecycle and snapshots."""

from __future__ import annotations

import json
from typing import Any

from sandfort_mcp_core import (
    DESTRUCTIVE,
    HIDDEN_STATES,
    MAX_START_WAIT_S,
    NON_DESTRUCTIVE_WRITE,
    READ_ONLY,
    START_WAIT_TIMEOUT_S,
    ConfigError,
    StrictInt,
    error_text,
    get_client,
    mcp,
    state_json,
)
from sandfort_sdk import EgressTlsRule, SandfortSDKError


@mcp.tool(title="Create sandbox", annotations=NON_DESTRUCTIVE_WRITE)
def create_sandbox(
    name: str | None = None,
    snapshot: str | None = None,
    auto_stop_minutes: StrictInt | None = None,
    auto_delete_minutes: StrictInt | None = None,
    labels: dict[str, str] | None = None,
    block_network: bool | None = None,
    egress_allowlist: list[str] | None = None,
    isolation: str | None = None,
    egress_tls_hosts: list[str] | None = None,
    snapshot_only: bool | None = None,
) -> str:
    """Create a sandbox and wait until it is started. Returns JSON with its id and state.

    Without snapshot the default image is python:3.12-slim (Python and pip, no git). An
    option left as None is not sent and the server decides.
    auto_stop_minutes: idle minutes before the sandbox is stopped (default 15).
    auto_delete_minutes: minutes after a stop before the sandbox is deleted (default -1).
    Both timers take -1 to 525600 and -1 turns a timer off. auto_stop_minutes 0 also
    turns it off. auto_delete_minutes 0 deletes the sandbox at the next scan after any
    stop, stop_sandbox included.
    labels: string keys and values, at most 32. Keys starting with sandfort. are reserved.
    block_network: true blocks all network access.
    egress_allowlist: lowercase host names, leading-dot domains or CIDR ranges the
    sandbox may reach through the egress proxy. An empty list allows no host. A
    non-empty list cannot be combined with block_network true.
    isolation: container, gvisor or microvm. The server refuses a tier it does not offer.
    None uses the tier recorded on the snapshot, else the server default.
    egress_tls_hosts: plain host names to list as egress_tls rules. Each must also be an
    entry of egress_allowlist, never a leading-dot domain or a CIDR range. No proxy
    terminates TLS yet: a proxy of round 114 or later refuses these hosts with 403 and
    admits the other allowlist hosts, a proxy older than round 114 refuses all its traffic.
    The refusal compares the CONNECT name only: another admitted name, a CIDR rule or an
    IP-literal CONNECT, or a different SNI or Host inside an opaque tunnel can reach the
    same server and is not refused.
    Methods and path prefixes need the REST API or the SDK.
    snapshot_only: true makes the server answer 404 NOT_FOUND when snapshot is a name that
    matches no snapshot visible to the key, instead of pulling it as an image reference. It
    needs a server that has the field (a server without it answers 422).
    """
    options: dict[str, Any] = {
        "auto_stop_minutes": auto_stop_minutes,
        "auto_delete_minutes": auto_delete_minutes,
        "labels": labels,
        "block_network": block_network,
        "egress_allowlist": egress_allowlist,
        "isolation": isolation,
        "egress_tls": None
        if egress_tls_hosts is None
        else [EgressTlsRule(host) for host in egress_tls_hosts],
        # Only true is sent, like the SDK: false is the server default and an SDK older than
        # the field (0.1.0b96) raises TypeError on the keyword.
        "snapshot_only": True if snapshot_only else None,
    }
    extra = {key: value for key, value in options.items() if value is not None}
    try:
        sandbox = get_client().create_sandbox(name=name, snapshot=snapshot, **extra)
        return state_json(sandbox)
    except (SandfortSDKError, ConfigError) as exc:
        return error_text(exc)


@mcp.tool(title="Start sandbox", annotations=NON_DESTRUCTIVE_WRITE)
def start_sandbox(
    sandbox_id: str, wait_timeout_seconds: StrictInt = START_WAIT_TIMEOUT_S
) -> str:
    """Start a stopped sandbox and wait until it is started. Returns JSON with id and state.

    wait_timeout_seconds bounds the whole call, from 1 to 600 seconds. When the wait runs
    out an error is returned and the start may still finish later.
    """
    if wait_timeout_seconds <= 0:
        return "error: wait_timeout_seconds must be greater than 0"
    if wait_timeout_seconds > MAX_START_WAIT_S:
        return f"error: wait_timeout_seconds must be at most {MAX_START_WAIT_S}"
    try:
        client = get_client()
        sandbox = client.start(sandbox_id, wait=True, wait_timeout_s=wait_timeout_seconds)
        return state_json(sandbox)
    except (SandfortSDKError, ConfigError) as exc:
        return error_text(exc)


@mcp.tool(title="Stop sandbox", annotations=NON_DESTRUCTIVE_WRITE)
def stop_sandbox(sandbox_id: str) -> str:
    """Stop a sandbox. Returns JSON with its id and state.

    The call does not wait for the stop to finish, so the state may still be stopping.
    list_sandboxes shows when it is stopped.
    """
    try:
        return state_json(get_client().stop(sandbox_id))
    except (SandfortSDKError, ConfigError) as exc:
        return error_text(exc)


@mcp.tool(title="List sandboxes", annotations=READ_ONLY)
def list_sandboxes() -> str:
    """List sandboxes. Returns a JSON array of rows with id, name and state.

    Returns live sandboxes only: destroyed and deleting sandboxes are left out.
    """
    try:
        page = get_client().list_sandboxes()
        rows = [
            {"id": s.id, "name": s.info.name, "state": s.state}
            for s in page.items
            if s.state not in HIDDEN_STATES
        ]
        return json.dumps(rows)
    except (SandfortSDKError, ConfigError) as exc:
        return error_text(exc)


@mcp.tool(title="Delete sandbox", annotations=DESTRUCTIVE)
def delete_sandbox(sandbox_id: str) -> str:
    """Delete a sandbox by id."""
    try:
        get_client().delete(sandbox_id)
        return f"deleted {sandbox_id}"
    except (SandfortSDKError, ConfigError) as exc:
        return error_text(exc)


@mcp.tool(title="Create snapshot", annotations=NON_DESTRUCTIVE_WRITE)
def create_snapshot(sandbox_id: str, name: str) -> str:
    """Create a named snapshot from a sandbox. Returns JSON with the snapshot id and state."""
    try:
        info = get_client().snapshots.create_from_sandbox(sandbox_id, name)
        return json.dumps({"id": info.id, "state": info.state})
    except (SandfortSDKError, ConfigError) as exc:
        return error_text(exc)


NO_BRIEFING_SUPPORT = (
    "error: the installed sandfort-sdk has no briefing support; upgrade sandfort-sdk"
)


@mcp.tool(title="Get sandbox briefing", annotations=READ_ONLY)
def get_sandbox_briefing(sandbox_id: str) -> str:
    """Return a short briefing for the agent about the sandbox it works in.

    The text names the sandbox type and isolation tier, lists the resource and network
    limits recorded for this sandbox, gives a few rules and ends with: stop and report.
    It is built from the sandbox record alone and carries no environment values, proxy
    URLs or tokens. It tells the agent what the limits are. It does not enforce them.
    """
    try:
        from sandfort_sdk.briefing import build_briefing
    except ImportError:
        return NO_BRIEFING_SUPPORT
    try:
        return build_briefing(get_client().get(sandbox_id).info)
    except (SandfortSDKError, ConfigError) as exc:
        return error_text(exc)

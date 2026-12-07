"""Sandfort MCP tools that run code and commands inside a sandbox."""

from __future__ import annotations

from sandfort_mcp_core import (
    DEFAULT_TIMEOUT_S,
    DESTRUCTIVE,
    ConfigError,
    error_text,
    exec_json,
    get_client,
    mcp,
)
from sandfort_sdk import SandfortSDKError


@mcp.tool(title="Run code", annotations=DESTRUCTIVE)
def run_code(
    sandbox_id: str, language: str, code: str, timeout_seconds: int = DEFAULT_TIMEOUT_S
) -> str:
    """Run a code snippet in a sandbox. Returns JSON with exit_code, stdout and stderr."""
    try:
        sandbox = get_client().get(sandbox_id)
        result = sandbox.code_run(language, code, timeout_s=timeout_seconds)
        return exec_json(result)
    except (SandfortSDKError, ConfigError) as exc:
        return error_text(exc)


@mcp.tool(title="Run command", annotations=DESTRUCTIVE)
def run_command(
    sandbox_id: str,
    command: str,
    cwd: str | None = None,
    timeout_seconds: int = DEFAULT_TIMEOUT_S,
) -> str:
    """Run a shell command in a sandbox. Returns JSON with exit_code, stdout and stderr."""
    try:
        sandbox = get_client().get(sandbox_id)
        result = sandbox.process_exec(command, cwd=cwd, timeout_s=timeout_seconds)
        return exec_json(result)
    except (SandfortSDKError, ConfigError) as exc:
        return error_text(exc)

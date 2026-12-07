"""Shared parts of the Sandfort MCP server: configuration, the client holder and helpers.

The tool modules import from here. stdout belongs to the MCP protocol, so every diagnostic
goes to stderr.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Mapping
from pathlib import Path
from types import ModuleType
from typing import Annotated, Any

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "sdk" / "python" / "src"))

from mcp.server.mcpserver import MCPServer  # noqa: E402
from mcp.types import ToolAnnotations  # noqa: E402
from pydantic import Strict  # noqa: E402
from sandfort_sdk import Client  # noqa: E402

# A JSON true must stay a type error, not become the integer 1 (a one minute delete timer).
StrictInt = Annotated[int, Strict()]

# Hints for the MCP host. No tool sets an idempotent or open-world hint.
READ_ONLY = ToolAnnotations(read_only_hint=True)
DESTRUCTIVE = ToolAnnotations(read_only_hint=False, destructive_hint=True)
NON_DESTRUCTIVE_WRITE = ToolAnnotations(read_only_hint=False, destructive_hint=False)

URL_ENV = "SANDFORT_BASE_URL"
KEY_ENV = "SANDFORT_API_KEY"
MAX_DOWNLOAD_BYTES = 1024 * 1024
MAX_BINARY_BYTES = MAX_DOWNLOAD_BYTES
MAX_BASE64_CHARS = 4 * ((MAX_BINARY_BYTES + 2) // 3)
MAX_LIST_ENTRIES = 1000
DEFAULT_TIMEOUT_S = 60
START_WAIT_TIMEOUT_S = 60
MAX_START_WAIT_S = 600
HIDDEN_STATES = frozenset({"destroyed", "deleting"})
UPLOAD_TOO_LARGE = "error: content is over the 1 MiB limit; not uploaded"


class ConfigError(RuntimeError):
    """Required environment configuration is missing."""


def load_config(env: Mapping[str, str] | None = None) -> tuple[str, str]:
    """Return ``(server_url, api_key)`` from the environment or raise ``ConfigError``."""
    source = os.environ if env is None else env
    missing = [name for name in (URL_ENV, KEY_ENV) if not source.get(name)]
    if missing:
        raise ConfigError("missing required environment variable(s): " + ", ".join(missing))
    return source[URL_ENV], source[KEY_ENV]


class ClientHolder:
    """Builds the SDK client on first use; tests replace the entry module's holder."""

    def __init__(self) -> None:
        self._client: Client | None = None

    def get(self) -> Any:
        if self._client is None:
            url, key = load_config()
            self._client = Client(url, key)
        return self._client


mcp = MCPServer("sandfort")

_entry: ModuleType | None = None


def bind_entry(module: ModuleType) -> None:
    """Remember the entry module: its ``HOLDER`` attribute is the one source of the client.

    Tests (and any embedding code) replace ``HOLDER`` on that module, so tools read it there
    at call time instead of keeping a reference of their own.
    """
    global _entry
    _entry = module


def get_client() -> Any:
    """The SDK client from the entry module's holder."""
    if _entry is None:
        raise RuntimeError("sandfort_mcp entry module is not bound")
    return _entry.HOLDER.get()


def log(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


def error_text(exc: Exception) -> str:
    log(f"tool error: {exc}")
    return f"error: {exc}"


def exec_json(result: Any) -> str:
    return json.dumps(
        {
            "exit_code": result.exit_code,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "timed_out": result.timed_out,
        }
    )


def entry_json(entry: Any) -> dict[str, Any]:
    modified = entry.modified_at
    return {
        "name": entry.name,
        "path": entry.path,
        "kind": entry.kind,
        "size_bytes": entry.size_bytes,
        "mode": entry.mode,
        "modified_at": modified.isoformat() if modified is not None else None,
    }


def state_json(sandbox: Any) -> str:
    return json.dumps({"id": sandbox.id, "state": sandbox.state})

"""Standalone stdio MCP server exposing Sandfort sandboxes as tools.

Run: SANDFORT_BASE_URL=http://127.0.0.1:8000 SANDFORT_API_KEY=sf_... \
    .venv/bin/python mcp_server/sandfort_mcp.py

stdout belongs to the MCP protocol; every diagnostic in this package goes to stderr.

This is the entry module. The tools live in ``sandfort_mcp_sandboxes``, ``sandfort_mcp_run``,
``sandfort_mcp_issues`` and ``sandfort_mcp_files``, the shared parts in ``sandfort_mcp_core``.
Importing the tool modules registers their tools on ``mcp``. ``HOLDER`` stays here: tools read
it from this module at call time, so replacing ``sandfort_mcp.HOLDER`` swaps the client for
every tool.
"""

from __future__ import annotations

import base64  # noqa: F401  (part of this module's namespace, tests patch it through here)
import sys
from typing import Any

from sandfort_mcp_core import (  # noqa: F401
    DEFAULT_TIMEOUT_S,
    HIDDEN_STATES,
    KEY_ENV,
    MAX_BASE64_CHARS,
    MAX_BINARY_BYTES,
    MAX_DOWNLOAD_BYTES,
    MAX_LIST_ENTRIES,
    MAX_START_WAIT_S,
    START_WAIT_TIMEOUT_S,
    UPLOAD_TOO_LARGE,
    URL_ENV,
    ClientHolder,
    ConfigError,
    StrictInt,
    bind_entry,
    load_config,
    log,
    mcp,
)
from sandfort_mcp_files import (  # noqa: F401
    delete_path,
    download_binary_file,
    download_text_file,
    list_directory,
    make_directory,
    stat_path,
    upload_binary_file,
    upload_text_file,
)
from sandfort_mcp_issues import list_sandbox_issues, report_sandbox_issue  # noqa: F401
from sandfort_mcp_run import run_code, run_command  # noqa: F401
from sandfort_mcp_sandboxes import (  # noqa: F401
    create_sandbox,
    create_snapshot,
    delete_sandbox,
    get_sandbox_briefing,
    list_sandboxes,
    start_sandbox,
    stop_sandbox,
)

HOLDER: Any = ClientHolder()
bind_entry(sys.modules[__name__])


def main() -> None:
    try:
        load_config()
    except ConfigError as exc:
        log(f"sandfort-mcp: {exc}")
        raise SystemExit(2) from exc
    mcp.run("stdio")


if __name__ == "__main__":
    main()

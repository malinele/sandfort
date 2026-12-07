"""Sandfort MCP tools that move files and list directories inside a sandbox."""

from __future__ import annotations

import base64
import binascii
import json

from sandfort_mcp_core import (
    DESTRUCTIVE,
    MAX_BASE64_CHARS,
    MAX_BINARY_BYTES,
    MAX_DOWNLOAD_BYTES,
    MAX_LIST_ENTRIES,
    NON_DESTRUCTIVE_WRITE,
    READ_ONLY,
    UPLOAD_TOO_LARGE,
    ConfigError,
    entry_json,
    error_text,
    get_client,
    mcp,
)
from sandfort_sdk import InvalidResponseError, SandfortSDKError

OVER_LIMIT_NOTE = "is over the 1 MiB limit; not returned"


def over_limit_text(path: str) -> str:
    return f"error: {path} {OVER_LIMIT_NOTE}"


def stopped_at_cap(exc: InvalidResponseError) -> bool:
    """True when the SDK stopped the read at the cap (``max_bytes``), not for another reason."""
    return f"larger than max_bytes ({MAX_DOWNLOAD_BYTES})" in str(exc)


@mcp.tool(title="Upload text file", annotations=DESTRUCTIVE)
def upload_text_file(sandbox_id: str, path: str, content: str) -> str:
    """Write text content (UTF-8) to a file path inside a sandbox, replacing any existing file.

    Content over 1 MiB of UTF-8 bytes (not characters) is refused before any request.
    """
    data = content.encode("utf-8")
    if len(data) > MAX_BINARY_BYTES:
        return UPLOAD_TOO_LARGE
    try:
        sandbox = get_client().get(sandbox_id)
        sandbox.fs.upload_file(path, data)
        return f"uploaded {len(data)} bytes to {path}"
    except (SandfortSDKError, ConfigError) as exc:
        return error_text(exc)


@mcp.tool(title="Download text file", annotations=READ_ONLY)
def download_text_file(sandbox_id: str, path: str) -> str:
    """Read a UTF-8 text file from a sandbox. Files over 1 MiB are refused."""
    try:
        sandbox = get_client().get(sandbox_id)
        data = sandbox.fs.read_bytes(path, max_bytes=MAX_DOWNLOAD_BYTES)
    except InvalidResponseError as exc:
        return over_limit_text(path) if stopped_at_cap(exc) else error_text(exc)
    except (SandfortSDKError, ConfigError) as exc:
        return error_text(exc)
    if len(data) > MAX_DOWNLOAD_BYTES:  # backstop: the read above already stops at the cap
        return f"error: {path} is {len(data)} bytes, over the 1 MiB limit; not returned"
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return f"error: {path} is not valid UTF-8 text"


@mcp.tool(title="List directory", annotations=READ_ONLY)
def list_directory(sandbox_id: str, path: str = "/") -> str:
    """List a directory in a sandbox. Returns JSON with path, entries and truncated.

    Each entry has name, path, kind, size_bytes, mode and modified_at. At most 1000
    entries are returned; when truncated is true the rest is left out.
    """
    try:
        sandbox = get_client().get(sandbox_id)
        listing = sandbox.fs.list_dir(path)
        entries = [entry_json(e) for e in listing.entries[:MAX_LIST_ENTRIES]]
        truncated = len(listing.entries) > MAX_LIST_ENTRIES
        return json.dumps({"path": listing.path, "entries": entries, "truncated": truncated})
    except (SandfortSDKError, ConfigError) as exc:
        return error_text(exc)


@mcp.tool(title="Describe path", annotations=READ_ONLY)
def stat_path(sandbox_id: str, path: str) -> str:
    """Describe one file, directory or symlink in a sandbox. Returns a JSON entry."""
    try:
        sandbox = get_client().get(sandbox_id)
        return json.dumps(entry_json(sandbox.fs.stat(path)))
    except (SandfortSDKError, ConfigError) as exc:
        return error_text(exc)


@mcp.tool(title="Make directory", annotations=NON_DESTRUCTIVE_WRITE)
def make_directory(sandbox_id: str, path: str, parents: bool = True) -> str:
    """Create a directory in a sandbox, with missing parents by default.

    Returns JSON with path and created.
    """
    try:
        sandbox = get_client().get(sandbox_id)
        result = sandbox.fs.mkdir(path, parents=parents)
        return json.dumps({"path": result.path, "created": result.created})
    except (SandfortSDKError, ConfigError) as exc:
        return error_text(exc)


@mcp.tool(title="Delete path", annotations=DESTRUCTIVE)
def delete_path(sandbox_id: str, path: str, recursive: bool = False) -> str:
    """Delete a file or directory in a sandbox. Returns JSON with path and deleted.

    recursive=True removes a whole directory tree; use it with care.
    """
    try:
        sandbox = get_client().get(sandbox_id)
        result = sandbox.fs.delete(path, recursive=recursive)
        return json.dumps({"path": result.path, "deleted": result.deleted})
    except (SandfortSDKError, ConfigError) as exc:
        return error_text(exc)


@mcp.tool(title="Upload binary file", annotations=DESTRUCTIVE)
def upload_binary_file(
    sandbox_id: str, path: str, content_base64: str, overwrite: bool = True
) -> str:
    """Write base64-encoded bytes to a file path inside a sandbox.

    Content over 1 MiB (decoded) is refused. An existing file is replaced unless
    overwrite is false.
    """
    if len(content_base64) > MAX_BASE64_CHARS:
        return UPLOAD_TOO_LARGE
    try:
        data = base64.b64decode(content_base64, validate=True)
    except binascii.Error:
        return "error: content_base64 is not valid base64"
    if len(data) > MAX_BINARY_BYTES:
        return UPLOAD_TOO_LARGE
    try:
        sandbox = get_client().get(sandbox_id)
        sandbox.fs.upload_file(path, data, overwrite=overwrite)
        return f"uploaded {len(data)} bytes to {path}"
    except (SandfortSDKError, ConfigError) as exc:
        return error_text(exc)


@mcp.tool(title="Download binary file", annotations=READ_ONLY)
def download_binary_file(sandbox_id: str, path: str) -> str:
    """Read a file from a sandbox as base64. Files over 1 MiB are refused.

    Returns JSON with path, size_bytes and content_base64; base64 inflates the
    output by about a third.
    """
    try:
        sandbox = get_client().get(sandbox_id)
        data = sandbox.fs.read_bytes(path, max_bytes=MAX_DOWNLOAD_BYTES)
    except InvalidResponseError as exc:
        return over_limit_text(path) if stopped_at_cap(exc) else error_text(exc)
    except (SandfortSDKError, ConfigError) as exc:
        return error_text(exc)
    if len(data) > MAX_DOWNLOAD_BYTES:  # backstop: the read above already stops at the cap
        return f"error: {path} is {len(data)} bytes, over the 1 MiB limit; not returned"
    encoded = base64.b64encode(data).decode("ascii")
    return json.dumps({"path": path, "size_bytes": len(data), "content_base64": encoded})

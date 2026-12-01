"""The head state of ``audit verify-head``: ``--save-head``, ``--since-head`` and ``--max-age``.

``--save-head FILE`` keeps the head of a verified export (row id, entry hash, ``signed_at`` and
the head's org). A later run passes that file as ``--since-head FILE`` and the new export must
still hold that row with that hash, dated no earlier than the saved head. ``--max-age`` is a
duration (seconds, or a number with ``s``, ``m``, ``h`` or ``d``).
"""

import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from sandfort_sdk.audit_head import HeadVerification
from sandfort_sdk.audit_since_head import MAX_AGE_LIMIT_S, SinceHead, check_max_age

from sandfort_cli.output import CliError, shown
from sandfort_cli.sanitise import caller_key

STATE_TYPE = "audit_head_state"
MAX_STATE_BYTES = 64 * 1024
UNIT_SECONDS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}
DURATION = re.compile(r"(\d+(?:\.\d+)?)([smhd]?)")
BAD_MAX_AGE = "--max-age must be a positive duration: seconds, or a number with s, m, h or d (15m)"


def parse_max_age(text: str) -> float:
    """``--max-age`` in seconds; ``ValueError`` for anything that is not a positive duration."""
    match = DURATION.fullmatch(text.strip())
    if match is None:
        raise ValueError(BAD_MAX_AGE)
    seconds = float(match.group(1)) * UNIT_SECONDS[match.group(2)]
    if not 0 < seconds <= MAX_AGE_LIMIT_S:
        raise ValueError(BAD_MAX_AGE)
    check_max_age(seconds)
    return seconds


def max_age_option(text: str | None) -> float | None:
    """``--max-age`` in seconds, or ``None`` without the option; a usage error when bad."""
    if text is None:
        return None
    try:
        return parse_max_age(text)
    except ValueError:
        raise CliError(BAD_MAX_AGE, client=True) from None


def _read_state(path: Path) -> Any:
    name = shown(str(path), caller_key())
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_STATE_BYTES + 1)
    except FileNotFoundError:
        raise CliError(f"--since-head: no such file: {name}", client=True) from None
    except OSError as exc:
        raise CliError(
            f"--since-head: cannot read {name}: {type(exc).__name__}", client=True
        ) from None
    if len(raw) > MAX_STATE_BYTES:
        raise CliError(f"--since-head: {name} is not a saved head (too large)", client=True)
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        raise CliError(
            f"--since-head: {name} is not a saved head (not JSON)", client=True
        ) from None


def load_since_head(path: Path) -> SinceHead:
    """The head saved by ``--save-head``; a usage error when the file is missing or is not one."""
    data = _read_state(path)
    try:
        return SinceHead.from_dict(data)
    except ValueError:
        name = shown(str(path), caller_key())
        raise CliError(
            f"--since-head: {name} is not a saved head (it needs row_id, entry_hash and "
            "signed_at; save one with --save-head)",
            client=True,
        ) from None


def save_head(path: Path, result: HeadVerification) -> None:
    """Write the head of a passing ``result`` to ``path``, replacing it atomically.

    A usage error when the file cannot be written; the old file is then left as it was.
    """
    since = SinceHead.from_verification(result)
    document = {"type": STATE_TYPE, **since.to_dict(), "org_id": result.org_id}
    name = shown(str(path), caller_key())
    directory = path.parent
    tmp_name: str | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(dir=directory, prefix=".audit-head-", suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(document, sort_keys=True, indent=2) + "\n")
        Path(tmp_name).replace(path)
    except OSError as exc:
        if tmp_name is not None:
            Path(tmp_name).unlink(missing_ok=True)
        raise CliError(
            f"--save-head: cannot write {name}: {type(exc).__name__}", client=True
        ) from None


def saved_line(path: Path, result: HeadVerification) -> str:
    """The stderr line after a saved head."""
    return (
        f"saved head to {shown(str(path), caller_key())} (row {shown(result.row_id, caller_key())})"
    )

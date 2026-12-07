"""``audit-heads``: one signed head line per org, to keep the chain head outside the database.

``audit-verify --head FILE`` proves the live chain still reaches every head in FILE, which
detects truncation and replacement of rows after the head was taken. A head kept only in the
database proves nothing, so the operator copies it somewhere the database writer cannot reach.
This command prints the same ``audit_head`` trailer that ``audit-export`` writes, one per org,
without exporting any row. With ``--append FILE`` it adds the lines to FILE instead, skipping an
org whose newest head in FILE already names the same row and hash, so a cron job that runs
often grows the file only when the chain grew.

The command opens no connection except to the database it reads, and it never sends the heads
to a network service: moving the file to object storage or another host is the operator's job.
It needs ``SANDFORT_AUDIT_CHAIN_KEY`` (a head cannot be signed without it) and signs with
``SANDFORT_AUDIT_SIGNING_KEY`` when that is set. ``admin_cli`` registers this command.
"""

import asyncio
import errno
import json
import os
import stat
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Annotated, NamedTuple

import typer

from sandfort.config import Settings
from sandfort.db.engine import create_engine, create_session_factory
from sandfort.db.repositories.ports import ChainedAuditEvent, UnitOfWorkPort
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.errors import SandfortError, ValidationFailed
from sandfort.services.audit_chain import ChainPolicy, export_line, parse_heads
from sandfort.services.audit_chain_head import HEAD_TYPE, export_trailer
from sandfort.services.audit_export_digest import ExportDigest

EXIT_NO_KEY = 2  # no chain key: the command line cannot be satisfied, like a usage error
EXIT_FAILED = 1
FILE_MODE = 0o600
PAGE_SIZE = 500
MAX_LINE_BYTES = 1_048_576  # a head line is about 600 bytes, so a longer line is not a head
GROUP_OTHER_BITS = 0o077
NO_KEY_MESSAGE = "SANDFORT_AUDIT_CHAIN_KEY is not set, so no head can be signed"


class OrgHead(NamedTuple):
    """One org's head line and the row and hash it names."""

    org_id: str
    row_id: str
    entry_hash: str
    line: str


async def _org_rows(uow: UnitOfWorkPort, org_id: str) -> AsyncIterator[ChainedAuditEvent]:
    cursor: str | None = None
    while True:
        page = await uow.audit.list_chained(org_id, cursor=cursor, limit=PAGE_SIZE)
        for row in page:
            yield row
        if len(page) < PAGE_SIZE:
            return
        cursor = page[-1].event.id


async def collect_heads(settings: Settings, key: bytes) -> list[OrgHead]:
    """The signed head of every org that has a keyed newest row, in org id order.

    The head binds the org's whole chain (row count, first row and SHA-256 of every export
    line), as ``audit-export`` does, so a run reads every row once. An org with no row, or whose
    newest row holds no hash (a row from before the chain), has no head and is skipped.
    """
    signer = settings.audit_signer()
    engine = create_engine(settings)
    found: list[OrgHead] = []
    try:
        async with UnitOfWork(create_session_factory(engine)) as uow:
            for org_id in sorted(await uow.audit.org_ids()):
                last: ChainedAuditEvent | None = None
                digest = ExportDigest()
                async for row in _org_rows(uow, org_id):
                    digest.add(row.event.id, export_line(row) + "\n")
                    last = row
                if last is None or last.entry_hash is None:
                    continue
                line = export_trailer(
                    key, org_id, last, digest.binding().row_count, (), signer, digest.binding()
                )
                found.append(OrgHead(org_id, last.event.id, last.entry_hash, line))
    finally:
        await engine.dispose()
    return found


def _open_regular(path: Path, flags: int, mode: int = FILE_MODE) -> int:
    """Open ``path`` and return the descriptor, or raise ``ValidationFailed``.

    A symbolic link, a FIFO or other special file and a file with more than one hard link are
    refused, so a cron job cannot be steered into another file or blocked on a pipe. The open
    never blocks. A file the current user owns that is readable or writable by others is set to
    mode 600, as a file this command creates. Another user's file with loose bits is refused.
    """
    try:
        descriptor = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, mode)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValidationFailed(f"{path} is a symbolic link") from None
        raise
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise ValidationFailed(f"{path} is not a regular file")
        if info.st_nlink != 1:
            raise ValidationFailed(f"{path} has more than one hard link")
        if info.st_mode & GROUP_OTHER_BITS:
            if info.st_uid != os.geteuid():
                raise ValidationFailed(f"{path} is open to other users and is not yours")
            os.fchmod(descriptor, FILE_MODE)
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _read_existing(path: Path) -> tuple[dict[str, tuple[str, str]], bool]:
    """The newest ``(row_id, hash)`` per org in ``path`` and whether it ends without a newline.

    The file is read one line at a time and only the newest head of each org is kept, so memory
    does not grow with the file. A missing file is empty. A line longer than ``MAX_LINE_BYTES``
    or not JSON raises ``ValueError``, as does a head with a missing field.
    """
    try:
        descriptor = _open_regular(path, os.O_RDONLY)
    except FileNotFoundError:
        return {}, False
    newest: dict[str, tuple[str, str]] = {}
    last = ""
    with os.fdopen(descriptor, encoding="utf-8", newline="") as handle:
        number = 0
        while line := handle.readline(MAX_LINE_BYTES + 1):
            number += 1
            if len(line) > MAX_LINE_BYTES:
                raise ValueError(f"audit head file: line {number} is longer than the cap")
            last = line
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except ValueError:
                raise ValueError(f"audit head file: line {number} is not JSON") from None
            if not isinstance(record, dict) or record.get("type") != HEAD_TYPE:
                continue
            try:
                head = parse_heads([line])[0]
            except ValueError as exc:
                raise ValueError(str(exc).replace("on line 1 ", f"on line {number} ")) from None
            newest[head.org_id] = (head.row_id, head.entry_hash)
    return newest, bool(last) and not last.endswith("\n")


def _new_heads(found: list[OrgHead], newest: dict[str, tuple[str, str]]) -> list[OrgHead]:
    """The heads whose row and hash differ from the newest head of that org already in the file."""
    return [item for item in found if newest.get(item.org_id) != (item.row_id, item.entry_hash)]


def _append(path: Path, lines: list[str], needs_newline: bool) -> None:
    descriptor = _open_regular(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT)
    with os.fdopen(descriptor, "a", encoding="utf-8", newline="") as handle:
        handle.write(("\n" if needs_newline else "") + "".join(f"{line}\n" for line in lines))


def audit_heads_command(
    append: Annotated[
        Path | None,
        typer.Option(
            "--append",
            help="Append the heads to this file (created with mode 600) instead of printing them.",
        ),
    ] = None,
) -> None:
    """Print one signed audit head line per org, or append the new ones to a file.

    The lines are the trailers audit-export writes, so audit-verify --head FILE accepts them. An
    org whose newest head in FILE names the same row and hash is not appended again. Needs
    SANDFORT_AUDIT_CHAIN_KEY (exit 2 without it). It never sends the heads to a network service.
    """
    try:
        settings = Settings.from_env()
        key = ChainPolicy.from_settings(settings).key
        if key is None:
            typer.echo(f"error: {NO_KEY_MESSAGE}", err=True)
            raise typer.Exit(code=EXIT_NO_KEY)
        found = asyncio.run(collect_heads(settings, key))
        if append is None:
            for item in found:
                typer.echo(item.line)
            return
        newest, needs_newline = _read_existing(append)
        fresh = _new_heads(found, newest)
        if fresh:
            _append(append, [item.line for item in fresh], needs_newline)
    except (SandfortError, ValueError, OSError) as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=EXIT_FAILED) from exc
    typer.echo(f"appended {len(fresh)} of {len(found)} head(s) to {append}", err=True)


def register(app: typer.Typer) -> None:
    app.command("audit-heads")(audit_heads_command)

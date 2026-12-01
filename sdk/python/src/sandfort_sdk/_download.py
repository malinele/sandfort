"""Write a streamed response body to a local file (shared by snapshot and volume export).

The body goes to a temporary file in the target's directory (mode 0600, as ``mkstemp`` makes it)
and is flushed, synced and renamed over the target only after the last byte arrived. A failed
download removes only the temporary file, so a file that was already at ``target`` survives.
``os.replace`` swaps the directory entry, so a symlink at ``target`` is replaced by the new file
and the file it pointed to is never written through.

A target that exists and is not a regular file (``/dev/null``, ``/dev/stdout``, a FIFO such as
``>(docker load)``) is written in place, as before: renaming over it would replace the device
or the pipe with a file. A directory target fails before any byte is read.
"""

import asyncio
import os
import stat
import tempfile
from pathlib import Path
from typing import BinaryIO

from sandfort_sdk._transport import AsyncByteStream, ByteStream


def _open_target(target: Path) -> tuple[BinaryIO, Path | None]:
    """The file object to write and its temporary path (``None`` when written in place)."""
    try:
        mode = os.stat(target).st_mode
    except FileNotFoundError:
        mode = stat.S_IFREG
    if stat.S_ISDIR(mode):
        raise IsADirectoryError(f"export target is a directory: {target}")
    if not stat.S_ISREG(mode):
        return open(target, "wb"), None
    fd, name = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.", suffix=".part")
    try:
        return os.fdopen(fd, "wb"), Path(name)
    except BaseException:
        os.close(fd)
        Path(name).unlink(missing_ok=True)
        raise


def _commit(out: BinaryIO, temp: Path | None, target: Path) -> None:
    out.flush()
    if temp is None:
        out.close()
        return
    os.fsync(out.fileno())
    out.close()
    os.replace(temp, target)


def _discard(out: BinaryIO, temp: Path | None) -> None:
    try:
        out.close()
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def save_stream(stream: ByteStream, target: Path) -> int:
    """Write the stream to ``target`` atomically; a failed download leaves ``target`` as it was."""
    written = 0
    out, temp = _open_target(target)
    try:
        for chunk in stream:
            out.write(chunk)
            written += len(chunk)
        _commit(out, temp, target)
    except BaseException:
        _discard(out, temp)
        raise
    return written


async def asave_stream(stream: AsyncByteStream, target: Path) -> int:
    """Async :func:`save_stream`; blocking file calls run in a worker thread."""
    written = 0
    out, temp = await asyncio.to_thread(_open_target, target)
    try:
        async for chunk in stream:
            await asyncio.to_thread(out.write, chunk)
            written += len(chunk)
        await asyncio.to_thread(_commit, out, temp, target)
    except BaseException:
        await asyncio.to_thread(_discard, out, temp)
        raise
    return written

"""Read a streamed download into memory with an optional size cap (``fs.read_bytes``, B77)."""

from sandfort_sdk._transport import AsyncByteStream, ByteStream
from sandfort_sdk.exceptions import InvalidResponseError


def check_max_bytes(max_bytes: int | None) -> None:
    if max_bytes is None:
        return
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise ValueError(f"max_bytes must be a positive integer, got {max_bytes!r}")


def _too_large(path: str, max_bytes: int) -> InvalidResponseError:
    return InvalidResponseError(f"{path!r} is larger than max_bytes ({max_bytes})")


def read_limited(stream: ByteStream, path: str, max_bytes: int | None) -> bytes:
    """Drain ``stream``; stop and release it once more than ``max_bytes`` bytes arrived."""
    if max_bytes is None:
        return stream.read_bytes()
    parts: list[bytes] = []
    total = 0
    with stream:
        for chunk in stream:
            total += len(chunk)
            if total > max_bytes:
                raise _too_large(path, max_bytes)
            parts.append(chunk)
    return b"".join(parts)


async def aread_limited(stream: AsyncByteStream, path: str, max_bytes: int | None) -> bytes:
    """Async :func:`read_limited`."""
    if max_bytes is None:
        return await stream.read_bytes()
    parts: list[bytes] = []
    total = 0
    async with stream:
        async for chunk in stream:
            total += len(chunk)
            if total > max_bytes:
                raise _too_large(path, max_bytes)
            parts.append(chunk)
    return b"".join(parts)

"""Server-sent-events decoder with bounded memory (moved out of ``process.py``, B77).

The decoder holds at most one unfinished line and the data of one unfinished event; each is
capped at :data:`MAX_PENDING_BYTES` (the TypeScript SDK has the same bound). Every chunk is
scanned once, so the cost is linear however the stream is split into chunks.
"""

from dataclasses import dataclass

from sandfort_sdk.exceptions import InvalidResponseError

# 8 MiB: the cap on a pending line and on the pending data of one event.
MAX_PENDING_BYTES = 8 * 1024 * 1024
_LF = b"\n"


@dataclass(frozen=True, slots=True)
class SseFrame:
    event: str
    data: str
    id: str | None = None


def _line_too_long() -> InvalidResponseError:
    return InvalidResponseError(f"an event-stream line is longer than {MAX_PENDING_BYTES} bytes")


class SseDecoder:
    """Incremental server-sent-events decoder over raw body bytes.

    Lines are split on ``\\n`` only (a trailing ``\\r`` is dropped): JSON payloads may hold
    U+2028 or U+0085, which a generic ``splitlines`` would wrongly treat as line breaks.
    Comment lines (keepalives) are skipped; a blank line dispatches the pending frame.
    A line, or the data of one event, above :data:`MAX_PENDING_BYTES` raises
    ``InvalidResponseError`` and drops what was buffered.
    """

    def __init__(self) -> None:
        self._parts: list[bytes] = []
        self._part_bytes = 0
        self._event: str | None = None
        self._id: str | None = None
        self._data: list[str] = []
        self._data_bytes = 0

    def pending_bytes(self) -> int:
        """Bytes buffered for the unfinished line and the unfinished event."""
        return self._part_bytes + self._data_bytes

    def feed(self, chunk: bytes) -> list[SseFrame]:
        try:
            return self._feed(chunk)
        except InvalidResponseError:
            self._reset()
            raise

    def _feed(self, chunk: bytes) -> list[SseFrame]:
        frames: list[SseFrame] = []
        start = 0
        while True:
            end = chunk.find(_LF, start)
            if end < 0:
                break
            frame = self._line(self._take_line(chunk[start:end]))
            if frame is not None:
                frames.append(frame)
            start = end + 1
        self._keep(chunk[start:])
        return frames

    def _take_line(self, tail: bytes) -> str:
        """The whole line ending at ``tail``: the pieces kept so far plus ``tail``."""
        raw = b"".join((*self._parts, tail)) if self._parts else tail
        self._parts = []
        self._part_bytes = 0
        if len(raw) > MAX_PENDING_BYTES:
            raise _line_too_long()
        return raw.removesuffix(b"\r").decode("utf-8", errors="replace")

    def _keep(self, piece: bytes) -> None:
        """Remember the unfinished start of the next line."""
        if not piece:
            return
        self._part_bytes += len(piece)
        if self._part_bytes > MAX_PENDING_BYTES:
            raise _line_too_long()
        self._parts.append(piece)

    def _line(self, line: str) -> SseFrame | None:
        if not line:
            return self._dispatch()
        if line.startswith(":"):
            return None
        name, _, value = line.partition(":")
        value = value.removeprefix(" ")
        if name == "event":
            self._event = value
        elif name == "data":
            self._add_data(value)
        elif name == "id":
            self._id = value
        return None

    def _add_data(self, value: str) -> None:
        self._data_bytes += len(value.encode("utf-8", errors="replace")) + 1
        if self._data_bytes > MAX_PENDING_BYTES:
            raise InvalidResponseError(
                f"the data of one event-stream event is longer than {MAX_PENDING_BYTES} bytes"
            )
        self._data.append(value)

    def _dispatch(self) -> SseFrame | None:
        frame: SseFrame | None = None
        if self._data:
            frame = SseFrame(self._event or "message", "\n".join(self._data), self._id)
        self._event, self._id, self._data, self._data_bytes = None, None, [], 0
        return frame

    def _reset(self) -> None:
        self._parts, self._part_bytes = [], 0
        self._event, self._id, self._data, self._data_bytes = None, None, [], 0

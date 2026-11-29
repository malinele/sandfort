"""The idle bound of an open preview stream or websocket (B33, ``preview_idle_timeout_s``).

A response body is idle when the upstream sends no byte for the bound: :func:`next_chunk`
waits for one chunk at most that long. A websocket bridge is idle when no data message crosses
it in either direction for the bound: :class:`IdleWatch` is touched by every data message
(``receiving`` for the client's, ``sending`` for the upstream's), and ``run`` returns once the
bridge has been quiet that long. Pings and pongs are not data messages, so they do not count.
A bound of 0 is no bound.
"""

import contextlib
from collections.abc import AsyncIterator

import anyio
from starlette.types import Message, Receive, Send

WS_GOING_AWAY = 1001


async def next_chunk(chunks: AsyncIterator[bytes], idle_s: float) -> bytes | None:
    """The next chunk, ``None`` at the end, ``TimeoutError`` after ``idle_s`` seconds of silence."""
    with anyio.fail_after(idle_s or None):
        return await anext(chunks, None)


class IdleWatch:
    """Tracks the last data message of one websocket bridge."""

    def __init__(self, idle_s: float) -> None:
        self._idle_s = idle_s
        self._last = anyio.current_time()
        self.expired = False

    def touch(self) -> None:
        self._last = anyio.current_time()

    def receiving(self, receive: Receive) -> Receive:
        async def watched() -> Message:
            message = await receive()
            if message["type"] == "websocket.receive":
                self.touch()
            return message

        return watched

    def sending(self, send: Send) -> Send:
        async def watched(message: Message) -> None:
            if message["type"] == "websocket.send":
                self.touch()
            await send(message)
            self.touch()

        return watched

    async def run(self) -> None:
        """Return, with ``expired`` set, once the bridge was quiet for the bound."""
        if not self._idle_s:
            await anyio.sleep_forever()
        while (left := self._last + self._idle_s - anyio.current_time()) > 0:
            await anyio.sleep(left)
        self.expired = True


async def close_idle(send: Send) -> None:
    """Close the client side of an idle bridge with 1001, unless the client is gone already."""
    with contextlib.suppress(OSError):
        await send({"type": "websocket.close", "code": WS_GOING_AWAY})

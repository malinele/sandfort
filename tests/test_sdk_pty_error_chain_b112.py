"""B112: a pty websocket that closes after connect leaves no websockets error in the chain."""

import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python" / "src"))

import pytest  # noqa: E402
from sandfort_sdk import TransportError  # noqa: E402
from sandfort_sdk.pty import AsyncPtySession, PtySession  # noqa: E402
from websockets.exceptions import ConnectionClosedError, ConnectionClosedOK  # noqa: E402


def closed() -> ConnectionClosedError:
    return ConnectionClosedError(None, None)


class SyncSocket:
    close_code = None

    def recv(self) -> bytes:
        raise closed()

    def send(self, data: bytes) -> None:
        raise closed()


class AsyncSocket:
    close_code = None

    async def recv(self) -> bytes:
        raise closed()

    async def send(self, data: bytes) -> None:
        raise closed()


def assert_clean(error: BaseException) -> None:
    assert isinstance(error, TransportError)
    assert error.__cause__ is None
    assert error.__context__ is None
    assert error.cause_type == "ConnectionClosedError"


def test_sync_iteration_and_send_leave_no_chain() -> None:
    session = PtySession(None, "pty_1", SyncSocket())  # type: ignore[arg-type]
    with pytest.raises(TransportError) as read:
        next(iter(session))
    with pytest.raises(TransportError) as sent:
        session.send_bytes(b"x")
    assert_clean(read.value)
    assert_clean(sent.value)


def test_async_iteration_and_send_leave_no_chain() -> None:
    session = AsyncPtySession(None, "pty_1", AsyncSocket())  # type: ignore[arg-type]

    async def read() -> None:
        async for _ in session:
            pass

    with pytest.raises(TransportError) as got:
        asyncio.run(read())
    with pytest.raises(TransportError) as sent:
        asyncio.run(session.send_bytes(b"x"))
    assert_clean(got.value)
    assert_clean(sent.value)


class NormalCloseSyncSocket:
    close_code = None

    def send(self, data: bytes) -> None:
        raise ConnectionClosedOK(None, None)


class NormalCloseAsyncSocket:
    close_code = None

    async def send(self, data: bytes) -> None:
        raise ConnectionClosedOK(None, None)


def assert_normal_close_send(error: BaseException) -> None:
    # A normal close ends reading quietly, but a send after it is an error: the generic
    # "closed" TransportError, named after the websockets error that is not kept in a chain.
    assert isinstance(error, TransportError)
    assert error.cause_type == "ConnectionClosedOK"
    assert error.__cause__ is None
    assert error.__context__ is None
    assert "closed" in str(error)


def test_sync_send_after_a_normal_close_names_the_cause_type_and_leaves_no_chain() -> None:
    session = PtySession(None, "pty_1", NormalCloseSyncSocket())  # type: ignore[arg-type]
    with pytest.raises(TransportError) as sent:
        session.send_bytes(b"x")
    assert_normal_close_send(sent.value)


def test_async_send_after_a_normal_close_names_the_cause_type_and_leaves_no_chain() -> None:
    session = AsyncPtySession(None, "pty_1", NormalCloseAsyncSocket())  # type: ignore[arg-type]
    with pytest.raises(TransportError) as sent:
        asyncio.run(session.send_bytes(b"x"))
    assert_normal_close_send(sent.value)

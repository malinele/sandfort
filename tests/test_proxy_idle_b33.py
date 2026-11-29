"""Round 107 (B33): an idle preview stream or websocket is closed after ``preview_idle_timeout_s``.

Idle means no byte from the upstream for a response body, and no data message in either
direction for a websocket bridge. Activity in one direction keeps the bridge open. A timeout
of 0 turns the bound off. Rounds 101 and 103 added the concurrency caps, this is the time bound.
"""

import asyncio
from collections.abc import AsyncIterator
from dataclasses import replace
from pathlib import Path
from typing import Any

import httpx
import pytest
from tests.test_proxy import LOOPBACK, SETTINGS, TIMEOUT_S, AsgiWebSocket, World, host_for
from tests.test_proxy_caps_b33 import HoldingTransport, RawRequest, status
from websockets.asyncio.server import ServerConnection, serve

from sandfort.config import Settings
from sandfort.proxy.app import create_proxy_app
from sandfort.proxy.limits import PreviewLimits

IDLE_S = 0.3
PAST_IDLE_S = IDLE_S * 2
ROOT = Path(__file__).resolve().parents[1]
WS_GOING_AWAY = 1001


class SilentStream(httpx.AsyncByteStream):
    """One chunk, then nothing and no end, like a dev server that hangs."""

    def __init__(self) -> None:
        self.closed = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield b"first"
        await asyncio.Event().wait()

    async def aclose(self) -> None:
        self.closed = True


class StreamTransport(HoldingTransport):
    def __init__(self) -> None:
        super().__init__()
        self.silent: list[SilentStream] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/silent":
            self.silent.append(SilentStream())
            return httpx.Response(200, stream=self.silent[-1])
        return await super().handle_async_request(request)


def idle_proxy(world: World, client: httpx.AsyncClient, idle_s: float) -> Any:
    settings = replace(
        SETTINGS, preview_max_concurrent_per_sandbox=1, preview_idle_timeout_s=idle_s
    )
    return create_proxy_app(
        settings, tokens=world.tokens, lookup=world.lookup, driver=world.driver, http_client=client
    )


@pytest.fixture
def world() -> World:
    return World()


@pytest.fixture
def transport() -> StreamTransport:
    return StreamTransport()


@pytest.fixture
async def client(transport: StreamTransport) -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient(transport=transport) as http:
        yield http


# -- an upstream body stream ---------------------------------------------------------------


async def test_a_silent_upstream_stream_is_cut_and_frees_its_slot(
    world: World, client: httpx.AsyncClient, transport: StreamTransport
) -> None:
    host = host_for((await world.add(public=True)).id)
    proxy = idle_proxy(world, client, IDLE_S)
    request = RawRequest(proxy, host, "/silent")

    await asyncio.wait_for(request.task, TIMEOUT_S)

    bodies = [m["body"] for m in request.sent if m["type"] == "http.response.body"]
    assert request.sent[0]["status"] == 200
    assert bodies == [b"first"]
    assert not request.finished_body()  # cut, never ended as if the app had finished
    assert transport.silent[0].closed is True
    assert proxy._limits.active() == 0
    assert await status(proxy, host) == 200


async def test_a_stream_that_keeps_sending_is_not_cut(
    world: World, client: httpx.AsyncClient, transport: StreamTransport
) -> None:
    host = host_for((await world.add(public=True)).id)
    proxy = idle_proxy(world, client, IDLE_S)
    request = RawRequest(proxy, host, "/stream")

    await asyncio.sleep(PAST_IDLE_S)
    open_after = not request.task.done()
    request.gone.set()
    await asyncio.wait_for(request.task, TIMEOUT_S)

    assert open_after
    assert len(request.sent) > 10


async def test_zero_never_cuts_a_silent_stream(
    world: World, client: httpx.AsyncClient, transport: StreamTransport
) -> None:
    host = host_for((await world.add(public=True)).id)
    proxy = idle_proxy(world, client, 0)
    request = RawRequest(proxy, host, "/silent")

    await asyncio.sleep(PAST_IDLE_S)
    open_after = not request.task.done()
    request.gone.set()
    await asyncio.wait_for(request.task, TIMEOUT_S)

    assert open_after
    assert transport.silent[0].closed is True


# -- a websocket bridge --------------------------------------------------------------------


async def echo_socket(connection: ServerConnection) -> None:
    async for message in connection:
        await connection.send(message)


async def sink_socket(connection: ServerConnection) -> None:
    """Reads everything and never replies, so only the client's messages are traffic."""
    async for _ in connection:
        pass


async def ticking_socket(connection: ServerConnection) -> None:
    for _ in range(100):
        await connection.send("tick")
        await asyncio.sleep(IDLE_S / 3)


async def test_a_silent_websocket_is_closed_in_both_directions_and_frees_its_slot(
    world: World, client: httpx.AsyncClient
) -> None:
    async with serve(echo_socket, LOOPBACK, 0) as server:
        port: int = server.sockets[0].getsockname()[1]
        host = host_for((await world.add(public=True, endpoint=(LOOPBACK, port))).id)
        proxy = idle_proxy(world, client, IDLE_S)
        session = AsgiWebSocket(proxy, host, "/socket")
        await session.connect()
        accepted = await session.next()

        closed = await session.next()
        await session.finish()

    assert accepted["type"] == "websocket.accept"
    assert closed == {"type": "websocket.close", "code": WS_GOING_AWAY}
    assert proxy._limits.active() == 0


async def test_messages_from_the_client_keep_a_websocket_open(
    world: World, client: httpx.AsyncClient
) -> None:
    async with serve(sink_socket, LOOPBACK, 0) as server:
        port: int = server.sockets[0].getsockname()[1]
        host = host_for((await world.add(public=True, endpoint=(LOOPBACK, port))).id)
        proxy = idle_proxy(world, client, IDLE_S)
        session = AsgiWebSocket(proxy, host, "/socket")
        await session.connect()
        await session.next()

        # 6 x 0.15 s is three times the idle bound, and the upstream never answers
        for index in range(6):
            await session.push({"type": "websocket.receive", "text": f"m{index}"})
            await asyncio.sleep(IDLE_S / 2)
        open_after = proxy._limits.active() == 1
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(session.outbound.get(), IDLE_S / 3)  # no close was sent
        await session.push({"type": "websocket.disconnect", "code": 1000})
        await session.finish()

    assert open_after
    assert proxy._limits.active() == 0


async def test_messages_from_the_upstream_keep_a_websocket_open(
    world: World, client: httpx.AsyncClient
) -> None:
    async with serve(ticking_socket, LOOPBACK, 0) as server:
        port: int = server.sockets[0].getsockname()[1]
        host = host_for((await world.add(public=True, endpoint=(LOOPBACK, port))).id)
        proxy = idle_proxy(world, client, IDLE_S)
        session = AsgiWebSocket(proxy, host, "/socket")
        await session.connect()
        await session.next()

        ticks = [(await session.next())["type"] for _ in range(8)]  # about 0.8 s, past the bound
        await session.push({"type": "websocket.disconnect", "code": 1000})
        await session.finish()

    assert ticks == ["websocket.send"] * 8


async def test_zero_never_closes_a_silent_websocket(
    world: World, client: httpx.AsyncClient
) -> None:
    async with serve(echo_socket, LOOPBACK, 0) as server:
        port: int = server.sockets[0].getsockname()[1]
        host = host_for((await world.add(public=True, endpoint=(LOOPBACK, port))).id)
        proxy = idle_proxy(world, client, 0)
        session = AsgiWebSocket(proxy, host, "/socket")
        await session.connect()
        await session.next()

        await asyncio.sleep(PAST_IDLE_S)
        open_after = proxy._limits.active() == 1
        await session.push({"type": "websocket.disconnect", "code": 1000})
        await session.finish()

    assert open_after


# -- the setting ---------------------------------------------------------------------------


def test_the_idle_bound_defaults_to_300_and_loads_from_the_environment() -> None:
    loaded = Settings.from_env({"SANDFORT_PREVIEW_IDLE_TIMEOUT_S": "45"})
    off = Settings.from_env({"SANDFORT_PREVIEW_IDLE_TIMEOUT_S": "0"})
    top = Settings.from_env({"SANDFORT_PREVIEW_IDLE_TIMEOUT_S": "86400"})

    assert Settings().preview_idle_timeout_s == 300.0
    assert Settings.from_env({}).preview_idle_timeout_s == 300.0
    assert loaded.preview_idle_timeout_s == 45.0
    assert off.preview_idle_timeout_s == 0.0
    assert top.preview_idle_timeout_s == 86400.0
    assert PreviewLimits.from_settings(loaded).idle_timeout_s == 45.0
    assert PreviewLimits(1, 1).idle_timeout_s == 0.0


@pytest.mark.parametrize("bad", ["-1", "86401", "abc", "1.5", ""])
def test_a_bad_idle_bound_is_refused_at_start_up(bad: str) -> None:
    with pytest.raises(ValueError, match="PREVIEW_IDLE_TIMEOUT_S"):
        Settings.from_env({"SANDFORT_PREVIEW_IDLE_TIMEOUT_S": bad})
    with pytest.raises(ValueError):
        PreviewLimits(1, 1, idle_timeout_s=-1.0)


@pytest.mark.parametrize("name", ["docs/operations.md", "docs/connect-guide.md"])
def test_the_docs_name_the_setting_and_no_longer_say_there_is_no_idle_timeout(name: str) -> None:
    text = (ROOT / name).read_text()

    assert "SANDFORT_PREVIEW_IDLE_TIMEOUT_S" in text
    assert "has no idle timeout" not in text

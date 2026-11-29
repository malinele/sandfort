"""Round 107 (B45): a proxied answer carries one ``Date`` and no ``Server`` header of the app.

uvicorn puts its own ``server`` and ``date`` headers on every HTTP answer, so the proxy must not
relay the sandbox app's pair: the answer would carry each name twice. The fix is in
``_response_headers``, which holds for ``sandfort.main:create_proxy_app`` run by any uvicorn
command too. The wire test runs a real uvicorn (h11) on a loopback port and counts the names.
"""

import asyncio
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
import uvicorn
from tests.test_proxy import LOOPBACK, TIMEOUT_S, World, call, host_for

APP_DATE = "Mon, 01 Jan 1990 00:00:00 GMT"
APP_SERVER = "sandbox-app/9.9"
APP_HEADERS = {"date": APP_DATE, "server": APP_SERVER, "x-keep": "1"}


def app_answer(request: httpx.Request) -> httpx.Response:
    sends = request.url.path != "/silent"
    headers = APP_HEADERS if sends else {"x-keep": "1"}
    return httpx.Response(200, headers=headers, stream=httpx.ByteStream(b"ok"))


@pytest.fixture
def world() -> World:
    return World()


@pytest.fixture
def proxy(world: World) -> Any:
    return world.proxy(httpx.AsyncClient(transport=httpx.MockTransport(app_answer)))


@pytest.fixture
async def wire(proxy: Any) -> AsyncIterator[int]:
    """The proxy behind a real uvicorn server, the port it listens on."""
    config = uvicorn.Config(proxy, host=LOOPBACK, port=0, log_level="warning", lifespan="off")
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve())
    while not server.started:
        await asyncio.sleep(0.01)
    port: int = server.servers[0].sockets[0].getsockname()[1]
    try:
        yield port
    finally:
        server.should_exit = True
        await asyncio.wait_for(task, TIMEOUT_S)


async def raw_headers(port: int, host: str, path: str) -> list[tuple[str, str]]:
    reader, writer = await asyncio.open_connection(LOOPBACK, port)
    writer.write(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
    await writer.drain()
    raw = await asyncio.wait_for(reader.read(), TIMEOUT_S)
    writer.close()
    head = raw.partition(b"\r\n\r\n")[0].decode("latin-1").split("\r\n")[1:]
    return [
        (name.lower(), value.strip()) for name, _, value in (line.partition(":") for line in head)
    ]


@pytest.mark.parametrize("path", ["/", "/silent"])
async def test_a_wire_answer_has_exactly_one_date_and_one_server(
    world: World, wire: int, path: str
) -> None:
    sandbox = await world.add(public=True)

    headers = await raw_headers(wire, host_for(sandbox.id), path)

    names = [name for name, _ in headers]
    assert names.count("date") == 1, headers
    assert names.count("server") == 1, headers
    assert ("date", APP_DATE) not in headers
    assert ("server", APP_SERVER) not in headers
    assert ("x-keep", "1") in headers


async def test_the_proxy_hands_uvicorn_no_date_and_no_server(world: World, proxy: Any) -> None:
    sandbox = await world.add(public=True)

    answer = await call(proxy, "GET", host_for(sandbox.id), "/")

    assert answer.status_code == 200
    assert "date" not in answer.headers
    assert "server" not in answer.headers
    assert answer.headers["x-keep"] == "1"

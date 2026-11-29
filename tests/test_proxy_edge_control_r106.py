"""Round 106: no ``X-Accel-*`` header of a sandbox app reaches the nginx edge.

nginx acts on ``X-Accel-Redirect`` (an internal redirect to any location of its config),
``X-Accel-Expires``, ``X-Accel-Buffering``, ``X-Accel-Limit-Rate`` and ``X-Accel-Charset`` from
a proxied upstream unless ``proxy_ignore_headers`` lists them. The hosted beta runs the proxy
behind such an edge, and sandbox code is untrusted. So the proxy drops every response header
whose name starts with ``x-accel-``, in any case, from every HTTP answer: public, private by a
header grant, and by a token URL. The one exception is ``X-Accel-Buffering`` whose value,
trimmed and lower cased, is exactly ``no``: it only turns buffering off, which a streamed
answer (server-sent events) needs behind nginx, so it is relayed as sent. Any other
``X-Accel-Buffering`` value is dropped. A name that only resembles the prefix stays. The
websocket accept relays no header of the app's handshake answer. The expected values come from
the round 106 task and its review, not from running the code.
"""

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from tests.test_proxy import (
    LOOPBACK,
    PORT,
    TOKEN_PARAM,
    AsgiWebSocket,
    World,
    call,
    host_for,
)
from websockets.asyncio.server import ServerConnection, serve
from websockets.http11 import Request, Response

from sandfort.proxy.streaming import edge_control
from sandfort.proxy.tokens import TOKEN_HEADER

ROOT = Path(__file__).resolve().parents[1]
EDGE_CONTROL = (
    (b"X-Accel-Redirect", b"/internal/secret"),
    (b"x-accel-expires", b"600"),
    (b"X-ACCEL-BUFFERING", b"yes"),
    (b"X-Accel-Buffering", b"no, yes"),
    (b"x-accel-buffering", b""),
    (b"X-Accel-Buffering", b"nope"),
    (b"X-Accel-Limit-Rate", b"1"),
    (b"x-Accel-Charset", b"utf-8"),
    (b"X-Accel-Anything-New", b"1"),
)
BUFFERING_OFF = (b"X-Accel-Buffering", b"no")
BUFFERING_OFF_FORMS = (b"no", b"NO", b" No ", b"\tno")
LOOKALIKES = ((b"x-accelerated", b"1"), (b"x-accel", b"1"), (b"accel-x-redirect", b"1"))
APP = ((b"content-type", b"text/plain"), (b"x-app", b"kept"))


class EdgeControlApp:
    """ASGI upstream that asks the nginx edge to redirect, cache and throttle its answer."""

    def __init__(self, extra: tuple[tuple[bytes, bytes], ...] = ()) -> None:
        self.extra = extra

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        assert scope["type"] == "http"
        headers = [*APP, *EDGE_CONTROL, *LOOKALIKES, *self.extra]
        await send({"type": "http.response.start", "status": 200, "headers": headers})
        await send({"type": "http.response.body", "body": b"ok"})


@pytest.fixture
def world() -> World:
    return World()


@pytest.fixture
async def upstream() -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=EdgeControlApp())) as client:
        yield client


def accel_names(names: list[str]) -> list[str]:
    return [name for name in names if name.lower().startswith("x-accel-")]


# -- the name rule ------------------------------------------------------------------------


@pytest.mark.parametrize(("name", "value"), EDGE_CONTROL)
def test_every_x_accel_header_is_edge_control(name: bytes, value: bytes) -> None:
    assert edge_control(name, value)


@pytest.mark.parametrize("value", BUFFERING_OFF_FORMS)
@pytest.mark.parametrize("name", [b"X-Accel-Buffering", b"x-accel-buffering"])
def test_buffering_off_is_not_edge_control(name: bytes, value: bytes) -> None:
    assert not edge_control(name, value)


@pytest.mark.parametrize("name", [b"X-Accel-Redirect", b"X-Accel-Expires", b"X-Accel-Charset"])
def test_another_x_accel_name_with_the_value_no_is_edge_control(name: bytes) -> None:
    assert edge_control(name, b"no")


@pytest.mark.parametrize(("name", "value"), LOOKALIKES + APP + ((b"cache-control", b"no"),))
def test_a_name_without_the_x_accel_prefix_is_not(name: bytes, value: bytes) -> None:
    assert not edge_control(name, value)


# -- through the proxy --------------------------------------------------------------------


async def request_as(world: World, client: httpx.AsyncClient, kind: str) -> httpx.Response:
    sandbox = await world.add(public=kind == "public")
    token = await world.tokens.mint(world.org_id, sandbox.id, PORT)
    host, proxy = host_for(sandbox.id), world.proxy(client)
    if kind == "token_url":
        return await call(proxy, "GET", host, f"/?{TOKEN_PARAM}={token}")
    if kind == "header_grant":
        return await call(proxy, "GET", host, headers={TOKEN_HEADER: token})
    return await call(proxy, "GET", host)


@pytest.mark.parametrize("kind", ["public", "header_grant", "token_url"])
async def test_no_answer_carries_an_x_accel_header(
    world: World, upstream: httpx.AsyncClient, kind: str
) -> None:
    response = await request_as(world, upstream, kind)

    assert response.status_code == 200, response.text
    assert accel_names(list(response.headers.keys())) == []
    assert response.headers.get("x-app") == "kept"
    assert response.text == "ok"


@pytest.mark.parametrize("kind", ["public", "header_grant", "token_url"])
async def test_a_lookalike_name_still_reaches_the_client(
    world: World, upstream: httpx.AsyncClient, kind: str
) -> None:
    response = await request_as(world, upstream, kind)

    for name, value in LOOKALIKES:
        assert response.headers.get_list(name.decode()) == [value.decode()]


@pytest.mark.parametrize("kind", ["public", "header_grant", "token_url"])
async def test_buffering_off_reaches_the_client_as_sent(world: World, kind: str) -> None:
    app = EdgeControlApp(extra=(BUFFERING_OFF,))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app)) as client:
        response = await request_as(world, client, kind)

    assert response.status_code == 200, response.text
    assert accel_names(list(response.headers.keys())) == ["x-accel-buffering"]
    assert response.headers.get_list("x-accel-buffering") == ["no"]


async def test_a_websocket_accept_relays_no_handshake_header_of_the_app(world: World) -> None:
    def add_edge_control(
        connection: ServerConnection, request: Request, response: Response
    ) -> None:
        for name, value in EDGE_CONTROL:
            response.headers[name.decode()] = value.decode()

    async def close(connection: ServerConnection) -> None:
        await connection.wait_closed()

    async with serve(close, LOOPBACK, 0, process_response=add_edge_control) as server:
        upstream_port: int = server.sockets[0].getsockname()[1]
        sandbox = await world.add(public=True, endpoint=(LOOPBACK, upstream_port))
        session = AsgiWebSocket(world.proxy(), host_for(sandbox.id))
        await session.connect()
        accepted = await session.next()
        await session.push({"type": "websocket.disconnect", "code": 1000})
        await session.finish()

    assert accepted["type"] == "websocket.accept"
    sent = [key.decode("latin-1") for key, _ in accepted.get("headers", [])]
    assert accel_names(sent) == []


def test_the_files_stay_small() -> None:
    for path in (ROOT / "src" / "sandfort" / "proxy" / "streaming.py", Path(__file__)):
        lines = path.read_text().splitlines()
        assert len(lines) < 400, path
        assert all(len(line) <= 100 for line in lines), path

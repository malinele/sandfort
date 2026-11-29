"""Fix C (round 106): the request target can never change the host or port the proxy dials.

uvicorn on h11 (the beta's server, httptools is not installed) passes any request target
without whitespace as ``raw_path``. The proxy used to paste it right after ``host:port``, so
``@evil.example/x`` connected to evil.example and ``0/x`` turned port 9 into port 90. A target
that does not start with ``/`` now answers 400 before any upstream call, and the upstream URL
is built from its parts and checked to name the sandbox endpoint.
"""

import json
from types import SimpleNamespace
from typing import Any

import h11
import httpx
import pytest
from tests.test_proxy import LOOPBACK, PORT, UNUSED_UPSTREAM_PORT, AsgiWebSocket, World, host_for
from tests.test_proxy_handoff_dots_r106 import Recorder, raw_call

from sandfort.proxy import app as proxy_app
from sandfort.proxy import paths

NOT_A_PATH = [
    "@evil.example/x",
    "@169.254.169.254/latest/meta-data",
    "evil.example:80/x",
    "0/x",
    ":80@evil.example/x",
    "*",
    "http://evil.example/x",
    "",
]
WS_DENIAL = {"websocket.http.response": {}}


@pytest.fixture
def world() -> World:
    return World()


@pytest.fixture
def recorder() -> Recorder:
    return Recorder()


@pytest.fixture
def proxy(world: World, recorder: Recorder) -> Any:
    return world.proxy(httpx.AsyncClient(transport=httpx.MockTransport(recorder)))


@pytest.mark.parametrize("target", [t for t in NOT_A_PATH if t])
def test_h11_hands_such_targets_to_the_app_unchanged(target: str) -> None:
    """Pins why the proxy must check: h11 0.16 accepts these request lines.

    A library premise test: a failure here means h11 changed what it accepts, not that the
    proxy broke. The proxy check stays either way, since another server may accept them.
    """
    server = h11.Connection(h11.SERVER)
    server.receive_data(f"GET {target} HTTP/1.1\r\nHost: h\r\n\r\n".encode())

    event = server.next_event()

    assert isinstance(event, h11.Request)
    assert event.target == target.encode()


@pytest.mark.parametrize("target", NOT_A_PATH)
@pytest.mark.parametrize("public", [True, False])
async def test_a_target_that_is_not_a_path_is_refused_before_any_upstream(
    world: World, recorder: Recorder, proxy: Any, target: str, public: bool
) -> None:
    sandbox = await world.add(public=public)

    status, _, answer = await raw_call(proxy, "GET", host_for(sandbox.id), target)

    assert status == 400, answer
    assert b'"VALIDATION_ERROR"' in answer
    assert recorder.urls == []


@pytest.mark.parametrize(("path", "raw"), [("x", b"/x"), ("/x", b"x"), ("", b"/x")])
async def test_raw_path_and_path_must_each_start_with_a_slash(
    world: World, recorder: Recorder, proxy: Any, path: str, raw: bytes
) -> None:
    sandbox = await world.add(public=True)

    status, _, answer = await raw_call(proxy, "GET", host_for(sandbox.id), raw, path=path)

    assert status == 400, answer
    assert b"must be a path" in answer
    assert recorder.urls == []


async def test_a_bare_query_target_is_refused(world: World, recorder: Recorder, proxy: Any) -> None:
    """``GET ?x HTTP/1.1`` reaches the app as an empty raw path and the query ``x``."""
    sandbox = await world.add(public=True)

    status, _, _ = await raw_call(proxy, "GET", host_for(sandbox.id), "", query=b"x")

    assert status == 400
    assert recorder.urls == []


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (b"/a\x7f", paths.URL_MESSAGE),
        (b"/\xe9", paths.URL_MESSAGE),
        (b"/x#y", paths.TARGET_MESSAGE),  # a raw path never holds a fragment
        (b"/a?b", paths.TARGET_MESSAGE),  # nor a query, which goes in query_string
        (b"/a\x00b", paths.URL_MESSAGE),
    ],
)
async def test_a_raw_path_httpx_cannot_carry_answers_400_not_500(
    world: World, recorder: Recorder, proxy: Any, raw: bytes, message: str
) -> None:
    """h11 refuses some of these itself, another ASGI server may not."""
    sandbox = await world.add(public=True)

    status, _, answer = await raw_call(proxy, "GET", host_for(sandbox.id), raw, path="/a")

    assert status == 400, answer
    assert json.loads(answer)["error"]["message"] == message
    assert recorder.urls == []


async def test_a_query_httpx_cannot_carry_answers_400(
    world: World, recorder: Recorder, proxy: Any
) -> None:
    sandbox = await world.add(public=True)

    status, _, _ = await raw_call(proxy, "GET", host_for(sandbox.id), "/x", query=b"a#b")

    assert status == 400
    assert recorder.urls == []


@pytest.mark.parametrize(
    ("endpoint", "netloc"),
    [
        ((LOOPBACK, UNUSED_UPSTREAM_PORT), b"127.0.0.1:9"),
        (("fd00::1", 3000), b"[fd00::1]:3000"),
        (("10.0.0.2", 80), b"10.0.0.2"),
    ],
)
async def test_the_request_goes_to_the_sandbox_endpoint_with_path_and_query(
    world: World, recorder: Recorder, proxy: Any, endpoint: tuple[str, int], netloc: bytes
) -> None:
    sandbox = await world.add(public=True, endpoint=endpoint)
    host = host_for(sandbox.id)

    status, _, _ = await raw_call(proxy, "GET", host, "/@evil.example/x", query=b"a=1&b")

    assert status == 200
    assert [(u.scheme, u.netloc, u.raw_path) for u in recorder.urls] == [
        ("http", netloc, b"/@evil.example/x?a=1&b")
    ]


class Dialer:
    """Stands in for the websockets ``connect``: it records the URI and refuses to connect."""

    def __init__(self) -> None:
        self.uris: list[str] = []

    async def __call__(self, uri: str, **_: Any) -> Any:
        self.uris.append(uri)
        raise OSError("not dialled in this test")


@pytest.mark.parametrize("target", ["@evil.example/x", "0/x", "10.0.0.2:3000@evil.example/x"])
async def test_a_websocket_target_that_is_not_a_path_is_refused_before_dialling(
    world: World, monkeypatch: pytest.MonkeyPatch, target: str
) -> None:
    dialer = Dialer()
    monkeypatch.setattr(proxy_app, "connect", dialer)
    sandbox = await world.add(public=True)
    socket = AsgiWebSocket(world.proxy(), host_for(sandbox.id), target, **WS_DENIAL)

    await socket.connect()
    first = await socket.next()
    await socket.next()
    await socket.finish()

    assert first["type"] == "websocket.http.response.start"
    assert first["status"] == 400
    assert dialer.uris == []


async def test_a_websocket_dials_the_endpoint_built_from_its_parts(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    dialer = Dialer()
    monkeypatch.setattr(proxy_app, "connect", dialer)
    sandbox = await world.add(public=True, endpoint=("fd00::1", PORT))
    socket = AsgiWebSocket(world.proxy(), host_for(sandbox.id), "/@evil.example/ws", **WS_DENIAL)

    await socket.connect()
    first = await socket.next()
    await socket.next()
    await socket.finish()

    assert first["status"] == 502  # the stand-in refused, after the URI was built
    assert dialer.uris == [f"ws://[fd00::1]:{PORT}/@evil.example/ws"]


@pytest.mark.parametrize(
    ("url", "host", "port", "same"),
    [
        ("http://10.0.0.2:3000/x", "10.0.0.2", 3000, True),
        ("ws://[fd00::1]:3000/x", "fd00::1", 3000, True),
        ("http://10.0.0.2/x", "10.0.0.2", 80, True),
        ("http://10.0.0.2:3000@evil.example/x", "10.0.0.2", 3000, False),
        ("ws://10.0.0.2:30000/x", "10.0.0.2", 3000, False),
        ("http://10.0.0.2:3000/x", "10.0.0.3", 3000, False),
    ],
)
def test_same_authority_compares_both_parsers_with_the_endpoint(
    url: str, host: str, port: int, same: bool
) -> None:
    assert paths.same_authority(url, host, port) is same


ENDPOINT_URL, OTHER_URL = "http://10.0.0.2:3000/x", "http://evil.example:3000/x"


def other_reading(*args: Any, **kwargs: Any) -> httpx.URL:
    """``httpx.URL`` that reads ``OTHER_URL`` for the endpoint URL text, as a broken parser."""
    return httpx.URL(OTHER_URL) if args == (ENDPOINT_URL,) else httpx.URL(*args, **kwargs)


def test_same_authority_is_false_when_only_urlsplit_reads_another_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_split = paths.urlsplit
    monkeypatch.setattr(paths, "urlsplit", lambda text: real_split(OTHER_URL))

    assert paths.same_authority(ENDPOINT_URL, "10.0.0.2", 3000) is False


def test_same_authority_is_false_when_only_httpx_reads_another_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(paths, "httpx", SimpleNamespace(URL=other_reading))

    assert paths.same_authority(ENDPOINT_URL, "10.0.0.2", 3000) is False


async def test_an_upstream_url_naming_another_authority_is_refused(
    world: World, recorder: Recorder, proxy: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The second line: if the built URL text ever named another host, nothing is sent."""
    monkeypatch.setattr(paths, "same_authority", lambda url, host, port: False)
    sandbox = await world.add(public=True)

    status, _, _ = await raw_call(proxy, "GET", host_for(sandbox.id), "/x")

    assert status == 400
    assert recorder.urls == []

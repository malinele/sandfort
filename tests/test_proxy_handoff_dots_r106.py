"""Fix C (2026-11-28 live check): no other spelling may carry a request onto the handoff path.

A raw client (``curl --path-as-is``) can send ``/__sandfort/./preview``. The proxy compared the
percent-decoded path with ``HANDOFF_PATH``, so that request used to be forwarded, and httpx
removes dot segments while it builds the upstream URL: the sandbox app then received exactly
``/__sandfort/preview`` and the POST body with the token. The proxy now refuses, with 400 and
before any upstream connection, every path with a ``.`` or ``..`` segment and every path under
the reserved ``__sandfort`` first segment (any case, empty segments collapsed, ``;params``
dropped), so an app router that normalises paths never sees the token either.
"""

import json
from typing import Any
from urllib.parse import unquote

import httpx
import pytest
from tests.test_proxy import PORT, AsgiWebSocket, World, error_code, host_for

from sandfort.proxy import paths
from sandfort.proxy.tokens import HANDOFF_PATH

FORM = "application/x-www-form-urlencoded"
RESOLVES_TO_HANDOFF = [
    "/__sandfort/./preview",
    "/x/../__sandfort/preview",
    "/__sandfort/preview/.",
    "/__sandfort/preview/x/..",
    "/a/b/../../__sandfort/preview",
    "/./__sandfort/preview",
    "/%2e/__sandfort/preview",
    "/x/%2E%2E/__sandfort/preview",
    "/x/.%2e/__sandfort/preview",
    "/x/..%2F__sandfort/preview",
    "/x%2F..%2F__sandfort%2Fpreview",
    "/x/../%5F%5Fsandfort/preview",
    "/__sandfort/preview/%2E",
    "/x/..\\__sandfort/preview",  # a backslash is a separator for some app servers
    "/x/..;/__sandfort/preview",  # Tomcat and Spring drop ";params" before resolving
    "/x/..%3B/__sandfort/preview",
    "/x/%2e%2e;a=1/__sandfort/preview",
    "/__sandfort/preview#x",  # httpx would drop the fragment on the way to the app
    "/__sandfort/preview#",
    "//__sandfort/preview",
    "/__sandfort//preview",
    "/__sandfort/preview/",
    "/__sandfort/preview;x",
    "/__sandfort;x/preview",
    "/;/__sandfort/preview",
    "/__SANDFORT/preview",
    "/%5F%5FSandfort/Preview",
    "/\\__sandfort/preview",
    "/__sandfort",
]
OTHER_DOT_SEGMENTS = [
    "/a/./b",
    "/a/../b",
    "/..",
    "/%2e%2e/etc/passwd",
    "/static/.",
    "/a/.;/b",
    "/a/..;/b",
]
KEPT = [
    "/.well-known/acme",
    "/a..b/c",
    "/file.tar.gz",
    "/.../x",
    "/%2e%2e%2e/x",
    "/.hidden/",
    "/a%252e%252e/b",  # decodes once to a literal "%2e%2e", not a dot segment
    "/__sandfortx/preview",
    "/x/__sandfort/preview",
    "/a;b/c",
]


class Recorder:
    """The upstream transport: it keeps the URL httpx would dial and put on the wire."""

    def __init__(self) -> None:
        self.urls: list[httpx.URL] = []

    @property
    def paths(self) -> list[bytes]:
        return [url.raw_path for url in self.urls]

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.urls.append(request.url)
        return httpx.Response(200, stream=httpx.ByteStream(b"ok"))  # unread, as from a socket


@pytest.fixture
def world() -> World:
    return World()


@pytest.fixture
def recorder() -> Recorder:
    return Recorder()


@pytest.fixture
def proxy(world: World, recorder: Recorder) -> Any:
    return world.proxy(httpx.AsyncClient(transport=httpx.MockTransport(recorder)))


async def raw_call(
    app: Any,
    method: str,
    host: str,
    raw: str | bytes,
    body: bytes = b"",
    *,
    path: str | None = None,
    query: bytes = b"",
    **headers: str,
) -> tuple[int, dict[str, str], bytes]:
    """Drive the proxy as uvicorn does for a request line sent as is (no client normalising).

    ``path`` defaults to the raw path percent-decoded, as uvicorn sets it.
    """
    raw_bytes = raw.encode() if isinstance(raw, str) else raw
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "https",
        "path": unquote(raw_bytes.decode("latin-1")) if path is None else path,
        "raw_path": raw_bytes,
        "query_string": query,
        "headers": [(b"host", host.encode()), (b"content-length", b"%d" % len(body))]
        + [(key.replace("_", "-").encode(), value.encode()) for key, value in headers.items()],
        "client": ("127.0.0.1", 50000),
        "server": ("proxy.test", 443),
    }
    messages = [{"type": "http.request", "body": body, "more_body": False}]
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return messages.pop(0) if messages else {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    await app(scope, receive, send)
    start = sent[0]
    answer = {key.decode(): value.decode() for key, value in start["headers"]}
    return start["status"], answer, b"".join(m.get("body", b"") for m in sent[1:])


async def test_httpx_removes_dot_segments_but_keeps_encoded_dots() -> None:
    """Pins the real behaviour the fix is built against (httpx 0.28).

    A library premise test: a failure here means httpx changed how it builds a URL, not that
    the proxy broke. Read the new behaviour before changing ``paths`` or this test.
    """
    paths_sent = ("/__sandfort/./preview", "/x/../__sandfort/preview", "/%2e/__sandfort/preview")
    async with httpx.AsyncClient() as client:
        built = {
            p: client.build_request("POST", f"http://10.0.0.2:3000{p}").url for p in paths_sent
        }

    assert built["/__sandfort/./preview"].raw_path == HANDOFF_PATH.encode()
    assert built["/x/../__sandfort/preview"].raw_path == HANDOFF_PATH.encode()
    assert built["/%2e/__sandfort/preview"].raw_path == b"/%2e/__sandfort/preview"
    assert built["/%2e/__sandfort/preview"].path == "/./__sandfort/preview"


@pytest.mark.parametrize("raw", RESOLVES_TO_HANDOFF)
@pytest.mark.parametrize("public", [True, False])
async def test_a_path_resolving_to_the_handoff_never_reaches_the_app(
    world: World, recorder: Recorder, proxy: Any, raw: str, public: bool
) -> None:
    sandbox = await world.add(public=public)
    token = await world.tokens.mint(world.org_id, sandbox.id, PORT)
    host = host_for(sandbox.id)
    body = f"sandfort_preview_token={token}".encode()
    same_origin = {"origin": f"https://{host}", "sec_fetch_site": "same-origin"}

    status, headers, answer = await raw_call(
        proxy, "POST", host, raw, body, content_type=FORM, **same_origin
    )

    assert status == 400, answer
    assert b'"VALIDATION_ERROR"' in answer
    assert "set-cookie" not in headers
    assert recorder.urls == []


@pytest.mark.parametrize("raw", OTHER_DOT_SEGMENTS)
async def test_any_dot_segment_is_refused_before_an_upstream_connection(
    world: World, recorder: Recorder, proxy: Any, raw: str
) -> None:
    sandbox = await world.add(public=True)

    status, _, answer = await raw_call(proxy, "GET", host_for(sandbox.id), raw)

    assert status == 400, answer
    assert b"segment" in answer
    assert recorder.urls == []


@pytest.mark.parametrize("raw", KEPT)
async def test_dots_inside_a_segment_and_other_names_are_forwarded_unchanged(
    world: World, recorder: Recorder, proxy: Any, raw: str
) -> None:
    sandbox = await world.add(public=True)

    status, _, _ = await raw_call(proxy, "GET", host_for(sandbox.id), raw)

    assert status == 200
    assert recorder.paths == [raw.encode()]


@pytest.mark.parametrize(
    ("path", "raw"),
    [("/x", b"/__sandfort%2Fpreview"), ("/__sandfort/preview", b"/x")],
)
async def test_a_path_and_raw_path_that_disagree_are_both_handed_off(
    world: World, recorder: Recorder, proxy: Any, path: str, raw: bytes
) -> None:
    """Either value naming ``HANDOFF_PATH`` is enough: the proxy answers, nothing is forwarded."""
    sandbox = await world.add(public=True)

    status, headers, _ = await raw_call(proxy, "GET", host_for(sandbox.id), raw, path=path)

    assert status == 200
    assert "sha256-" in headers["content-security-policy"]
    assert recorder.urls == []


@pytest.mark.parametrize(
    ("path", "raw", "message"),
    [
        ("/x", b"/__sandfort/./preview", paths.DOT_SEGMENT_MESSAGE),
        ("/x/./y", b"/x/y", paths.DOT_SEGMENT_MESSAGE),
        ("/x", b"/__SANDFORT/preview/", paths.RESERVED_MESSAGE),
        ("/__sandfort/x", b"/x", paths.RESERVED_MESSAGE),
    ],
)
async def test_a_path_and_raw_path_that_disagree_are_each_checked(
    world: World, recorder: Recorder, proxy: Any, path: str, raw: bytes, message: str
) -> None:
    sandbox = await world.add(public=True)

    status, _, answer = await raw_call(proxy, "GET", host_for(sandbox.id), raw, path=path)

    assert status == 400, answer
    assert json.loads(answer)["error"]["message"] == message
    assert recorder.urls == []


@pytest.mark.parametrize(
    ("path", "raw"),
    [
        ("/x", b"/__SANDFORT/x"),
        ("/x", b"/__sandfort%2Fx"),
        ("/x", b"/__Sandfort;v=1/x"),
        ("/x", b"//__sandfort/x"),
        ("/x", b"/%5F_sandfort/x"),
    ],
)
async def test_a_reserved_segment_only_in_the_raw_path_is_refused_as_reserved(
    world: World, recorder: Recorder, proxy: Any, path: str, raw: bytes
) -> None:
    """The server's ``path`` is harmless, so only the raw path check can refuse these."""
    sandbox = await world.add(public=True)

    status, _, answer = await raw_call(proxy, "GET", host_for(sandbox.id), raw, path=path)

    assert status == 400, answer
    assert json.loads(answer)["error"]["message"] == paths.RESERVED_MESSAGE
    assert recorder.urls == []


@pytest.mark.parametrize(
    ("path", "raw"),
    [("/x", b"/a/%2e%2e/b"), ("/x", b"/a/..;/b"), ("/x", b"/a/.%2E/b"), ("/x", b"/a/./b")],
)
async def test_a_dot_segment_only_in_the_raw_path_is_refused_by_the_first_check(
    world: World, recorder: Recorder, proxy: Any, path: str, raw: bytes
) -> None:
    """Not reserved, so only the dot segment check of ``refuse_unsafe_path`` refuses these."""
    sandbox = await world.add(public=True)

    status, _, answer = await raw_call(proxy, "GET", host_for(sandbox.id), raw, path=path)

    assert status == 400, answer
    assert json.loads(answer)["error"]["message"] == paths.DOT_SEGMENT_MESSAGE
    assert recorder.urls == []


async def test_the_refusal_keeps_the_404_of_a_foreign_host(
    world: World, recorder: Recorder, proxy: Any
) -> None:
    status, _, _ = await raw_call(proxy, "GET", "app.example.com", "/__sandfort/./preview")

    assert status == 404
    assert recorder.urls == []


@pytest.mark.parametrize("raw", ["/x/../__sandfort/preview", "/__SANDFORT/preview"])
async def test_a_websocket_on_an_unsafe_path_is_refused_without_an_upstream(
    world: World, raw: str
) -> None:
    sandbox = await world.add(public=True)
    socket = AsgiWebSocket(world.proxy(), host_for(sandbox.id), raw)

    await socket.connect()
    first = await socket.next()
    await socket.finish()

    assert first == {"type": "websocket.close", "code": 1008}


async def test_the_refusal_answers_the_json_envelope(world: World, proxy: Any) -> None:
    sandbox = await world.add(public=True)
    host = host_for(sandbox.id)

    status, headers, answer = await raw_call(proxy, "GET", host, "/__sandfort/./preview")
    response = httpx.Response(status, headers=headers, content=answer)

    assert error_code(response) == "VALIDATION_ERROR"
    assert response.headers["cache-control"] == "no-store"


async def test_the_built_upstream_url_is_checked_as_a_second_line(
    world: World, recorder: Recorder, proxy: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without the dot segment check, the path httpx builds must still not be reserved."""
    monkeypatch.setattr(paths, "_has_dot_segment", lambda path: False)
    sandbox = await world.add(public=True)
    host = host_for(sandbox.id)

    status, _, answer = await raw_call(proxy, "POST", host, "/x/../__sandfort/preview")

    assert status == 400, answer
    assert recorder.urls == []

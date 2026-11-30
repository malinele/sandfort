"""Round 110 (B75, B62): no error the Python SDK raises chains an httpx or websockets error.

An httpx error keeps its ``request``: the ``Authorization`` header with the API key and the
request body (a git credential, sandbox ``env``, cell code). A websockets or OS error from the
pty connect can carry the ``?token=`` url. ``raise ... from exc`` or a raise inside the except
block (even ``from None``) leaves that error in ``__cause__`` or ``__context__``, so code that
walks the chain, or a reporter that renders it, reads the secret. The SDK error names the
original class in ``cause_type`` instead.
"""

import inspect
import sys
from collections.abc import AsyncIterator, Callable, Iterator
from pathlib import Path
from typing import Any
from urllib.parse import quote, quote_plus

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python" / "src"))
sys.path.insert(0, str(ROOT / "cli" / "src"))

import httpx  # noqa: E402
import pytest  # noqa: E402
import websockets.asyncio.client  # noqa: E402
import websockets.exceptions  # noqa: E402
import websockets.sync.client  # noqa: E402
from sandfort_cli import login_keycheck, output  # noqa: E402
from sandfort_cli.login_keycheck import KeyCheckError  # noqa: E402
from sandfort_sdk import (  # noqa: E402
    AsyncClient,
    Client,
    GitCredential,
    RequestTimedOut,
    SandfortSDKError,
    TransportError,
)
from sandfort_sdk._transport import AsyncTransport, SyncTransport, client_kwargs  # noqa: E402
from sandfort_sdk.audit import AsyncAudit, Audit  # noqa: E402
from sandfort_sdk.code_contexts import AsyncCodeContext, CodeContext  # noqa: E402
from sandfort_sdk.fs import AsyncFs, Fs  # noqa: E402
from sandfort_sdk.git import AsyncGit, Git  # noqa: E402
from sandfort_sdk.process import AsyncProcess, Process  # noqa: E402
from sandfort_sdk.pty import AsyncPty, Pty  # noqa: E402
from sandfort_sdk.snapshots import AsyncSnapshots, Snapshots  # noqa: E402

BASE = "https://sandfort.test"
KEY = "sf_test_CHAINKEY_7f3a"
TOKEN = "ghp_CHAINTOKEN_9b1c"
ENV_SECRET = "envsecret_CHAIN_42"
CODE_SECRET = "codesecret_CHAIN_77"
PTY_TOKEN = "pt_CHAIN/+=_5d"
SID = "sbx_01HZZZZZZZZZZZZZZZZZZZZZZZ"
CID = "ctx_0123456789abcdef"
TIMEOUT_S = 30.0
README = ROOT / "sdk" / "python" / "README.md"
CLONE_ERRORS = [
    httpx.ConnectError("refused"),
    httpx.ReadTimeout("slow"),
    httpx.RemoteProtocolError("bad"),
]
CLONE_IDS = ["ConnectError", "ReadTimeout", "RemoteProtocolError"]
STREAM_NAMES = ["follow_logs", "follow_build_logs", "audit_export", "run_stream"]

Handler = Callable[[httpx.Request], httpx.Response]


async def call(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    result = fn(*args, **kwargs)
    return await result if inspect.isawaitable(result) else result


def reachable(exc: BaseException) -> list[BaseException]:
    """``exc`` and everything reachable through ``__cause__`` and ``__context__``."""
    seen: dict[int, BaseException] = {}
    stack = [exc]
    while stack:
        link = stack.pop()
        if id(link) in seen:
            continue
        seen[id(link)] = link
        stack.extend(e for e in (link.__cause__, link.__context__) if e is not None)
    return list(seen.values())


def assert_clean(exc: BaseException, *secrets: str) -> None:
    forms = [form for s in secrets for form in (s, quote_plus(s), quote(s, safe=""))]
    for link in reachable(exc):
        assert isinstance(link, SandfortSDKError), f"chain reaches {type(link).__name__}"
        assert not isinstance(link, httpx.HTTPError | websockets.exceptions.WebSocketException)
        shown = (str(link), repr(link), repr(vars(link)))
        for form in forms:
            assert not any(form in text for text in shown), f"{form!r} in {type(link).__name__}"


def raising(error: Exception) -> Handler:
    def handle(request: httpx.Request) -> httpx.Response:
        raise error

    return handle


class BrokenSync(httpx.SyncByteStream):
    def __iter__(self) -> Iterator[bytes]:
        yield b": hello\n\n"
        raise httpx.ReadError("cut")


class BrokenAsync(httpx.AsyncByteStream):
    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield b": hello\n\n"
        raise httpx.ReadError("cut")


@pytest.fixture(params=["sync", "async"])
def kind(request: pytest.FixtureRequest) -> str:
    return str(request.param)


def make_transport(kind: str, handler: Handler) -> SyncTransport | AsyncTransport:
    mock = httpx.MockTransport(handler)
    if kind == "sync":
        sync = SyncTransport(BASE, KEY, TIMEOUT_S, max_retries=0)
        sync._http.close()
        sync._http = httpx.Client(transport=mock, **client_kwargs(BASE, KEY, TIMEOUT_S))
        return sync
    asynchronous = AsyncTransport(BASE, KEY, TIMEOUT_S, max_retries=0)
    asynchronous._http = httpx.AsyncClient(transport=mock, **client_kwargs(BASE, KEY, TIMEOUT_S))
    return asynchronous


def broken_reply(kind: str, status: int = 200, **headers: str) -> httpx.Response:
    stream = BrokenSync() if kind == "sync" else BrokenAsync()
    return httpx.Response(status, headers=headers, stream=stream)


def broken_handler(kind: str, status: int = 200, **headers: str) -> Handler:
    return lambda request: broken_reply(kind, status, **headers)


async def drain(kind: str, stream: Any) -> None:
    if kind == "sync":
        for _ in stream:
            pass
    else:
        async for _ in stream:
            pass


async def clone_error(kind: str, error: Exception) -> TransportError:
    transport = make_transport(kind, raising(error))
    git = Git(SID, transport) if kind == "sync" else AsyncGit(SID, transport)  # type: ignore[arg-type]
    credential = GitCredential("u", TOKEN)
    with pytest.raises(TransportError) as info:
        await call(git.clone, "https://github.com/a/b", "/w", credential=credential)
    return info.value


async def download_error(kind: str) -> TransportError:
    handler = broken_handler(kind, **{"content-type": "application/x-tar"})
    transport = make_transport(kind, handler)
    fs = Fs(SID, transport) if kind == "sync" else AsyncFs(SID, transport)  # type: ignore[arg-type]
    with pytest.raises(TransportError) as info:
        await drain(kind, await call(fs.download_dir, "/w"))
    return info.value


def stream_opener(name: str, kind: str, transport: Any) -> Callable[[], Any]:
    sync = kind == "sync"
    if name == "follow_logs":
        process = Process(SID, transport) if sync else AsyncProcess(SID, transport)
        return lambda: process.follow_logs("ses_1", "cmd_1")
    if name == "follow_build_logs":
        snapshots = Snapshots(transport) if sync else AsyncSnapshots(transport)
        return lambda: snapshots.follow_build_logs("snp_1")
    if name == "audit_export":
        audit = Audit(transport) if sync else AsyncAudit(transport)
        return lambda: audit.export_lines()
    context = CodeContext if sync else AsyncCodeContext
    return lambda: context(SID, CID, "/work", transport).run_stream(f"print('{CODE_SECRET}')")


async def stream_error(kind: str, name: str) -> TransportError:
    handler = broken_handler(kind, **{"content-type": "text/event-stream"})
    open_stream = stream_opener(name, kind, make_transport(kind, handler))
    with pytest.raises(TransportError) as info:
        await drain(kind, await call(open_stream))
    return info.value


async def pty_error(kind: str, monkeypatch: pytest.MonkeyPatch) -> TransportError:
    def refuse(url: str, **kwargs: object) -> None:
        raise OSError(f"refused: {url}")

    async def async_refuse(url: str, **kwargs: object) -> None:
        refuse(url)

    monkeypatch.setattr(websockets.sync.client, "connect", refuse)
    monkeypatch.setattr(websockets.asyncio.client, "connect", async_refuse)
    route = f"/v1/sandboxes/{SID}/toolbox/pty/pty_1/connect"
    data = {"pty_id": "pty_1", "token": PTY_TOKEN, "websocket_url": f"wss://sandfort.test{route}"}
    body = {"success": True, "data": data, "error": None, "meta": None}
    transport = make_transport(kind, lambda request: httpx.Response(201, json=body))
    pty = Pty(SID, transport) if kind == "sync" else AsyncPty(SID, transport)  # type: ignore[arg-type]
    with pytest.raises(TransportError) as info:
        await call(pty.create)
    return info.value


# --- no httpx or websockets error stays in the chain ---------------------------------------


@pytest.mark.parametrize("error", CLONE_ERRORS, ids=CLONE_IDS)
async def test_git_clone_failure_chain_holds_no_token_or_key(kind, error):
    failure = await clone_error(kind, error)

    assert_clean(failure, TOKEN, KEY)


async def test_create_sandbox_failure_chain_holds_no_env_secret(kind):
    handler = raising(httpx.ConnectError("refused"))
    client: Client | AsyncClient
    if kind == "sync":
        client = Client(BASE, KEY)
        client._transport._http.close()
        client._transport._http = httpx.Client(
            transport=httpx.MockTransport(handler), **client_kwargs(BASE, KEY, TIMEOUT_S)
        )
    else:
        client = AsyncClient(BASE, KEY)
        await client._transport._http.aclose()
        client._transport._http = httpx.AsyncClient(
            transport=httpx.MockTransport(handler), **client_kwargs(BASE, KEY, TIMEOUT_S)
        )

    with pytest.raises(TransportError) as info:
        await call(client.create_sandbox, env={"API_TOKEN": ENV_SECRET}, wait=False)

    assert_clean(info.value, ENV_SECRET, KEY)


async def test_open_stream_send_failure_chain_is_clean(kind):
    transport = make_transport(kind, raising(httpx.ConnectError("refused")))
    open_stream = stream_opener("run_stream", kind, transport)

    with pytest.raises(TransportError) as info:
        await call(open_stream)

    assert_clean(info.value, KEY, CODE_SECRET)


async def test_open_stream_error_reply_read_failure_chain_is_clean(kind):
    transport = make_transport(kind, broken_handler(kind, status=500))
    open_stream = stream_opener("run_stream", kind, transport)

    with pytest.raises(TransportError) as info:
        await call(open_stream)

    assert_clean(info.value, KEY, CODE_SECRET)


async def test_byte_stream_read_failure_chain_is_clean(kind):
    failure = await download_error(kind)

    assert_clean(failure, KEY)


@pytest.mark.parametrize("name", STREAM_NAMES)
async def test_sse_stream_read_failure_chain_is_clean(kind, name):
    failure = await stream_error(kind, name)

    assert_clean(failure, KEY, CODE_SECRET)


async def test_pty_connect_failure_chain_is_clean(kind, monkeypatch):
    failure = await pty_error(kind, monkeypatch)

    assert_clean(failure, PTY_TOKEN)


def test_cli_key_check_failure_chain_holds_no_httpx_error(monkeypatch):
    def refuse(url: object, **kwargs: object) -> None:
        raise httpx.ConnectError(
            "refused", request=httpx.Request("GET", str(url), **{"headers": kwargs["headers"]})
        )

    monkeypatch.setattr(login_keycheck.httpx, "get", refuse)

    with pytest.raises(KeyCheckError) as info:
        login_keycheck.send_key_check(BASE, KEY)

    assert reachable(info.value) == [info.value]
    assert info.value.client is True


# --- what the error keeps instead ----------------------------------------------------------


async def test_transport_errors_name_the_cause_type(kind, monkeypatch):
    connect = await clone_error(kind, httpx.ConnectError("refused"))
    slow = await clone_error(kind, httpx.ReadTimeout("slow"))
    cut = await download_error(kind)
    refused = await pty_error(kind, monkeypatch)

    assert connect.cause_type == "ConnectError"
    assert isinstance(slow, RequestTimedOut)
    assert slow.cause_type == "ReadTimeout"
    assert cut.cause_type == "ReadError"
    assert refused.cause_type == "OSError"
    assert TransportError("x").cause_type is None
    assert RequestTimedOut("x").cause_type is None


def test_cli_never_sent_reads_cause_type():
    refused = TransportError("GET /x failed: ConnectError: refused", cause_type="ConnectError")
    cut = TransportError("GET /x failed: ReadError: cut", cause_type="ReadError")

    assert output.never_sent(refused) is True
    assert output.never_sent(cut) is False


def test_cli_never_sent_works_with_an_sdk_without_cause_type():
    """The CLI depends on a bare ``sandfort-sdk``: an older SDK's TransportError has no
    ``cause_type`` and keeps the httpx error in ``__cause__``; rendering it must not crash."""
    refused = TransportError("GET /x failed: ConnectError: refused")
    refused.__cause__ = httpx.ConnectError("refused")
    cut = TransportError("GET /x failed: ReadError: cut")
    for old in (refused, cut):
        del old.cause_type

    assert output.never_sent(refused) is True
    assert output.never_sent(cut) is False


def test_readme_errors_section_names_cause_type_and_frame_locals():
    section = README.read_text(encoding="utf-8").split("## Errors", 1)[1]

    assert "cause_type" in section
    assert "include_local_variables" in section

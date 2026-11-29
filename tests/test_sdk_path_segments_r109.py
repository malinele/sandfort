"""B66: a blank id, '.', '..' or an id with '/' or a backslash never reaches a request path.

Python SDK, round 109.

httpx removes dot segments, so ``/v1/sandboxes/..`` would be sent as ``/v1`` and a blank id
would address a collection. Every SDK method that puts an id in a path raises ``ValueError``
before any request, for both clients. ``get(ref)`` is not listed: a ref that does not start
with ``sbx_`` is a sandbox name and is looked up in the list, never put in a path.
"""

import inspect
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

SDK_SRC = Path(__file__).resolve().parents[1] / "sdk" / "python" / "src"
sys.path.insert(0, str(SDK_SRC))

import pytest  # noqa: E402
import respx  # noqa: E402
from sandfort_sdk import AsyncClient, Client  # noqa: E402
from sandfort_sdk._requests import deletable_session_path, sandbox_path, segment  # noqa: E402
from sandfort_sdk.code_contexts import (  # noqa: E402
    AsyncCodeContext,
    AsyncCodeContexts,
    CodeContext,
    CodeContexts,
)
from sandfort_sdk.fs import AsyncFs, Fs  # noqa: E402
from sandfort_sdk.git import AsyncGit, Git  # noqa: E402
from sandfort_sdk.models import SandboxInfo  # noqa: E402
from sandfort_sdk.process import AsyncProcess, Process  # noqa: E402
from sandfort_sdk.pty import AsyncPty, Pty  # noqa: E402
from sandfort_sdk.sandbox import AsyncSandbox, Sandbox  # noqa: E402

BASE = "https://sandfort.test"
KEY = "sf_test_key"
GOOD = "sbx_01HZZZZZZZZZZZZZZZZZZZZZZZ"
BAD_VALUES = ["", "   ", ".", "..", "a/b", "a\\b"]
SANDBOX_PAYLOAD = {
    "id": GOOD,
    "name": "demo",
    "state": "started",
    "resources": {"cpu_millicores": 1000, "memory_mib": 512, "disk_gib": 3},
    "network": {"block_all": False},
}
ID = object()  # marks the argument that is replaced by the bad value


# --- the helpers --------------------------------------------------------------------------


@pytest.mark.parametrize("bad", BAD_VALUES)
def test_segment_refuses_blank_dot_and_dot_dot(bad: str) -> None:
    with pytest.raises(ValueError, match="path segment"):
        segment(bad)


@pytest.mark.parametrize("bad", BAD_VALUES)
def test_sandbox_path_refuses_blank_dot_and_dot_dot(bad: str) -> None:
    with pytest.raises(ValueError, match="path segment"):
        sandbox_path(bad, "/stop")


@pytest.mark.parametrize("bad", BAD_VALUES)
def test_deletable_session_path_still_refuses_a_bad_session_id(bad: str) -> None:
    with pytest.raises(ValueError):
        deletable_session_path(GOOD, bad)


@pytest.mark.parametrize(
    ("value", "encoded"),
    [(GOOD, GOOD), ("..x", "..x"), ("a.b", "a.b"), (" x ", "%20x%20"), ("a%b", "a%25b")],
)
def test_segment_keeps_ordinary_ids_and_encodes_other_characters(value: str, encoded: str) -> None:
    assert segment(value) == encoded


def test_sandbox_path_and_the_deletable_session_path_keep_working() -> None:
    assert sandbox_path(GOOD, "/stop") == f"/v1/sandboxes/{GOOD}/stop"
    path = deletable_session_path(GOOD, "ses_1")
    assert path == f"/v1/sandboxes/{GOOD}/toolbox/process/sessions/ses_1"


# --- every method that takes an id: (owner, method, args) ----------------------------------

# Owners reachable from a client: "" is the client itself.
CLIENT_SPECS: list[tuple[str, str, tuple[Any, ...]]] = [
    ("", "start", (ID,)),
    ("", "stop", (ID,)),
    ("", "delete", (ID,)),
    ("", "set_egress_allowlist", (ID, ["a.test"])),
    ("", "set_egress_tls", (ID, [])),
    ("", "revoke_api_key", (ID,)),
    ("", "export_snapshot", (ID, "out.tar")),
    ("volumes", "get", (ID,)),
    ("volumes", "delete", (ID,)),
    ("volumes", "export", (ID, "out.tgz")),
    ("volumes", "restore", (ID, b"data")),
    ("snapshots", "get", (ID,)),
    ("snapshots", "delete", (ID,)),
    ("snapshots", "export", (ID, "out.tar")),
    ("snapshots", "follow_build_logs", (ID,)),
    ("webhooks", "get", (ID,)),
    ("webhooks", "update", (ID, {"enabled": True})),
    ("webhooks", "delete", (ID,)),
    ("webhooks", "deliveries", (ID,)),
    ("webhooks", "iter_deliveries", (ID,)),
    ("webhooks", "get_delivery", (ID, "dlv_1")),
    ("webhooks", "get_delivery", ("whk_1", ID)),
    ("webhooks", "redeliver", (ID, "dlv_1")),
    ("webhooks", "redeliver", ("whk_1", ID)),
    ("members", "set_role", (ID, "viewer")),
    ("members", "remove", (ID,)),
]

# Sandbox-scoped facades built with a bad sandbox id: (facade, method, args), every id good.
FACADE_SPECS: list[tuple[str, str, tuple[Any, ...]]] = [
    ("fs", "list_dir", ("/w",)),
    ("fs", "stat", ("/w/a",)),
    ("fs", "mkdir", ("/w/d",)),
    ("fs", "move", ("/w/a", "/w/b")),
    ("fs", "delete", ("/w/a",)),
    ("fs", "upload_file", ("/w/a", b"data")),
    ("fs", "download_file", ("/w/a",)),
    ("fs", "read_bytes", ("/w/a",)),
    ("fs", "download_dir", ("/w",)),
    ("git", "clone", ("https://git.test/r.git", "/w/r")),
    ("git", "status", ("/w/r",)),
    ("git", "add", ("/w/r",)),
    ("git", "commit", ("/w/r", "msg")),
    ("git", "push", ("/w/r",)),
    ("git", "pull", ("/w/r",)),
    ("process", "exec", ("ls",)),
    ("process", "code_run", ("python", "1")),
    ("process", "create_session", ()),
    ("process", "list_sessions", ()),
    ("process", "get_session", ("ses_1",)),
    ("process", "delete_session", ("ses_1",)),
    ("process", "execute_session_command", ("ses_1", "ls")),
    ("process", "get_command", ("ses_1", "cmd_1")),
    ("process", "get_command_logs", ("ses_1", "cmd_1")),
    ("process", "follow_logs", ("ses_1", "cmd_1")),
    ("process", "kill_command", ("ses_1", "cmd_1")),
    ("process", "start", ("make",)),
    ("pty", "create", ()),
    ("pty", "list_ptys", ()),
    ("pty", "get", ("pty_1",)),
    ("pty", "resize", ("pty_1", 24, 80)),
    ("pty", "delete", ("pty_1",)),
    ("code_contexts", "create", ()),
    ("code_contexts", "ensure", ("work",)),
    ("code_contexts", "list", ()),
]

# The same facades with a bad id in an inner id position: (facade, method, args with ID).
FACADE_ID_SPECS: list[tuple[str, str, tuple[Any, ...]]] = [
    ("process", "get_session", (ID,)),
    ("process", "delete_session", (ID,)),
    ("process", "execute_session_command", (ID, "ls")),
    ("process", "get_command", (ID, "cmd_1")),
    ("process", "get_command", ("ses_1", ID)),
    ("process", "get_command_logs", (ID, "cmd_1")),
    ("process", "get_command_logs", ("ses_1", ID)),
    ("process", "follow_logs", (ID, "cmd_1")),
    ("process", "follow_logs", ("ses_1", ID)),
    ("process", "kill_command", (ID, "cmd_1")),
    ("process", "kill_command", ("ses_1", ID)),
    ("pty", "get", (ID,)),
    ("pty", "resize", (ID, 24, 80)),
    ("pty", "delete", (ID,)),
]

FACADES = {
    "fs": (Fs, AsyncFs),
    "git": (Git, AsyncGit),
    "process": (Process, AsyncProcess),
    "pty": (Pty, AsyncPty),
    "code_contexts": (CodeContexts, AsyncCodeContexts),
}

# A bad id on a sandbox handle: method, arguments and keyword arguments.
SANDBOX_HANDLE_SPECS: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = [
    ("refresh", (), {}),
    ("start", (), {}),
    ("stop", (), {}),
    ("reset", (), {}),
    ("resize", (), {"cpu_millicores": 500}),
    ("delete", (), {}),
    ("preview", (3000,), {}),
    ("process_exec", ("ls",), {}),
    ("code_run", ("python", "1"), {}),
]
CONTEXT_HANDLE_SPECS = [("run", ("1",)), ("run_stream", ("1",)), ("interrupt", ()), ("delete", ())]


def expand(specs: list[tuple[str, str, tuple[Any, ...]]]) -> list[Any]:
    """One case per bad value, with the ``ID`` marker replaced; ids are readable test ids."""
    cases = []
    for owner, method, args in specs:
        for bad in BAD_VALUES:
            filled = tuple(bad if arg is ID else arg for arg in args)
            cases.append(pytest.param(owner, method, filled, id=f"{owner}.{method}{filled!r}"))
    return cases


async def invoke(function: Callable[..., Any], *args: Any, **kwargs: Any) -> None:
    """Call a sync or async SDK method and advance a generator it returns.

    A trailing ``dict`` in ``args`` is passed as keyword arguments.
    """
    if args and isinstance(args[-1], dict):
        args, kwargs = args[:-1], {**kwargs, **args[-1]}
    result = function(*args, **kwargs)
    if inspect.isawaitable(result):
        result = await result
    if hasattr(result, "__anext__"):
        await anext(result)
    elif inspect.isgenerator(result):
        next(result)


@pytest.fixture(params=["sync", "async"])
def kind(request: pytest.FixtureRequest) -> str:
    return str(request.param)


@pytest.fixture
async def client(kind: str):  # type: ignore[no-untyped-def]
    with respx.mock(base_url=BASE, assert_all_called=False) as router:
        instance = Client(BASE, KEY) if kind == "sync" else AsyncClient(BASE, KEY)
        instance.router = router  # type: ignore[union-attr]
        yield instance
        if kind == "sync":
            instance.close()  # type: ignore[union-attr]
        else:
            await instance.aclose()  # type: ignore[union-attr]


def assert_no_request(client: Any) -> None:
    assert client.router.calls.call_count == 0


@pytest.mark.parametrize(("owner", "method", "args"), expand(CLIENT_SPECS))
async def test_a_client_method_refuses_a_bad_id_before_any_request(client, owner, method, args):
    target = getattr(client, owner) if owner else client

    with pytest.raises(ValueError):
        await invoke(getattr(target, method), *args)

    assert_no_request(client)


def facade(client: Any, kind: str, name: str, sandbox_id: str) -> Any:
    sync_class, async_class = FACADES[name]
    return (sync_class if kind == "sync" else async_class)(sandbox_id, client._transport)


@pytest.mark.parametrize("bad", BAD_VALUES)
@pytest.mark.parametrize(("name", "method", "args"), FACADE_SPECS)
async def test_a_toolbox_method_refuses_a_bad_sandbox_id_before_any_request(
    client, kind, name, method, args, bad
):
    target = facade(client, kind, name, bad)

    with pytest.raises(ValueError):
        await invoke(getattr(target, method), *args)

    assert_no_request(client)


@pytest.mark.parametrize(("name", "method", "args"), expand(FACADE_ID_SPECS))
async def test_a_toolbox_method_refuses_a_bad_inner_id_before_any_request(
    client, kind, name, method, args
):
    target = facade(client, kind, name, GOOD)

    with pytest.raises(ValueError):
        await invoke(getattr(target, method), *args)

    assert_no_request(client)


@pytest.mark.parametrize("bad", BAD_VALUES)
@pytest.mark.parametrize(("method", "args", "kwargs"), SANDBOX_HANDLE_SPECS)
async def test_a_sandbox_handle_refuses_a_bad_id_before_any_request(
    client, kind, method, args, kwargs, bad
):
    info = SandboxInfo.from_payload({**SANDBOX_PAYLOAD, "id": bad})
    handle = (Sandbox if kind == "sync" else AsyncSandbox)(info, client._transport)

    with pytest.raises(ValueError):
        await invoke(getattr(handle, method), *args, **kwargs)

    assert_no_request(client)


@pytest.mark.parametrize("bad", BAD_VALUES)
@pytest.mark.parametrize(("method", "args"), CONTEXT_HANDLE_SPECS)
async def test_a_code_context_handle_refuses_a_bad_id_before_any_request(
    client, kind, method, args, bad
):
    handle_class = CodeContext if kind == "sync" else AsyncCodeContext
    handle = handle_class(GOOD, bad, "/w", client._transport)

    with pytest.raises(ValueError):
        await invoke(getattr(handle, method), *args)

    assert_no_request(client)

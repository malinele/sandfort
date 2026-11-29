"""B66 follow-up: an id the SDK refuses as a path segment is reported, not a traceback.

``segment()`` raises ``InvalidPathSegment``. It is a ``SandfortSDKError`` (so ``cli_errors`` and
the MCP tools report it as one ``error:`` line) and a ``ValueError`` (so callers that caught the
argument error of round 109 keep working). It is raised before any request, so json errors carry
``"source": "client"``, and the message never repeats the refused value.
"""

import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python" / "src"))
sys.path.insert(0, str(ROOT / "cli" / "src"))
sys.path.insert(0, str(ROOT / "mcp_server"))

import httpx  # noqa: E402
import pytest  # noqa: E402
import respx  # noqa: E402
import sandfort_sdk  # noqa: E402
from sandfort_cli import config  # noqa: E402
from sandfort_cli.main import create_app  # noqa: E402
from sandfort_sdk import Client, SandfortSDKError  # noqa: E402
from sandfort_sdk._requests import segment  # noqa: E402
from typer.testing import CliRunner  # noqa: E402

BASE = "http://sandfort.test"
KEY = "sf_test_key_do_not_print"
RUNNER = CliRunner()
SID = "sbx_01HZZZZZZZZZZZZZZZZZZZZZZZ"
CREATED = "2026-11-10T12:00:00Z"
SLASH_ID = "sbx_a/b"
HOSTILE_SESSION = "ses_x/../../../../v1/api-keys"
SANDBOX = {
    "id": SID,
    "name": "demo",
    "state": "started",
    "resources": {"cpu_millicores": 1000, "memory_mib": 512, "disk_gib": 3},
    "network": {"block_all": False},
    "created_at": CREATED,
}


@pytest.fixture(autouse=True)
def profile(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv(config.CONFIG_DIR_ENV, str(tmp_path / "cfg"))
    monkeypatch.delenv(config.BASE_URL_ENV, raising=False)
    monkeypatch.delenv(config.API_KEY_ENV, raising=False)
    config.save_profile(BASE, KEY)


def envelope(data: Any) -> dict[str, Any]:
    return {"success": True, "data": data, "error": None, "meta": None}


def invoke(args: list[str], *, as_json: bool = False) -> Any:
    return RUNNER.invoke(create_app(None), (["--json"] if as_json else []) + args)


# The SDK error type


@pytest.mark.parametrize("bad", ["", ".", "..", "a/b", "a\\b"])
def test_segment_raises_an_sdk_error_that_is_also_a_value_error(bad: str) -> None:
    with pytest.raises(sandfort_sdk.InvalidPathSegment) as caught:
        segment(bad)

    assert isinstance(caught.value, SandfortSDKError)
    assert isinstance(caught.value, ValueError)
    assert "path segment" in str(caught.value)


def test_the_message_never_repeats_the_refused_value() -> None:
    with pytest.raises(sandfort_sdk.InvalidPathSegment) as caught:
        segment(HOSTILE_SESSION)

    assert HOSTILE_SESSION not in str(caught.value)
    assert "v1/api-keys" not in str(caught.value)


# The CLI


@respx.mock
def test_cli_get_with_a_slash_id_is_one_error_line_and_no_request() -> None:
    result = invoke(["sandbox", "get", SLASH_ID])

    assert result.exit_code == 1
    assert result.output.count("error:") == 1
    assert "path segment" in result.output
    assert "Traceback" not in result.output
    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert respx.calls.call_count == 0


@respx.mock
def test_cli_json_error_for_a_slash_id_is_one_document_marked_client() -> None:
    result = invoke(["sandbox", "get", SLASH_ID], as_json=True)

    assert result.exit_code == 1
    document = json.loads(result.output)
    assert document["error"]["source"] == "client"
    assert "path segment" in document["error"]["message"]
    assert SLASH_ID not in result.output
    assert respx.calls.call_count == 0


@respx.mock
def test_cli_snapshot_rm_with_a_slash_id_is_an_error_line() -> None:
    result = invoke(["snapshot", "rm", "snap_a/b"])

    assert result.exit_code == 1
    assert "error:" in result.output
    assert "Traceback" not in result.output
    assert respx.calls.call_count == 0


@respx.mock
def test_cli_cmd_start_with_a_hostile_server_session_id_is_an_error_line() -> None:
    session = {"id": HOSTILE_SESSION, "sandbox_id": SID, "state": "open", "created_at": CREATED}
    respx.get(f"{BASE}/v1/sandboxes/{SID}").mock(
        return_value=httpx.Response(200, json=envelope(SANDBOX))
    )
    sessions = respx.post(f"{BASE}/v1/sandboxes/{SID}/toolbox/process/sessions").mock(
        return_value=httpx.Response(200, json=envelope(session))
    )

    result = invoke(["cmd", "start", SID, "sleep 1"])

    assert result.exit_code == 125  # the status of a platform or CLI failure, see `cmd start`
    assert "error:" in result.output
    assert "Traceback" not in result.output
    assert sessions.call_count == 1
    assert [call.request.method for call in respx.calls] == ["GET", "POST"]


# The MCP tools


def client_holder(monkeypatch: pytest.MonkeyPatch) -> None:
    import sandfort_mcp

    client = Client(base_url=BASE, api_key=KEY)
    monkeypatch.setattr(sandfort_mcp, "HOLDER", SimpleNamespace(get=lambda: client))


@respx.mock
def test_mcp_tools_report_a_slash_id_as_an_error_text(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("mcp.server.mcpserver")
    import sandfort_mcp

    client_holder(monkeypatch)

    results = [
        sandfort_mcp.run_command(SLASH_ID, "ls"),
        sandfort_mcp.run_code(SLASH_ID, "python", "print(1)"),
        sandfort_mcp.stop_sandbox(SLASH_ID),
        sandfort_mcp.delete_sandbox(SLASH_ID),
        sandfort_mcp.start_sandbox(SLASH_ID),
    ]

    for result in results:
        assert result.startswith("error: ")
        assert "path segment" in result
    assert respx.calls.call_count == 0

"""B172: the MCP create_sandbox tool passes snapshot_only to the SDK."""

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python" / "src"))
sys.path.insert(0, str(ROOT / "mcp_server"))

import pytest  # noqa: E402

pytest.importorskip("mcp.server.mcpserver")

import sandfort_mcp  # noqa: E402


class StubClient:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def create_sandbox(self, **kwargs: Any) -> SimpleNamespace:
        self.calls.append(kwargs)
        return SimpleNamespace(id="sbx_1", state="started")


@pytest.fixture
def stub(monkeypatch: pytest.MonkeyPatch) -> StubClient:
    client = StubClient()
    monkeypatch.setattr(sandfort_mcp, "HOLDER", SimpleNamespace(get=lambda: client))
    return client


def test_snapshot_only_true_reaches_the_sdk_call(stub: StubClient) -> None:
    sandfort_mcp.create_sandbox(snapshot="my-snap", snapshot_only=True)

    assert stub.calls == [{"name": None, "snapshot": "my-snap", "snapshot_only": True}]


def test_an_unset_snapshot_only_is_not_sent(stub: StubClient) -> None:
    sandfort_mcp.create_sandbox(snapshot="my-snap")

    assert "snapshot_only" not in stub.calls[0]


def test_snapshot_only_false_is_not_sent_so_an_older_sdk_keeps_working(stub: StubClient) -> None:
    sandfort_mcp.create_sandbox(snapshot="my-snap", snapshot_only=False)

    assert "snapshot_only" not in stub.calls[0]


def test_the_tool_text_says_what_snapshot_only_does() -> None:
    doc = " ".join((sandfort_mcp.create_sandbox.__doc__ or "").split())

    assert "snapshot_only" in doc
    assert "404" in doc


def test_the_input_schema_lists_a_boolean_snapshot_only() -> None:
    tool = {t.name: t for t in asyncio.run(sandfort_mcp.mcp.list_tools())}["create_sandbox"]

    assert "boolean" in str(tool.input_schema["properties"]["snapshot_only"])

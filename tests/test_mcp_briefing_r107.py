"""B54: the MCP tool ``get_sandbox_briefing`` returns the briefing builder's text."""

from __future__ import annotations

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
from sandfort_sdk import ApiError  # noqa: E402
from sandfort_sdk.briefing import build_briefing  # noqa: E402
from sandfort_sdk.models import Resources, SandboxInfo  # noqa: E402

SID = "sbx_01HZZZZZZZZZZZZZZZZZZZZZZZ"
TOOL = "get_sandbox_briefing"
SECRET = "sf_live_0123456789abcdef"
PROXY = "http://sbx:proxy-pass-123@egress.internal:3128"


def record(isolation: str = "microvm") -> SandboxInfo:
    return SandboxInfo(
        id=SID,
        name="demo",
        state="started",
        resources=Resources(cpu_millicores=2000, memory_mib=1024, disk_gib=4),
        env={"SANDFORT_API_KEY": SECRET, "HTTPS_PROXY": PROXY},
        labels={"owner": "label-value-42"},
        isolation=isolation,
        egress_allowlist=("pypi.org",),
    )


class StubClient:
    def __init__(self, info: SandboxInfo) -> None:
        self.info = info
        self.calls: list[str] = []
        self.error: Exception | None = None

    def get(self, sandbox_id: str) -> SimpleNamespace:
        self.calls.append(sandbox_id)
        if self.error is not None:
            raise self.error
        return SimpleNamespace(id=sandbox_id, info=self.info)


@pytest.fixture
def stub(monkeypatch: pytest.MonkeyPatch) -> StubClient:
    client = StubClient(record())
    monkeypatch.setattr(sandfort_mcp, "HOLDER", SimpleNamespace(get=lambda: client))
    return client


def test_tool_is_listed_with_one_required_sandbox_id() -> None:
    tools = {t.name: t for t in asyncio.run(sandfort_mcp.mcp.list_tools())}

    schema = tools[TOOL].input_schema
    assert set(schema["properties"]) == {"sandbox_id"}
    assert schema["required"] == ["sandbox_id"]
    assert "briefing" in (tools[TOOL].description or "").lower()


def test_tool_returns_the_same_text_as_the_builder(stub: StubClient) -> None:
    text = sandfort_mcp.get_sandbox_briefing(SID)

    assert text == build_briefing(stub.info)
    assert stub.calls == [SID]
    assert 'isolation tier "microvm"' in text


def test_tool_through_the_protocol_returns_the_same_text(stub: StubClient) -> None:
    result: Any = asyncio.run(sandfort_mcp.mcp.call_tool(TOOL, {"sandbox_id": SID}))

    assert [block.text for block in result.content] == [build_briefing(stub.info)]


def test_tool_text_has_no_env_label_or_proxy_values(stub: StubClient) -> None:
    text = sandfort_mcp.get_sandbox_briefing(SID)

    for forbidden in (SECRET, PROXY, "proxy-pass-123", "egress.internal", "label-value-42"):
        assert forbidden not in text
    assert "SANDFORT_" not in text


def test_sdk_errors_come_back_as_error_text(stub: StubClient) -> None:
    stub.error = ApiError("sandbox not found", status_code=404, code="NOT_FOUND")

    text = sandfort_mcp.get_sandbox_briefing(SID)

    assert text.startswith("error: ")
    assert "sandbox not found" in text


def test_missing_configuration_comes_back_as_error_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def raise_config() -> Any:
        raise sandfort_mcp.ConfigError("missing required environment variable(s): X")

    monkeypatch.setattr(sandfort_mcp, "HOLDER", SimpleNamespace(get=raise_config))

    assert sandfort_mcp.get_sandbox_briefing(SID).startswith("error: missing required")


def test_an_sdk_without_the_builder_gives_a_clear_error(
    stub: StubClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(sys.modules, "sandfort_sdk.briefing", None)

    text = sandfort_mcp.get_sandbox_briefing(SID)

    assert text.startswith("error: ")
    assert "sandfort-sdk" in text

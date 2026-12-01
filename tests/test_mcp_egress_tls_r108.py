"""MCP ``create_sandbox`` argument ``egress_tls_hosts`` (credential injection phase 1a)."""

import asyncio
import json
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
from sandfort_sdk import EgressTlsRule  # noqa: E402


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


def test_the_hosts_become_egress_tls_rules_next_to_the_allowlist(stub: StubClient) -> None:
    result = sandfort_mcp.create_sandbox(
        egress_allowlist=["api.example.com", "git.example.com"],
        egress_tls_hosts=["api.example.com"],
    )

    assert json.loads(result) == {"id": "sbx_1", "state": "started"}
    assert stub.calls == [
        {
            "name": None,
            "snapshot": None,
            "egress_allowlist": ["api.example.com", "git.example.com"],
            "egress_tls": [EgressTlsRule("api.example.com")],
        }
    ]


def test_none_leaves_the_field_out_and_an_empty_list_is_passed_on(stub: StubClient) -> None:
    sandfort_mcp.create_sandbox()
    sandfort_mcp.create_sandbox(egress_allowlist=[], egress_tls_hosts=[])

    assert "egress_tls" not in stub.calls[0]
    assert stub.calls[1]["egress_tls"] == []


def test_the_tool_documents_the_argument_and_its_limit() -> None:
    tool = {t.name: t for t in asyncio.run(sandfort_mcp.mcp.list_tools())}["create_sandbox"]

    assert "egress_tls_hosts" in tool.input_schema["properties"]
    doc = sandfort_mcp.create_sandbox.__doc__ or ""
    assert "egress_tls_hosts" in doc
    assert "refuses" in doc
    assert "403" in doc
    assert "older than round 114" in " ".join(doc.split())

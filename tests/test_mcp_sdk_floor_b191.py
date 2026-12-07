"""B191: the sandfort-sdk floor of sandfort-mcp and the version strings of the next release.

`create_sandbox(snapshot_only=...)` exists in the SDK only after 0.1.0b96, and the MCP tool sends
the flag when it is true, so a floor of 0.1.0b95 lets `snapshot_only=True` raise TypeError on an
older SDK. The wheel version follows the public tag, so the next tag v0.1.0-beta.97 carries it.
"""

from __future__ import annotations

import inspect
import json
import re
import sys
import tomllib
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from packaging.requirements import Requirement
from packaging.version import Version

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python" / "src"))

NEXT_MCP_VERSION = "0.1.3"
LAST_SDK_WITHOUT_SNAPSHOT_ONLY = Version("0.1.0b96")
SDK_WITH_SNAPSHOT_ONLY = Version("0.1.0b97")


def _pyproject() -> dict[str, Any]:
    return tomllib.loads((ROOT / "mcp_server" / "pyproject.toml").read_text())


def _sdk_floor() -> Version:
    requirements = [Requirement(t) for t in _pyproject()["project"]["dependencies"]]
    sdk = next(r for r in requirements if r.name == "sandfort-sdk")
    floors = [Version(spec.version) for spec in sdk.specifier if spec.operator in (">=", "==")]
    assert floors, "sandfort-sdk has no lower bound"
    return max(floors)


def test_floor_is_the_release_that_carries_snapshot_only() -> None:
    floor = _sdk_floor()
    assert floor > LAST_SDK_WITHOUT_SNAPSHOT_ONLY
    assert floor >= SDK_WITH_SNAPSHOT_ONLY


def test_the_source_tree_sdk_really_has_snapshot_only() -> None:
    # The floor is only honest if the SDK in this tree takes the argument it promises.
    from sandfort_sdk.async_client import AsyncClient
    from sandfort_sdk.client import Client

    for cls in (Client, AsyncClient):
        assert "snapshot_only" in inspect.signature(cls.create_sandbox).parameters, cls


def test_mcp_tool_sends_snapshot_only_so_the_floor_matters() -> None:
    # Behavioural: the tool must hand snapshot_only=True to the SDK call, which is the only
    # reason an SDK older than the floor would raise TypeError.
    sys.path.insert(0, str(ROOT / "mcp_server"))
    pytest.importorskip("mcp.server.mcpserver")
    import sandfort_mcp

    calls: list[dict[str, Any]] = []

    class Stub:
        def create_sandbox(self, **kwargs: Any) -> SimpleNamespace:
            calls.append(kwargs)
            return SimpleNamespace(id="sbx_1", state="started")

    holder = SimpleNamespace(get=lambda: Stub())
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(sandfort_mcp, "HOLDER", holder)
        sandfort_mcp.create_sandbox(snapshot="my-snap", snapshot_only=True)

    assert calls[0]["snapshot_only"] is True


def test_pyproject_version_is_the_next_mcp_release() -> None:
    assert _pyproject()["project"]["version"] == NEXT_MCP_VERSION


def test_registry_server_json_agrees_with_pyproject() -> None:
    server = json.loads((ROOT / "server.json").read_text())
    version = _pyproject()["project"]["version"]
    assert server["version"] == version
    pypi = [p for p in server["packages"] if p["registryType"] == "pypi"]
    assert [p["identifier"] for p in pypi] == ["sandfort-mcp"]
    assert pypi[0]["version"] == version


def test_plugin_mcp_json_pins_the_same_version() -> None:
    plugin = ROOT / "integrations" / "skills" / "sandfort-sandbox" / ".mcp.json"
    args = json.loads(plugin.read_text())["mcpServers"]["sandfort"]["args"]
    assert f"sandfort-mcp=={_pyproject()['project']['version']}" in args


def test_annotations_test_constant_agrees_with_pyproject() -> None:
    text = (ROOT / "tests" / "test_mcp_annotations_g18.py").read_text()
    match = re.search(r'^MCP_VERSION = "([^"]+)"$', text, re.MULTILINE)
    assert match, "MCP_VERSION constant not found"
    assert match.group(1) == _pyproject()["project"]["version"]


def test_changelog_publishing_order_names_every_step_in_order() -> None:
    # The sdk must be on PyPI before the 0.1.3 wheel, and the pending registry publish of
    # 0.1.2 can no longer use this tree's server.json, so the entry says so.
    text = (ROOT / "CHANGELOG.md").read_text()
    line = next(ln for ln in text.splitlines() if ln.startswith("- B191 "))
    pending = line.index("pending")
    sdk = line.index("`sandfort-sdk` 0.1.0b97 on PyPI")
    mcp = line.index("`sandfort-mcp` 0.1.3 on PyPI")
    registry = line.index("registry entry for 0.1.3")
    assert "0.1.2" in line[pending - 80 : pending + 200]
    assert pending < sdk < mcp < registry

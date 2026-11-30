"""Round 110 (B96): the SDK bounds httpx below 1.0 and websockets at the version pty.py needs.

pip with ``--pre`` resolved httpx 1.0.dev6, which has no ``httpx.HTTPError``, so
``import sandfort_sdk`` failed. The bound keeps every 1.0 pre-release out. ``pty.py`` calls
the sync ``connect(url, legacy=True, ...)``, and that parameter first exists in websockets 17.1.
In 13.0 through 17.0 the sync ``connect`` forwards unknown keywords to ``socket.create_connection``
and raises ``TypeError``. ``websockets.asyncio`` alone would only need 13. The tests read the
project file and the installed versions only, with no network and no venv.
"""

import inspect
import tomllib
from importlib.metadata import version
from pathlib import Path

import pytest
from packaging.requirements import Requirement
from packaging.version import Version
from websockets.sync import client as sync_ws

ROOT = Path(__file__).resolve().parent.parent
SDK_PYPROJECT = ROOT / "sdk" / "python" / "pyproject.toml"
OTHER_PYPROJECTS = [
    ROOT / "pyproject.toml",
    ROOT / "cli" / "pyproject.toml",
    ROOT / "mcp_server" / "pyproject.toml",
]
HTTPX_FLOOR = Version("0.27")
# The sync connect in pty.py passes legacy=True, which needs 17.1 (asyncio alone needs 13).
WEBSOCKETS_FLOOR = Version("17.1")
PRE_RELEASES_OF_1_0 = ["1.0.dev6", "1.0.0a1", "1.0"]


def _requirements(path: Path, name: str) -> list[Requirement]:
    project = tomllib.loads(path.read_text(encoding="utf-8"))["project"]
    found = [req for req in map(Requirement, project.get("dependencies", [])) if req.name == name]
    inactive = [str(req) for req in found if req.marker and not req.marker.evaluate()]
    assert not inactive, f"{name} requirement does not apply on this Python: {inactive}"
    return found


def _sdk_requirement(name: str) -> Requirement:
    [requirement] = _requirements(SDK_PYPROJECT, name)
    return requirement


def _lower_bounds(requirement: Requirement) -> list[Version]:
    return [Version(s.version) for s in requirement.specifier if s.operator in (">=", ">")]


@pytest.mark.parametrize("candidate", PRE_RELEASES_OF_1_0)
def test_sdk_httpx_requirement_rejects_the_1_0_prereleases(candidate):
    spec = _sdk_requirement("httpx").specifier

    assert not spec.contains(candidate, prereleases=True)


def test_sdk_httpx_requirement_has_the_0_27_floor():
    requirement = _sdk_requirement("httpx")
    spec = requirement.specifier

    assert _lower_bounds(requirement) == [HTTPX_FLOOR]
    assert not spec.contains("0.26.0")
    assert spec.contains("0.27.0")
    assert spec.contains("0.28.1")


def test_sdk_websockets_requirement_has_the_floor_pty_needs():
    requirement = _sdk_requirement("websockets")

    assert _lower_bounds(requirement) == [WEBSOCKETS_FLOOR]
    assert not requirement.specifier.contains("12.0")
    assert not requirement.specifier.contains("13.0")
    assert not requirement.specifier.contains("16.0")
    assert not requirement.specifier.contains("17.0")
    assert requirement.specifier.contains("17.1")


def test_installed_websockets_sync_connect_accepts_legacy():
    assert "legacy" in inspect.signature(sync_ws.connect).parameters


@pytest.mark.parametrize("name", ["httpx", "websockets"])
def test_installed_version_is_inside_the_sdk_bound(name):
    assert Version(version(name)) in _sdk_requirement(name).specifier


@pytest.mark.parametrize("path", OTHER_PYPROJECTS, ids=["server", "cli", "mcp_server"])
def test_server_cli_and_mcp_do_not_name_httpx_without_the_bound(path):
    if not path.exists():
        pytest.skip(f"{path.name} not present")
    sdk_spec = _sdk_requirement("httpx").specifier

    for requirement in _requirements(path, "httpx"):
        assert requirement.specifier == sdk_spec

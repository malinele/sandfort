"""Release prep for v0.1.0-beta.97: the CLI needs the SDK release that carries what it imports.

The CLI imports `DependantKeysWarning`, `KeyRotationError` and `sandfort_sdk.issues` at load. The
b96 SDK has none of them, so a new CLI wheel next to an old SDK fails every command with
ImportError. A bare `sandfort-sdk` requirement lets pip keep the old SDK.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest
from packaging.requirements import Requirement
from packaging.version import Version

ROOT = Path(__file__).resolve().parents[1]
SDK_WITH_CLI_IMPORTS = Version("0.1.0b97")
LAST_SDK_WITHOUT_THEM = Version("0.1.0b96")


def _sdk_requirement() -> Requirement:
    data = tomllib.loads((ROOT / "cli" / "pyproject.toml").read_text(encoding="utf-8"))
    requirements = [Requirement(text) for text in data["project"]["dependencies"]]
    return next(r for r in requirements if r.name == "sandfort-sdk")


def test_cli_requires_a_sdk_with_a_lower_bound() -> None:
    lower = [s for s in _sdk_requirement().specifier if s.operator in (">=", "==")]
    assert lower, "sandfort-sdk has no lower bound"
    assert max(Version(s.version) for s in lower) >= SDK_WITH_CLI_IMPORTS


def test_the_floor_excludes_the_sdk_that_lacks_the_imports() -> None:
    assert not _sdk_requirement().specifier.contains(LAST_SDK_WITHOUT_THEM, prereleases=True)
    assert _sdk_requirement().specifier.contains(SDK_WITH_CLI_IMPORTS, prereleases=True)


def test_the_source_tree_sdk_has_what_the_cli_imports(monkeypatch: pytest.MonkeyPatch) -> None:
    # The floor is only honest if the SDK of this tree exports what the CLI loads at start.
    monkeypatch.syspath_prepend(str(ROOT / "sdk" / "python" / "src"))
    import sandfort_sdk
    import sandfort_sdk.issues  # noqa: F401

    assert hasattr(sandfort_sdk, "DependantKeysWarning")
    assert hasattr(sandfort_sdk, "KeyRotationError")

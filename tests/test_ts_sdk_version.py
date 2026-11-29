"""Every place that records the TypeScript SDK version agrees on one version."""

import json
import re
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
TS = ROOT / "sdk" / "typescript"
PACKAGE_NAME = "@sandfort/sdk"
# Release checklist values, moved forward on every bump (see the checklist tests below).
PUBLISHED = "0.2.3"
EXPECTED = "0.2.4"
VERSION_CONST = re.compile(r'^export const VERSION(?::\s*string)?\s*=\s*"([^"]+)";', re.MULTILINE)


def load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def version_constant(source: str) -> str:
    match = VERSION_CONST.search(source)
    assert match is not None, "src/version.ts has no VERSION constant"
    return match.group(1)


def recorded_versions() -> dict[str, str]:
    pkg = load(TS / "package.json")
    lock = load(TS / "package-lock.json")
    source = (TS / "src" / "version.ts").read_text(encoding="utf-8")
    return {
        "package.json": pkg["version"],
        "package-lock.json version": lock["version"],
        'package-lock.json packages[""]': lock["packages"][""]["version"],
        "src/version.ts": version_constant(source),
    }


def test_version_constant_skips_a_commented_decoy() -> None:
    source = '// export const VERSION = "9.9.9";\nexport const VERSION = "1.2.3";\n'
    assert version_constant(source) == "1.2.3"


def test_version_constant_accepts_a_type_annotation() -> None:
    assert version_constant('export const VERSION: string = "1.2.3";\n') == "1.2.3"


def test_every_record_names_the_same_version() -> None:
    versions = recorded_versions()
    assert len(set(versions.values())) == 1, versions


def recorded_names() -> dict[str, str]:
    pkg = load(TS / "package.json")
    lock = load(TS / "package-lock.json")
    return {
        "package.json": pkg["name"],
        "package-lock.json name": lock["name"],
        'package-lock.json packages[""]': lock["packages"][""]["name"],
    }


@pytest.mark.parametrize("record", list(recorded_names()))
def test_package_name_is_the_sdk_name(record: str) -> None:
    assert recorded_names()[record] == PACKAGE_NAME


# Release checklist, updated on every bump. PUBLISHED names the version already on npm and
# EXPECTED the one being prepared. When EXPECTED is published, set PUBLISHED to it and EXPECTED
# to the next version in the same change that bumps the SDK. The tests above stay as they are.


def test_no_record_names_the_published_version() -> None:
    versions = recorded_versions()
    assert PUBLISHED not in versions.values(), versions


def test_every_record_names_the_expected_version() -> None:
    versions = recorded_versions()
    assert set(versions.values()) == {EXPECTED}, versions

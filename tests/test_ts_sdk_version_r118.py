"""Round 118: the TypeScript SDK source tree is at 0.3.0 and its README explains the release."""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TS = ROOT / "sdk" / "typescript"
RELEASE = "0.3.0"
PUBLISHED = "0.2.6"
VERSION_CONST = re.compile(r'^export const VERSION(?::\s*string)?\s*=\s*"([^"]+)";', re.MULTILINE)


def test_package_json_names_the_release() -> None:
    package = json.loads((TS / "package.json").read_text(encoding="utf-8"))
    assert package["version"] == RELEASE


def test_package_lock_names_the_release_twice() -> None:
    lock = json.loads((TS / "package-lock.json").read_text(encoding="utf-8"))
    assert lock["version"] == RELEASE
    assert lock["packages"][""]["version"] == RELEASE


def test_version_constant_agrees_with_package_json() -> None:
    source = (TS / "src" / "version.ts").read_text(encoding="utf-8")
    match = VERSION_CONST.search(source)
    assert match is not None
    assert match.group(1) == RELEASE


def test_readme_has_a_section_for_the_release() -> None:
    readme = (TS / "README.md").read_text(encoding="utf-8")
    assert f"## Changes in {RELEASE}" in readme
    assert f"since {PUBLISHED}" in readme


def test_readme_section_names_the_additions_and_the_breaking_changes() -> None:
    readme = (TS / "README.md").read_text(encoding="utf-8")
    start = readme.index(f"## Changes in {RELEASE}")
    end = readme.find("\n## ", start + 1)
    section = readme[start : end if end != -1 else len(readme)]
    for name in (
        "sandbox.issues",
        "verifyWebhook",
        "apiKeys.rotate",
        "webhooks.rotateSecret",
        "snapshotOnly",
        "BREAKING",
        "Migration",
    ):
        assert name in section, name
    assert ";" not in section and "—" not in section


def test_changelog_has_the_release_entry_under_round_118() -> None:
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    start = text.index("#### Round 118 (after tag v0.1.0-beta.96)")
    end = text.index("#### Round 117", start)
    assert "@sandfort/sdk` 0.3.0" in text[start:end]


# Review fixes (round 118, lane R118-F second commit)

README = TS / "README.md"
SRC = TS / "src"
DOC_FILES = (ROOT / "docs" / "governance.md", ROOT / "docs" / "audit-for-reviewers.md")
TGZ_NAME = re.compile(r"sandfort-sdk-(\d+\.\d+\.\d+)\.tgz")


def _release_section() -> str:
    readme = README.read_text(encoding="utf-8")
    start = readme.index(f"## Changes in {RELEASE}")
    end = readme.find("\n## ", start + 1)
    return readme[start : end if end != -1 else len(readme)]


def _breaking_block() -> str:
    section = _release_section()
    start = section.index("### BREAKING")
    end = section.find("\n### ", start + 1)
    return section[start : end if end != -1 else len(section)]


def _round_118_entry() -> str:
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    start = text.index("@sandfort/sdk` 0.3.0 (release preparation")
    end = text.index("\n", start)
    return text[start:end]


def test_no_promise_of_a_break_in_the_release_that_is_being_prepared() -> None:
    """The source tree is at the release, so a text that promises the release does not hold."""
    for path in sorted(SRC.glob("*.ts")):
        if path.name == "version.ts":
            continue
        assert RELEASE not in path.read_text(encoding="utf-8"), path.name
    outside = README.read_text(encoding="utf-8").replace(_release_section(), "")
    assert RELEASE not in TGZ_NAME.sub("", outside)
    for doc in DOC_FILES:
        assert f"`@sandfort/sdk` {RELEASE}" not in doc.read_text(encoding="utf-8"), doc.name


def test_release_section_says_the_two_breaks_are_deferred() -> None:
    section = _release_section()
    assert "Deferred" in section
    assert "SANDFORT_UNBOUND_ORG" in section
    assert "InsecureBaseUrlWarning" in section


def test_breaking_block_names_the_type_level_changes_with_a_migration() -> None:
    block = _breaking_block()
    for name in (
        "ApiKeyInfo",
        "`platformAdmin` (`boolean`)",
        "platformAdmin: false",
        "sharedVolumeLabels: null",
        '"expired"',
        "Migration",
    ):
        assert name in block, name
    assert "no source level breaking change" not in README.read_text(encoding="utf-8")
    assert "no source level breaking change" not in _round_118_entry()


def test_breaking_block_keeps_only_changes_after_beta_96() -> None:
    block = _breaking_block()
    for old in ("B74", "B90", "B98", "B130"):
        assert old not in block, old
    for new in ("B97b", "B87", "B132", "B73"):
        assert new in block, new
    assert "rounds 115 to 118" in " ".join(README.read_text(encoding="utf-8").split())
    entry = _round_118_entry()
    assert "rounds 113 to 117" not in entry
    assert "rounds 115 to 117" in entry
    for old in ("B74", "B98", "B130"):
        assert f"B87, B97b, {old}" not in entry


def test_readme_names_methods_that_exist() -> None:
    assert "createApiKey" not in README.read_text(encoding="utf-8")
    assert "client.apiKeys.create" in _release_section()


def test_readme_install_steps_name_the_current_tarball() -> None:
    names = set(TGZ_NAME.findall(README.read_text(encoding="utf-8")))
    assert names == {RELEASE}

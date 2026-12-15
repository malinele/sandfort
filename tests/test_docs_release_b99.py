"""Release 0.1.0b99 preparation: the public facts and the changelog entry.

The site ledger of this release moved to 0.1.0b100, see tests/test_docs_release_b100.py.

The tests read exported repository files only. The pins on the private runbook and on the
client notice draft are in tests/test_notice_beta_terms_amendment_w1l12.py, which the public
export leaves out. `v0.1.0-beta.99` carries rounds 126 and 127 and nothing else: no migration
and no client package.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PREP_HEADING = "#### Release preparation for v0.1.0-beta.99 (after tag v0.1.0-beta.98)"
ROUND_127_HEADING = "#### Round 127 (after tag v0.1.0-beta.98)"


def _flat(text: str) -> str:
    return " ".join(text.split())


def _read(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def _prep_section() -> str:
    text = _read("CHANGELOG.md")
    assert text.count(PREP_HEADING) == 1
    start = text.index(PREP_HEADING)
    return text[start : text.index(ROUND_127_HEADING)]


# CHANGELOG


def test_prep_entry_sits_directly_above_round_127() -> None:
    text = _read("CHANGELOG.md")
    assert text.index(PREP_HEADING) < text.index(ROUND_127_HEADING)
    between = _prep_section()[len(PREP_HEADING) :]
    assert "#### " not in between


def test_prep_entry_states_the_release_scope() -> None:
    section = _flat(_prep_section())
    for pinned in (
        "round 126 (B279, B280)",
        "round 127 (B268, B269, B273, B278 steps 2, 3, 4 and the first half of 6, B283)",
        "server release",
        "no migration",
        "`alembic_version` stays `0032`",
        "95 operations on 73 paths",
        "BREAKING",
        "tests/test_docs_release_b99.py",
    ):
        assert pinned in section, pinned


def test_prep_entry_names_every_breaking_item() -> None:
    section = _flat(_prep_section())
    scope = section[section.index("BREAKING") :]
    for item in ("B279", "B280", "B278 step 2", "B278 step 4", "B283"):
        assert item in scope, item


def test_prep_entry_has_no_em_dash_and_no_semicolon() -> None:
    section = _prep_section()
    assert "—" not in section
    assert ";" not in section


# Docs sweep


def test_no_doc_names_round_126_or_127_as_unreleased() -> None:
    unreleased = re.compile(
        r"round 12[67][^.]{0,120}(not released|unreleased|not in a tagged release)", re.I
    )
    for path in sorted((ROOT / "docs").glob("*.md")):
        assert not unreleased.search(_flat(path.read_text(encoding="utf-8"))), path.name

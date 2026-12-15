"""Release 0.1.0b100 preparation: the public facts, the changelog entry and the site ledger.

The tests read exported repository files only. The pins on the private runbook and on the
client notice draft are in tests/test_notice_beta_terms_amendment_w1l12.py, which the public
export leaves out. `v0.1.0-beta.100` carries rounds 128 and 129 on top of the tree of
`v0.1.0-beta.99`, which the hosted beta never ran: no migration and no client package.
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PREP_HEADING = "#### Release preparation for v0.1.0-beta.100 (after tag v0.1.0-beta.99)"
ROUND_129_HEADING = "#### Round 129 (after tag v0.1.0-beta.99)"
HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head")


def _flat(text: str) -> str:
    return " ".join(text.split())


def _read(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def _prep_section() -> str:
    text = _read("CHANGELOG.md")
    assert text.count(PREP_HEADING) == 1
    start = text.index(PREP_HEADING)
    return text[start : text.index(ROUND_129_HEADING)]


# CHANGELOG


def test_prep_entry_sits_directly_above_round_129() -> None:
    text = _read("CHANGELOG.md")
    assert text.index(PREP_HEADING) < text.index(ROUND_129_HEADING)
    between = _prep_section()[len(PREP_HEADING) :]
    assert "#### " not in between


def test_prep_entry_states_the_release_scope() -> None:
    section = _flat(_prep_section())
    for pinned in (
        "round 128 (B286, B283, B278, B274, B245, B246, B248)",
        "round 129 (B157, B247, B13, B287, G29)",
        "`v0.1.0-beta.99`",
        "never ran",
        "server release",
        "no migration",
        "`alembic_version` stays `0032`",
        "95 operations on 73 paths",
        "Nothing in rounds 128 and 129 is BREAKING",
        "tests/test_docs_release_b100.py",
    ):
        assert pinned in section, pinned


def test_prep_entry_has_no_em_dash_and_no_semicolon() -> None:
    section = _prep_section()
    assert "—" not in section
    assert ";" not in section


# Site ledger


def _spec_counts() -> tuple[int, int]:
    spec = json.loads(_read("openapi/sandfort.v1.json"))
    operations = sum(1 for item in spec["paths"].values() for key in item if key in HTTP_METHODS)
    return operations, len(spec["paths"])


def test_site_ledger_names_release_0_1_0_b100_with_the_spec_count() -> None:
    operations, paths = _spec_counts()
    assert (operations, paths) == (95, 73)
    html = _read("site/index.html")
    assert f"<b>{operations}</b> HTTP operations in 0.1.0b100" in html
    assert "HTTP operations in 0.1.0b99" not in html


def test_readme_and_site_describe_the_b100_tree_as_the_counted_one() -> None:
    assert "the tree released as `v0.1.0-beta.100`" in _read("README.md")
    assert "the tree released as 0.1.0b100" in _read("site/index.html")

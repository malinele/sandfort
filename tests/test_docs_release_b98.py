"""Release 0.1.0b98 docs: egress summaries are in the release, and the 0032 rollback note.

The tests read repository files only. They pin the wording facts, not whole paragraphs.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PAGES = ("operations", "governance", "security")
STALE = "not in a tagged release"
ALEMBIC_ERROR = "Can't locate revision identified by '0032'"


def _flat(path: Path) -> str:
    return " ".join(path.read_text(encoding="utf-8").split())


def _html_text(path: Path) -> str:
    text = re.sub(r"<[^>]+>", "", path.read_text(encoding="utf-8"))
    text = text.replace("&#x27;", "'").replace("&#39;", "'").replace("&amp;", "&")
    return " ".join(text.split())


def _sources() -> list[tuple[str, str]]:
    found = [(f"docs/{name}.md", _flat(ROOT / "docs" / f"{name}.md")) for name in PAGES]
    found += [
        (f"site/docs/{name}.html", _html_text(ROOT / "site" / "docs" / f"{name}.html"))
        for name in PAGES
    ]
    return found


def _egress_section(label: str, text: str) -> str:
    """The opening paragraph of the egress summaries section, found by its backlog id."""
    start = text.index("backlog B5") - len("This is in release `0.1.0b98` (tag `v0.1.0-beta.98`, ")
    return text[max(start, 0) : max(start, 0) + 700]


@pytest.mark.parametrize(("label", "text"), _sources())
def test_egress_summaries_are_in_release_0_1_0_b98(label: str, text: str) -> None:
    assert STALE not in text, label
    section = _egress_section(label, text)
    assert "0.1.0b98" in section, label
    assert "v0.1.0-beta.98" in section, label
    assert "hosted beta `0.1.0b97`" not in section, label


@pytest.mark.parametrize(("label", "text"), _sources())
def test_egress_summaries_stay_off_until_set_up(label: str, text: str) -> None:
    section = _egress_section(label, text)
    assert "off until an operator sets it up" in section, label
    assert "SANDFORT_EGRESS_REPORT_ROUTE_ENABLED" in text, label


def test_operations_says_the_report_route_and_interval_are_off_by_default() -> None:
    text = _flat(ROOT / "docs" / "operations.md")
    start = text.index("### Egress traffic summaries")
    section = text[start : start + 2200]
    assert "No file under `deploy/` sets these variables" in section
    assert "hosted beta has it turned on" not in section
    assert "`SANDFORT_EGRESS_REPORT_S`" in section
    assert "phase 6" in section
    # Postgres tests of the flow exist (B223), so the open check is the live one, not a database.
    assert "a real database" not in section


@pytest.mark.parametrize(("label", "text"), _sources()[:2])
def test_the_open_check_is_named_as_a_live_deployment(label: str, text: str) -> None:
    section = _egress_section(label, text)
    assert "checked on a live deployment" in section, label
    assert "docs/egress-v2-design.md" in section, label


def test_governance_says_the_interval_defaults_to_zero() -> None:
    section = _egress_section("governance", _flat(ROOT / "docs" / "governance.md"))
    assert "`SANDFORT_EGRESS_REPORT_S` defaults to `0`" in section


@pytest.mark.parametrize(
    "text",
    [
        _flat(ROOT / "docs" / "operations.md"),
        _html_text(ROOT / "site" / "docs" / "operations.html"),
    ],
    ids=["operations.md", "operations.html"],
)
def test_operations_carries_the_0032_rollback_note(text: str) -> None:
    marker = "Revision 0032 (release 0.1.0b98)"
    start = text.index(marker if marker in text else "Revision `0032` (release `0.1.0b98`)")
    note = text[start : start + 2600]
    assert "egress_reporters" in note
    assert "egress_summary_buckets" in note
    assert "egress_summary_state" in note
    assert ALEMBIC_ERROR in note
    assert "restart: unless-stopped" in note
    assert "alembic downgrade 0031" in note
    assert "redeploy-beta.sh rollback" in note
    assert "sandbox.egress_summary" in note
    assert "chain" in note


def test_the_design_record_names_release_0_1_0_b98() -> None:
    """The B5 design doc ships in the release it describes, so round 120 is not unreleased."""
    text = _flat(ROOT / "docs" / "egress-v2-design.md")
    assert STALE not in text
    assert "not released, not on the hosted beta" not in text
    assert text.count("release `0.1.0b98` (tag `v0.1.0-beta.98`)") == 3
    assert "phase 6 is open" in text


def test_rollback_bullet_points_at_both_notes() -> None:
    text = _flat(ROOT / "docs" / "operations.md")
    assert "(see `0031` and `0032` below)" in text

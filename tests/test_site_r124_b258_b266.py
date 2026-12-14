"""B266 and B258: the jobs mode sentence and the corner marks of the section frames.

B266: the multi-node card on the landing page said that jobs mode refuses egress allowlists on
create. The code does not: `SandboxCreateRules` raises 422 only for volume mounts when
`use_jobs` is set, an allowlisted create is accepted and placed on a node whose heartbeat reports
the egress stack, and `SandboxResetService` refuses reset in jobs mode. The sentence now says
only that.

B258: the `.sec::before` and `.sec::after` corner marks sit 5 px outside the frame. Where the frame
touches the viewport edge (about 681 to 1215 px with a classic scrollbar) the right mark made
`document.documentElement.scrollWidth` 4 px wider than the client width. The body
`overflow-x:hidden` clipped it, so nothing showed, but the document was scrollable by that
amount to a script. The fix is one rule on every page that carries the marks,
`main{overflow-x:clip}`:
`main` is as wide as the viewport, so a mark that fits inside it is untouched, and a mark that
would pass the viewport edge is clipped instead of widening the document. `clip` does not create a
scroll container, so the sticky top bar keeps working.

The tests read `site/*.html` only (it is exported), no browser and no network.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

SITE = Path(__file__).resolve().parent.parent / "site"
MARK_PAGES = sorted(p for p in SITE.glob("*.html") if ".sec::before" in p.read_text("utf-8"))
CLIP_RULE = "main{overflow-x:clip}"
JOBS_SENTENCE = (
    "Jobs mode refuses volume mounts on create and has no reset. "
    "Allowlisted creates work there and are placed only on nodes that report the egress stack."
)
STALE_CLAIM = re.compile(
    r"jobs mode[^.<(]{0,80}?(refuses|rejects|does not accept)[^.<(]{0,60}?egress allowlist",
    re.IGNORECASE,
)


def _style(page: Path) -> str:
    match = re.search(r"<style>(.*?)</style>", page.read_text(encoding="utf-8"), re.DOTALL)
    assert match is not None, f"{page.name} has no inline <style>"
    css = re.sub(r"/\*.*?\*/", "", match.group(1), flags=re.DOTALL)
    return re.sub(r"\s+", " ", re.sub(r"\s*([{}:;,])\s*", r"\1", css)).strip()


def _top_level_rules(css: str) -> str:
    """Top-level style rules, with the content of any at-rule block dropped."""
    rules: list[str] = []
    depth = 0
    start = 0
    at_rule = False
    for index, char in enumerate(css):
        if char == "{":
            if depth == 0:
                at_rule = css[start:index].lstrip().startswith("@")
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                if not at_rule:
                    rules.append(css[start : index + 1])
                start = index + 1
    return "".join(rules)


def _text(page: Path) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", page.read_text(encoding="utf-8")))


def test_landing_page_states_what_jobs_mode_does() -> None:
    text = _text(SITE / "index.html")
    assert JOBS_SENTENCE in text


def test_landing_page_drops_the_stale_allowlist_refusal() -> None:
    text = _text(SITE / "index.html")
    assert "volume mounts and egress allowlists" not in text
    assert not STALE_CLAIM.search(text)


@pytest.mark.parametrize("page", sorted(SITE.glob("*.html")), ids=lambda p: p.name)
def test_no_site_page_says_jobs_mode_refuses_egress_allowlists(page: Path) -> None:
    assert not STALE_CLAIM.search(_text(page)), page.name


def test_marks_are_on_the_eleven_pages_the_lane_covers() -> None:
    assert len(MARK_PAGES) == 11, [p.name for p in MARK_PAGES]


@pytest.mark.parametrize("page", MARK_PAGES, ids=lambda p: p.name)
def test_main_clips_the_horizontal_overflow_of_the_marks(page: Path) -> None:
    css = _style(page)
    assert CLIP_RULE in _top_level_rules(css), (
        f"{page.name}: the unconditional rule {CLIP_RULE} is missing"
    )


@pytest.mark.parametrize("page", MARK_PAGES, ids=lambda p: p.name)
def test_clip_rule_does_not_hide_the_marks_or_the_frame(page: Path) -> None:
    css = _style(page)
    assert ".sec::before,.sec::after{content:\"\"" in css
    top = _top_level_rules(css)
    # The marks stay visible on wide viewports, they are only hidden by the phone query.
    assert ".sec::before,.sec::after{display:none}" not in top
    # No scroll container is made on the frame (sticky nav and layout stay as they were).
    assert re.search(r"\.frame\{[^}]*overflow", top) is None
    # The rule uses clip, not hidden: `hidden` would make main a scroll container.
    assert "main{overflow-x:hidden" not in css

"""B241: the top bar fits a narrow viewport with a classic scrollbar.

With a classic 15 px scrollbar the "Request beta access" button reached 317 px at a 320 px
viewport (client width 305). Overlay scrollbars on phones hide it. The fix is the same CSS on
every page that carries `.nav .btn`: a media query at 360 px or below that reduces the button,
its padding, the gap of the bar and the brand. The brand rules are scoped to `.nav` so the footer
brand keeps its size. The 4 px of extra document width at 1061 px was measured in a browser and
does not come from the nav (the nav and its links fit at 1061 px). It comes from the corner marks of
`.sec::before` and `.sec::after` on the landing page, which the body `overflow-x:hidden` clips,
so the nav-links breakpoint stays at 1060 px. Only Chromium was measured, with a forced 15 px
scrollbar. The 1061 px item is explained and not changed, a test only pins a floor so a later
lane can raise the breakpoint.

The tests read `site/*.html` only (it is exported), no browser and no network.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

SITE = Path(__file__).resolve().parent.parent / "site"
LINKS_BREAKPOINT = 1060
NARROW_LIMIT = 360
BASE_BUTTON_FONT = 14
BASE_BRAND_FONT = 17
BASE_MARK_SIZE = 26
NARROW_PADDING = 8
NARROW_GAP = 10


def _style(page: Path) -> str:
    match = re.search(r"<style>(.*?)</style>", page.read_text(encoding="utf-8"), re.DOTALL)
    assert match is not None, f"{page.name} has no inline <style>"
    css = re.sub(r"/\*.*?\*/", "", match.group(1), flags=re.DOTALL)
    return re.sub(r"\s+", " ", re.sub(r"\s*([{}:;,])\s*", r"\1", css)).strip()


def _pages_with_nav_button() -> list[Path]:
    return [p for p in sorted(SITE.glob("*.html")) if ".nav .btn{" in _style(p)]


def _media_blocks(css: str) -> list[tuple[int, str]]:
    """Every `@media(max-width:Npx)` block as (N, body), brace-matched."""
    found: list[tuple[int, str]] = []
    for match in re.finditer(r"@media \(max-width:(\d+)px\)\{|@media\(max-width:(\d+)px\)\{", css):
        depth = 1
        index = match.end()
        while depth and index < len(css):
            depth += {"{": 1, "}": -1}.get(css[index], 0)
            index += 1
        found.append((int(match.group(1) or match.group(2)), css[match.end() : index - 1]))
    return found


def _declaration(body: str, selector: str, prop: str) -> str | None:
    for sel, decls in re.findall(r"([^{}]+)\{([^{}]*)\}", body):
        if selector in sel.split(","):
            hit = re.search(rf"(?:^|;){re.escape(prop)}:([^;]+)", decls)
            if hit:
                return hit.group(1)
    return None


def _px(value: str | None) -> int | None:
    hit = re.match(r"(\d+)px", value or "")
    return int(hit.group(1)) if hit else None


def _narrow_blocks(page: Path) -> list[str]:
    return [b for n, b in _media_blocks(_style(page)) if n <= NARROW_LIMIT]


def test_eleven_pages_carry_the_nav_button() -> None:
    assert len(_pages_with_nav_button()) == 11


@pytest.mark.parametrize("page", _pages_with_nav_button(), ids=lambda p: p.name)
def test_narrow_query_reduces_the_nav_button(page: Path) -> None:
    sizes = [_px(_declaration(b, ".nav .btn", "font-size")) for b in _narrow_blocks(page)]

    assert any(s is not None and s < BASE_BUTTON_FONT - 1 for s in sizes), (
        f"{page.name} has no max-width:{NARROW_LIMIT}px query that shrinks .nav .btn"
    )


@pytest.mark.parametrize("page", _pages_with_nav_button(), ids=lambda p: p.name)
def test_narrow_query_reduces_the_brand_in_the_nav_only(page: Path) -> None:
    blocks = _narrow_blocks(page)
    marks = [_px(_declaration(b, ".nav .mark", "width")) for b in blocks]
    fonts = [_px(_declaration(b, ".nav .brand", "font-size")) for b in blocks]
    footer = [
        _declaration(b, sel, prop)
        for b in blocks
        for sel in (".brand", ".mark")
        for prop in ("font-size", "width")
    ]

    assert any(m is not None and m < BASE_MARK_SIZE for m in marks), f"{page.name} keeps the mark"
    assert any(f is not None and f < BASE_BRAND_FONT for f in fonts), f"{page.name} keeps the brand"
    assert not any(footer), f"{page.name} shrinks the brand outside the nav: {footer}"


@pytest.mark.parametrize("page", _pages_with_nav_button(), ids=lambda p: p.name)
def test_narrow_query_tightens_the_button_padding_and_the_bar_gap(page: Path) -> None:
    blocks = _narrow_blocks(page)
    padding = [_declaration(b, ".nav .btn", "padding") for b in blocks]
    gaps = [_px(_declaration(b, ".nav .in", "gap")) for b in blocks]
    right_pad = [_px((p or "").split()[-1]) for p in padding if p]

    assert any(g is not None and g <= NARROW_GAP for g in gaps), f"{page.name} keeps the bar gap"
    assert any(r is not None and r <= NARROW_PADDING for r in right_pad), (
        f"{page.name} keeps the button padding"
    )


@pytest.mark.parametrize("page", _pages_with_nav_button(), ids=lambda p: p.name)
def test_narrow_query_comes_after_every_rule_that_sets_the_button(page: Path) -> None:
    """Same specificity, so the later rule wins: the 360 px query must be last."""
    css = _style(page)
    bodies = [b for n, b in _media_blocks(css) if n == NARROW_LIMIT]
    assert bodies, f"{page.name} has no {NARROW_LIMIT}px query"
    start = css.index(bodies[-1])
    end = start + len(bodies[-1]) + 1
    later = [
        m.start()
        for m in re.finditer(r"\.nav \.btn\{[^}]*(padding|font-size)", css)
        if m.start() > end
    ]

    assert not later, f"{page.name} sets .nav .btn size after the {NARROW_LIMIT}px query"


@pytest.mark.parametrize("page", _pages_with_nav_button(), ids=lambda p: p.name)
def test_nav_links_do_not_hide_below_the_1060_breakpoint(page: Path) -> None:
    hides_at = [n for n, b in _media_blocks(_style(page)) if ".nav ul{display:none}" in b]

    assert hides_at and min(hides_at) >= LINKS_BREAKPOINT, (
        f"{page.name} hides the nav links at {hides_at}, below {LINKS_BREAKPOINT}"
    )

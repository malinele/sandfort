"""B236: article pages fit a phone viewport (320 px and up) without clipped text.

Five article pages were wider than the viewport at 320 px (scrollWidth 358 to 416). The cause was
the inline `code` rule in prose (`white-space:nowrap`) plus long unbroken tokens such as a URL in a
list item. The page `body` has `overflow-x:hidden`, so the excess was clipped, not scrollable, and
text ran off the right edge of a phone screen.

The fix is CSS only, inside the `max-width:680px` media query so desktop layout is untouched:
inline code and prose text may break, and code blocks keep `white-space:pre` and scroll inside
their own box. The tests read `site/*.html` only (no browser, no network). The article set is
derived from the files, so a new article fails here until it carries the rules.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

SITE = Path(__file__).resolve().parent.parent / "site"
# Pages that are not articles. Everything else in site/ is an article.
NOT_ARTICLES = {"index.html", "compare.html", "privacy.html", "404.html", "og-image.html"}
PHONE_QUERY = "@media (max-width:680px)"


def _articles() -> list[Path]:
    return sorted(p for p in SITE.glob("*.html") if p.name not in NOT_ARTICLES)


def _style(page: Path) -> str:
    match = re.search(r"<style>(.*?)</style>", page.read_text(encoding="utf-8"), re.DOTALL)
    assert match is not None, f"{page.name} has no inline <style>"
    css = re.sub(r"/\*.*?\*/", "", match.group(1), flags=re.DOTALL)
    return re.sub(r"\s+", " ", re.sub(r"\s*([{}:;,])\s*", r"\1", css)).strip()


def _block_after(css: str, opener: str) -> str:
    """Return the body of the `{...}` block that follows `opener`, brace-matched."""
    start = css.find(opener)
    assert start != -1, f"no `{opener}` in the stylesheet"
    open_at = css.index("{", start)
    depth = 0
    for index in range(open_at, len(css)):
        depth += {"{": 1, "}": -1}.get(css[index], 0)
        if depth == 0:
            return css[open_at + 1 : index]
    raise AssertionError(f"unbalanced braces after `{opener}`")


def _declarations(css: str, selector_part: str, exact: bool = False) -> list[str]:
    """Declaration bodies of every flat rule whose selector contains (or equals) the text."""
    rules = re.findall(r"([^{}]+)\{([^{}]*)\}", css)
    return [b for s, b in rules if (s == selector_part if exact else selector_part in s)]


def _phone_css(page: Path) -> str:
    return _block_after(_style(page), PHONE_QUERY)


def test_there_are_articles_to_check() -> None:
    assert len(_articles()) >= 7


@pytest.mark.parametrize("page", _articles(), ids=lambda p: p.name)
def test_inline_code_in_prose_may_break_on_a_phone(page: Path) -> None:
    phone = _phone_css(page)

    bodies = _declarations(phone, "summary,.fine,h3,.fd) code")

    assert any("white-space:normal" in b and "overflow-wrap:anywhere" in b for b in bodies), (
        f"{page.name}: no phone rule lets inline code in prose wrap"
    )


@pytest.mark.parametrize("page", _articles(), ids=lambda p: p.name)
def test_prose_text_may_break_a_long_token_on_a_phone(page: Path) -> None:
    phone = _phone_css(page)

    bodies = _declarations(phone, ".art li")

    assert any("overflow-wrap:anywhere" in body for body in bodies), (
        f"{page.name}: no phone rule breaks a long unbroken token such as a URL in a list item"
    )


@pytest.mark.parametrize("page", _articles(), ids=lambda p: p.name)
def test_code_blocks_keep_scrolling_inside_their_box(page: Path) -> None:
    css = _style(page)

    block = _declarations(css, ".code", exact=True)
    phone_wrapping = [b for b in _declarations(_phone_css(page), ".code") if "white-space" in b]

    assert any("white-space:pre" in b and "overflow-x:auto" in b for b in block)
    assert not phone_wrapping, f"{page.name}: the phone rules must not change code block wrapping"


@pytest.mark.parametrize("page", _articles(), ids=lambda p: p.name)
def test_desktop_rules_are_not_widened_by_the_fix(page: Path) -> None:
    desktop = _style(page).replace(PHONE_QUERY, "@@")
    desktop = desktop.replace(_phone_css(page), "")

    breaking = [b for b in _declarations(desktop, ".art") if "overflow-wrap" in b]

    assert not breaking, f"{page.name}: overflow-wrap on prose must stay inside the phone query"

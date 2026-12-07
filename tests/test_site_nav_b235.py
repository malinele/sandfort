"""B235: the top bar of every landing page stays on one line at 1061 px and wider.

Eight pages carried ten links in the top nav (five sections, the comparison and four articles).
At 1440 px they did not fit, so link text wrapped to two or three lines and the first lines
touched the top of the viewport. The article links are not navigation, every page already lists
every article in its footer, so the top nav is the five section links plus the comparison.

The tests read `site/*.html` only (it is exported), no browser and no network. The article set is
derived from the files, so a new article that is added and not linked from the footers fails here.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

SITE = Path(__file__).resolve().parent.parent / "site"
MAX_TOP_NAV_LINKS = 6
# Pages that are not articles. Everything else in site/ is an article.
NOT_ARTICLES = {"index.html", "compare.html", "privacy.html", "404.html", "og-image.html"}
# The comparison page has its own footer that never listed the articles. Fixing that is a content
# change of its own and is not part of the nav fix, so it is the one named exception.
FOOTER_WITHOUT_ARTICLES = {"compare.html"}
NAV_LINK_RULE = ".nav ul a,.nav .docs"


def _read(page: Path) -> str:
    return page.read_text(encoding="utf-8")


def _pages() -> list[Path]:
    return sorted(SITE.glob("*.html"))


def _articles() -> list[str]:
    return sorted(p.name for p in _pages() if p.name not in NOT_ARTICLES)


def _top_nav(text: str) -> str | None:
    match = re.search(r'<header class="nav">.*?</header>', text, re.DOTALL)
    return match.group(0) if match else None


def _top_nav_hrefs(text: str) -> list[str]:
    nav = _top_nav(text)
    assert nav is not None
    items = re.search(r"<ul>(.*?)</ul>", nav, re.DOTALL)
    assert items is not None, "top nav has no <ul>"
    return re.findall(r'<li><a [^>]*?href="([^"]+)"', items.group(1))


def _pages_with_top_nav() -> list[Path]:
    return [p for p in _pages() if (nav := _top_nav(_read(p))) and "<ul>" in nav]


def _pages_with_footer() -> list[Path]:
    return [p for p in _pages() if "<footer" in _read(p)]


def _footer(text: str) -> str:
    match = re.search(r"<footer.*?</footer>", text, re.DOTALL)
    assert match is not None
    return match.group(0)


def _points_at(href: str, page_name: str) -> bool:
    return href.split("#")[0] in {f"/{page_name}", f"https://sandfort.dev/{page_name}"}


def test_there_are_pages_and_articles_to_check() -> None:
    assert "index.html" in {p.name for p in _pages_with_top_nav()}
    assert len(_articles()) >= 7


@pytest.mark.parametrize("page", _pages_with_top_nav(), ids=lambda p: p.name)
def test_top_nav_has_at_most_six_links(page: Path) -> None:
    hrefs = _top_nav_hrefs(_read(page))

    assert len(hrefs) <= MAX_TOP_NAV_LINKS, f"{page.name} top nav has {len(hrefs)} links: {hrefs}"


@pytest.mark.parametrize("page", _pages_with_top_nav(), ids=lambda p: p.name)
def test_top_nav_does_not_link_an_article(page: Path) -> None:
    hrefs = _top_nav_hrefs(_read(page))

    linked = [a for a in _articles() if any(_points_at(h, a) for h in hrefs)]

    assert not linked, f"{page.name} top nav links articles that belong in the footer: {linked}"


@pytest.mark.parametrize("page", _pages_with_top_nav(), ids=lambda p: p.name)
def test_nav_link_rule_forbids_wrapping(page: Path) -> None:
    text = _read(page)

    rule = re.search(re.escape(NAV_LINK_RULE) + r"\{([^}]*)\}", text)

    assert rule is not None, f"{page.name} has no `{NAV_LINK_RULE}` rule"
    assert "white-space:nowrap" in rule.group(1).replace(" ", "")


@pytest.mark.parametrize(
    "page",
    [p for p in _pages_with_footer() if p.name not in FOOTER_WITHOUT_ARTICLES],
    ids=lambda p: p.name,
)
def test_footer_links_every_article(page: Path) -> None:
    footer = _footer(_read(page))
    hrefs = re.findall(r'href="([^"]+)"', footer)

    missing = [a for a in _articles() if not any(_points_at(h, a) for h in hrefs)]

    assert not missing, f"{page.name} footer does not link: {missing}"

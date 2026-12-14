"""Every TechArticle page under site/ is registered where the audit article is.

Checks the sitemap, llms.txt, the landing deploy list and the footer link on
the landing page, so a new article cannot be added to only some of them.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SITE = REPO / "site"
DEPLOY_SCRIPT = REPO / "deploy" / "redeploy-beta.sh"
ARTICLES = sorted(
    page.name for page in SITE.glob("*.html") if '"@type":"TechArticle"' in page.read_text()
)


def test_articles_are_found() -> None:
    assert "ai-agent-sandbox-latency-benchmark.html" in ARTICLES
    assert "audit-chain-verification-ai-agent-sandbox.html" in ARTICLES


def test_every_article_is_in_sitemap_llms_and_deploy_list() -> None:
    sitemap = (SITE / "sitemap.xml").read_text()
    llms = (SITE / "llms.txt").read_text()
    # The deploy script is private and not in the public export, so that part is skipped there.
    deploy = DEPLOY_SCRIPT.read_text() if DEPLOY_SCRIPT.exists() else None
    for name in ARTICLES:
        assert f"https://sandfort.dev/{name}</loc>" in sitemap, name
        assert f"https://sandfort.dev/{name}" in llms, name
        if deploy is not None:
            assert name in deploy, name


def test_site_pages_that_list_articles_list_every_article_in_one_order() -> None:
    footers = {}
    for page in ["index.html", "privacy.html", *ARTICLES]:
        text = (SITE / page).read_text()
        block = re.search(r'id="footer-developers".*?</ul>', text, re.DOTALL)
        assert block is not None, page
        links = re.findall(r'href="(/[a-z0-9-]+\.html)"', block.group(0))
        footers[page] = [h for h in links if h != "/compare.html"]
    expected = [f"/{a}" for a in ARTICLES]
    for page, hrefs in footers.items():
        own = f"/{page}"
        assert sorted(h for h in hrefs if h != own) == sorted(h for h in expected if h != own), page
    reference = footers["index.html"]
    for page, hrefs in footers.items():
        wanted = [h for h in reference if h != f"/{page}"]
        assert [h for h in hrefs if h != f"/{page}"] == wanted, f"{page}: different order"


def test_every_article_is_linked_from_landing_and_every_article_footer() -> None:
    for page in ["index.html", *ARTICLES]:
        text = (SITE / page).read_text()
        for name in ARTICLES:
            if name == page:
                continue
            assert re.search(rf'href="[^"]*{re.escape(name)}"', text), (page, name)


def test_every_article_declares_matching_canonical_and_dates() -> None:
    for name in ARTICLES:
        text = (SITE / name).read_text()
        assert f'<link rel="canonical" href="https://sandfort.dev/{name}">' in text, name
        assert '"datePublished":"' in text and '"dateModified":"' in text, name

"""Release prep for v0.1.0-beta.97: every landing page is shipped and checked by `deploy_landing`.

`site/privacy.html` was in the sitemap and in the `sandfort-mcp` 0.1.3 metadata, but the script
left it out of the `sandfort-landing` ConfigMap, so the live page answered 404. The test ties each
`site/*.html` file to a ConfigMap key and a `wait_live` line in `deploy_landing`, so the next page
that is added and forgotten fails here instead of on the live site.
"""

from __future__ import annotations

import re
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
REDEPLOY = ROOT / "deploy" / "redeploy-beta.sh"
SITE = ROOT / "site"
PRIVATE_OPS_REASON = "private ops script not present in public tree"

# Only the tests that read the private deploy script skip in the public tree. The ones that read
# `site/` alone (it is exported) run everywhere.
needs_private_ops = pytest.mark.skipif(not REDEPLOY.is_file(), reason=PRIVATE_OPS_REASON)

# Source of `og-image.png`, rendered by hand. Only the png is served (deploy_landing ships the png
# key, and site/sitemap.xml does not list the html), so the html has no key and no wait_live line.
NOT_SERVED = {"og-image.html"}
# The ConfigMap serves it, but only as nginx's internal error page (deploy/static-nginx/
# landing.conf: `location = /404.html { internal; }`). A request for it answers 404, so
# `wait_live`, which fetches the url and compares the hash, cannot check it.
NO_LIVE_CHECK = {"404.html"}


def _landing_body() -> str:
    text = REDEPLOY.read_text(encoding="utf-8")
    match = re.search(r"^deploy_landing\(\) \{\n(.*?)^\}\n", text, re.MULTILINE | re.DOTALL)
    assert match, "deploy_landing not found in deploy/redeploy-beta.sh"
    return match.group(1)


def _page_names() -> list[str]:
    return sorted(p.name for p in SITE.glob("*.html") if p.name not in NOT_SERVED)


def _variables(body: str) -> dict[str, str]:
    """Shell variables that hold a page file name, e.g. `egress_article=restrict-....html`."""
    found = re.findall(r"^\s*(\w+)=([\w.-]+\.html)\s*$", body, re.MULTILINE)
    return {name: value for name, value in found}


def _spellings(page: str, variables: dict[str, str]) -> list[str]:
    """Every way the script can write the name: literally or through a variable."""
    return [page] + [f"${name}" for name, value in variables.items() if value == page]


def test_there_are_pages_to_check() -> None:
    assert "privacy.html" in _page_names()
    assert "index.html" in _page_names()


@needs_private_ops
@pytest.mark.parametrize("page", _page_names())
def test_every_page_has_a_landing_configmap_key(page: str) -> None:
    body = _landing_body()
    variables = _variables(body)
    keys = [f'"{n}={"$ROOT"}/site/{n}"' for n in _spellings(page, variables)]
    assert any(key in body for key in keys), f"{page} is not a sandfort-landing ConfigMap key"


@needs_private_ops
@pytest.mark.parametrize("page", [p for p in _page_names() if p not in NO_LIVE_CHECK])
def test_every_page_has_a_wait_live_line(page: str) -> None:
    body = _landing_body()
    variables = _variables(body)
    if page == "index.html":
        urls = ["https://sandfort.dev/"]
    else:
        urls = [f"https://sandfort.dev/{n}" for n in _spellings(page, variables)]
    lines = [
        f'wait_live "{url}" "$ROOT/site/{n}"'
        for url in urls
        for n in _spellings(page, variables)
    ]
    assert any(line in body for line in lines), f"no wait_live line for {page}"


def test_the_excluded_pages_exist() -> None:
    # A stale exclusion (page renamed or deleted) would hide a real gap.
    for page in NOT_SERVED | NO_LIVE_CHECK:
        assert (SITE / page).is_file(), page


@needs_private_ops
def test_the_unserved_page_is_not_in_the_sitemap_or_the_script() -> None:
    sitemap = (SITE / "sitemap.xml").read_text(encoding="utf-8")
    script = REDEPLOY.read_text(encoding="utf-8")
    for page in NOT_SERVED:
        assert page not in sitemap
        assert page not in script


def test_every_sitemap_page_is_a_site_page() -> None:
    sitemap = (SITE / "sitemap.xml").read_text(encoding="utf-8")
    listed = re.findall(r"https://sandfort\.dev/([\w.-]+\.html)", sitemap)
    assert listed
    missing = [name for name in listed if not (SITE / name).is_file()]
    assert missing == []


@needs_private_ops
@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_script_still_parses() -> None:
    import subprocess

    result = subprocess.run(
        ["bash", "-n", str(REDEPLOY)], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stderr

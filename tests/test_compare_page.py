"""Comparison page (site/compare.html): wiring, analytics and anchor integrity."""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COMPARE = (ROOT / "site" / "compare.html").read_text(encoding="utf-8")
INDEX = (ROOT / "site" / "index.html").read_text(encoding="utf-8")
SITEMAP = (ROOT / "site" / "sitemap.xml").read_text(encoding="utf-8")
LLMS = (ROOT / "site" / "llms.txt").read_text(encoding="utf-8")

CANONICAL = "https://sandfort.dev/compare.html"
WEBSITE_ID_RE = re.compile(r'data-website-id="([^"]+)"')


def test_umami_website_id_matches_landing() -> None:
    compare_ids = set(WEBSITE_ID_RE.findall(COMPARE))
    index_ids = set(WEBSITE_ID_RE.findall(INDEX))
    assert len(compare_ids) == 1
    assert compare_ids == index_ids


def test_canonical_url_is_wired() -> None:
    assert f'<link rel="canonical" href="{CANONICAL}">' in COMPARE
    assert f"<loc>{CANONICAL}</loc>" in SITEMAP
    assert CANONICAL in LLMS
    assert 'href="/compare.html"' in INDEX  # footer link on the landing


def test_tables_have_accessible_labels() -> None:
    tables = re.findall(r"<table[^>]*>", COMPARE)
    assert len(tables) == 2
    assert all("aria-label=" in tag for tag in tables)


def test_landing_anchor_links_resolve() -> None:
    anchors = set(re.findall(r'href="https://sandfort\.dev/#([a-z-]+)"', COMPARE))
    assert anchors  # the nav links to landing sections
    index_ids = set(re.findall(r'id="([^"]+)"', INDEX))
    missing = anchors - index_ids
    assert not missing, f"compare.html links to missing landing ids: {sorted(missing)}"


def test_no_placeholder_markers() -> None:
    # Markers are concatenated so this file itself passes the export placeholder gate.
    markers = (
        "[REPO" + "_URL]",
        "[COMPARISON" + "_URL]",
        "TREBA " + "POTVRDU",
        "RE-" + "VERIFY",
    )
    for marker in markers:
        assert marker not in COMPARE


def _text(fragment_start: str, fragment_end: str) -> str:
    start = COMPARE.index(fragment_start)
    return COMPARE[start : COMPARE.index(fragment_end, start)]


def test_openshell_audit_cell_states_mutation_records_not_a_gap() -> None:
    cell = _text("Gateway authentication", "</td>")
    assert "like-for-like" not in cell
    assert "API Activity event for each write call" in cell
    assert "no hash chain or verify command" in cell or "describe no hash chain" in cell


def test_openshell_s4_source_names_mutation_records() -> None:
    s4 = _text('<li id="s4">', "</li>")
    assert "Gateway Mutation Records" in s4


def test_openshell_auth_modes_are_not_listed_as_exhaustive() -> None:
    s4 = _text('<li id="s4">', "</li>")
    cell = _text("Gateway authentication", "</td>")
    assert "modes are mTLS" not in s4
    assert "Edge JWT" in s4
    assert "plaintext" in s4.lower()
    assert "by mTLS or OIDC" not in cell
    assert "Edge JWT" in cell


def test_requirement_bullet_does_not_misattribute_opensandbox_facts() -> None:
    bullet = _text("You want to run on a plain Docker host", "</li>")
    assert "[S2]</a>; per its" not in bullet
    assert "Per OpenSandbox" in bullet
    assert bullet.count("SANDFORT_AUDIT_CHAIN_KEY") == 1


CHECK_DATE = "2026-12-15"


def test_compare_checks_are_dated_2026_12_15() -> None:
    stamp = _text('<p class="stamp">', "</p>")
    assert f"Facts checked: {CHECK_DATE}" in stamp
    header = _text("<thead>", "</thead>")
    assert header.count(f"checked {CHECK_DATE}") == 4
    assert f'"dateModified":"{CHECK_DATE}"' in COMPARE
    assert f"<loc>{CANONICAL}</loc><lastmod>{CHECK_DATE}</lastmod>" in SITEMAP
    assert f"sources re-read on {CHECK_DATE}" in stamp


def test_every_check_date_on_the_page_equals_check_date() -> None:
    verified = re.findall(r"verified (\d{4}-\d{2}-\d{2})", COMPARE)
    assert len(verified) == 4
    assert set(verified) == {CHECK_DATE}
    reads = re.findall(
        r"re-read (?:on |against its primary source on )(\d{4}-\d{2}-\d{2})", COMPARE
    )
    assert reads
    assert set(reads) == {CHECK_DATE}
    honest = _text('id="honest"', "</section>")
    assert f"raw page source on {CHECK_DATE}" in honest
    assert f"read directly on {CHECK_DATE}" in honest
    assert f"as raw text on {CHECK_DATE}" in honest


def test_json_ld_parses_and_carries_check_date() -> None:
    # The space after the first comma in the source line is deliberate: without it the lane
    # secret check reads the schema.org URL and the next key as URL userinfo.
    raw = re.search(r'<script type="application/ld\+json">(.*?)</script>', COMPARE, re.S)
    assert raw is not None
    graph = json.loads(raw.group(1))["@graph"]
    assert any(node.get("dateModified") == CHECK_DATE for node in graph)


def test_repository_metadata_cites_the_primary_api_not_a_mirror() -> None:
    assert "ungh.cc" not in COMPARE
    assert "img.shields.io" not in COMPARE
    for repo in (
        "e2b-dev/runtime",
        "daytonaio/daytona",
        "daytonaio/helm-charts",
        "daytona/clients",
        "opensandbox-group/OpenSandbox",
        "ai-openshell/openshell",
    ):
        assert f"https://api.github.com/repos/{repo}" in COMPARE


def test_opensandbox_roadmap_is_not_described_as_dropping_audit() -> None:
    o2 = _text('<li id="o2">', "</li>")
    cell = _text("Per their documentation, per-tenant API keys", "</td>")
    for text in (o2, cell):
        assert "lifecycle history" in text
        assert "Implementing" in text
        assert "OSEP-0029" in text
        assert "tamper evidence" in text
        assert "design document (OSEP-0029)" in text
        for word in ("draft", "dropped", "removed"):
            assert word not in text.lower()
    assert "listed as Planned on 2026-12-01" in o2


def test_requirement_bullet_uses_design_document_wording() -> None:
    bullet = _text("You want to run on a plain Docker host", "</li>")
    assert "design document (OSEP-0029)" in bullet
    assert "draft" not in bullet.lower()


def test_openshell_latest_release_is_v0_1_12() -> None:
    row = _text("Public repository, not archived. Latest release", "</td>")
    s1 = _text('<li id="s1">', "</li>")
    assert "<code>v0.1.12</code> (2026-12-08)" in row
    assert "v0.1.11" not in COMPARE
    assert "<code>v0.1.12</code>, published 2026-12-08" in s1
    assert "https://api.github.com/repos/ai-openshell/openshell/releases/latest" in s1


def test_opensandbox_latest_release_is_release_1_3_1() -> None:
    o1 = _text('<li id="o1">', "</li>")
    assert "<code>release-1.3.1</code>, published 2026-12-14" in o1
    assert "release-1.3.0" not in COMPARE
    assert "https://api.github.com/repos/opensandbox-group/OpenSandbox/releases/latest" in o1


def test_opensandbox_multi_tenancy_text_follows_the_current_guide() -> None:
    o2 = _text('<li id="o2">', "</li>")
    cell = _text("Per their documentation, per-tenant API keys", "</td>")
    assert "refuses to start with a fatal error" not in COMPARE
    assert "fails server startup" in o2
    assert "fails server startup" in cell
    assert "(<code>file</code>, <code>http</code> and <code>configmap</code>)" in o2
    assert "namespace-scoped SHA-256 tenant keys" in o2
    assert "1.3.1" in o2


def test_e2b_byoc_autoscaling_follows_the_current_faq() -> None:
    e3 = _text('<li id="e3">', "</li>")
    assert "on Azure the node count is fixed" not in e3
    assert "new clusters on AWS, Google Cloud and Azure start with" in e3
    assert "autoscaling between 1 and 2 orchestrator nodes" in e3
    assert "existing clusters keep their saved configuration" in e3


def test_openshell_ocsf_page_url_is_the_current_one() -> None:
    s4 = _text('<li id="s4">', "</li>")
    assert "observability/ocsf-events.mdx" in s4
    assert "ocsf-json-export" not in COMPARE
    assert "OCSF export" not in s4
    assert s4.count("OCSF events page") >= 2


def test_daytona_dates_are_re_read_on_check_date() -> None:
    d1 = _text('<li id="d1">', "</li>")
    d2 = _text('<li id="d2">', "</li>")
    assert "2026-06-11" in d1
    assert f"re-read on {CHECK_DATE}" in d1
    assert "carries no date" not in d1
    assert "2026-10-03" in d2
    assert "not re-read" not in d2
    stamp = _text('<p class="stamp">', "</p>")
    lede = _text("All dates are the day the fact was checked.", "</p>")
    for text in (stamp, lede):
        assert "[D1]" not in text
        assert "except" not in text


def test_cncf_acceptance_is_re_read_on_check_date() -> None:
    s3 = _text('<li id="s3">', "</li>")
    assert f"read on {CHECK_DATE}" in s3
    assert "2026-12-02" not in COMPARE
    assert "could not be fetched" not in COMPARE

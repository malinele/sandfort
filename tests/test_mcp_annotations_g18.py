"""G18-6 and G18-1, MCP part: tool titles and annotations, package metadata, plugin files."""

from __future__ import annotations

import asyncio
import json
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python" / "src"))
sys.path.insert(0, str(ROOT / "mcp_server"))

import pytest  # noqa: E402

pytest.importorskip("mcp.server.mcpserver")

import sandfort_mcp  # noqa: E402

MCP_VERSION = "0.1.3"
READ_ONLY = frozenset(
    {
        "list_sandboxes",
        "list_directory",
        "stat_path",
        "download_text_file",
        "download_binary_file",
        "get_sandbox_briefing",
        "list_sandbox_issues",
    }
)
DESTRUCTIVE = frozenset(
    {
        "delete_sandbox",
        "delete_path",
        "run_code",
        "run_command",
        "upload_text_file",
        "upload_binary_file",
    }
)
NOT_DESTRUCTIVE = frozenset(
    {
        "create_sandbox",
        "start_sandbox",
        "stop_sandbox",
        "make_directory",
        "create_snapshot",
        "report_sandbox_issue",
    }
)
PLUGIN_DIR = ROOT / "integrations" / "skills" / "sandfort-sandbox"


def tools() -> dict[str, Any]:
    return {t.name: t for t in asyncio.run(sandfort_mcp.mcp.list_tools())}


def _pyproject() -> dict[str, Any]:
    return tomllib.loads((ROOT / "mcp_server" / "pyproject.toml").read_text(encoding="utf-8"))


def _json(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


# Titles and annotations


def test_nineteen_tools_each_have_a_title() -> None:
    listed = tools()
    assert len(listed) == 19
    for name, tool in listed.items():
        assert tool.title, f"{name} has no title"
        assert tool.title != name, f"{name} title repeats the tool name"
        assert tool.annotations is not None, f"{name} has no annotations"


def test_the_three_sets_are_the_literal_sets_and_cover_every_tool() -> None:
    assert READ_ONLY | DESTRUCTIVE | NOT_DESTRUCTIVE == set(tools())
    assert not READ_ONLY & DESTRUCTIVE
    assert not READ_ONLY & NOT_DESTRUCTIVE
    assert not DESTRUCTIVE & NOT_DESTRUCTIVE


def test_read_only_set_equals_the_read_only_hint_true_set() -> None:
    flagged = {n for n, t in tools().items() if t.annotations.read_only_hint is True}
    assert flagged == READ_ONLY


def test_destructive_set_equals_the_destructive_hint_true_set() -> None:
    flagged = {n for n, t in tools().items() if t.annotations.destructive_hint is True}
    assert flagged == DESTRUCTIVE


def test_non_destructive_writers_say_false_explicitly() -> None:
    listed = tools()
    for name in NOT_DESTRUCTIVE:
        annotations = listed[name].annotations
        assert annotations.destructive_hint is False, name
        assert annotations.read_only_hint is False, name


def test_read_only_tools_do_not_claim_to_be_destructive() -> None:
    listed = tools()
    for name in READ_ONLY:
        assert listed[name].annotations.destructive_hint is not True, name


def test_no_tool_sets_an_idempotent_or_open_world_hint() -> None:
    for name, tool in tools().items():
        assert tool.annotations.idempotent_hint is None, name
        assert tool.annotations.open_world_hint is None, name


# Package metadata


def test_versions_stay_at_the_pending_release() -> None:
    server = _json(ROOT / "server.json")
    assert _pyproject()["project"]["version"] == MCP_VERSION
    assert server["version"] == MCP_VERSION
    assert server["packages"][0]["version"] == MCP_VERSION


def test_pyproject_has_documentation_and_issues_urls() -> None:
    urls = _pyproject()["project"]["urls"]
    assert urls["Documentation"].startswith("https://")
    assert urls["Issues"].startswith("https://")
    assert urls["Homepage"] == "https://sandfort.dev"
    assert urls["Repository"] == "https://github.com/malinele/sandfort"


def test_pyproject_has_keywords_and_classifiers() -> None:
    project = _pyproject()["project"]
    assert "mcp" in project["keywords"]
    assert "sandbox" in project["keywords"]
    classifiers = project["classifiers"]
    assert "Programming Language :: Python :: 3.12" in classifiers
    assert "License :: OSI Approved :: Apache Software License" not in classifiers, (
        "license is an SPDX expression, a license classifier would conflict with it"
    )
    assert not any(c.startswith("License ::") for c in classifiers)


def test_readme_gives_three_example_prompts() -> None:
    readme = (ROOT / "mcp_server" / "README.md").read_text(encoding="utf-8")
    section = readme.split("## Example prompts", 1)[1].split("\n## ", 1)[0]
    prompts = [line for line in section.splitlines() if line.startswith("- ")]
    assert len(prompts) == 3


# Plugin files


def test_plugin_files_parse_and_name_the_plugin() -> None:
    manifest = _json(PLUGIN_DIR / ".claude-plugin" / "plugin.json")
    assert manifest["name"] == "sandfort-sandbox"
    assert re.fullmatch(r"[a-z][a-z0-9]*(-[a-z0-9]+)*", manifest["name"])
    assert manifest["description"]
    _json(PLUGIN_DIR / ".mcp.json")


def test_plugin_mcp_pin_equals_the_pyproject_version() -> None:
    config = _json(PLUGIN_DIR / ".mcp.json")
    server = config["mcpServers"]["sandfort"]
    assert server["command"] == "uvx"
    assert server["args"] == [f"sandfort-mcp=={_pyproject()['project']['version']}"]


def test_plugin_api_key_is_sensitive_and_flows_to_the_server_env() -> None:
    manifest = _json(PLUGIN_DIR / ".claude-plugin" / "plugin.json")
    server = _json(PLUGIN_DIR / ".mcp.json")["mcpServers"]["sandfort"]
    key = manifest["userConfig"]["api_key"]
    assert key["sensitive"] is True
    assert manifest["userConfig"]["base_url"].get("sensitive") is not True
    assert server["env"]["SANDFORT_API_KEY"] == "${user_config.api_key}"
    assert server["env"]["SANDFORT_BASE_URL"] == "${user_config.base_url}"


def test_plugin_files_hold_no_key_value() -> None:
    for path in (PLUGIN_DIR / ".claude-plugin" / "plugin.json", PLUGIN_DIR / ".mcp.json"):
        assert not re.search(r"sf_[A-Za-z0-9]{8,}", path.read_text(encoding="utf-8")), path


# Privacy page


def test_privacy_page_is_in_the_sitemap_and_states_the_limits() -> None:
    page = (ROOT / "site" / "privacy.html").read_text(encoding="utf-8")
    sitemap = (ROOT / "site" / "sitemap.xml").read_text(encoding="utf-8")
    assert "<loc>https://sandfort.dev/privacy.html</loc>" in sitemap
    assert 'rel="canonical" href="https://sandfort.dev/privacy.html"' in page
    assert "SANDFORT_BASE_URL" in page
    for limit in ("invite-only", "no SLA", "production secrets"):
        assert limit in page, limit
    assert ";" not in re.sub(r"<style.*?</style>|<script.*?</script>|&#?\w+;", "", page, flags=re.S)
    assert "—" not in page


# Review fixes (round 116, W2-M12)


def _visible_text(page: str) -> str:
    body = page.split("<main", 1)[1].split("</main>", 1)[0]
    return re.sub(r"<[^>]+>", " ", body)


def test_privacy_page_discloses_the_site_analytics() -> None:
    page = (ROOT / "site" / "privacy.html").read_text(encoding="utf-8")
    assert "umami.sandfort.dev/script.js" in page
    text = _visible_text(page)
    assert "Umami" in text
    assert "umami.sandfort.dev" in text
    flat = " ".join(text.split())
    assert "It sets no cookies." in flat
    # the same text says the MCP server and the plugin do not run analytics
    assert "do not load this script and run no analytics" in flat


def test_privacy_page_site_section_is_separate_from_the_mcp_claim() -> None:
    page = (ROOT / "site" / "privacy.html").read_text(encoding="utf-8")
    assert 'id="h-site"' in page
    mcp_claim = "It contains no analytics or telemetry code"
    assert mcp_claim in page
    section = page.split('id="h-site"', 1)[1].split("</section>", 1)[0]
    assert "sandfort.dev" in section and "Umami" in section


def test_privacy_page_links_the_beta_terms_personal_data_section() -> None:
    page = (ROOT / "site" / "privacy.html").read_text(encoding="utf-8")
    assert 'href="https://docs.sandfort.dev/beta-terms#10-personal-data"' in page
    terms = (ROOT / "site" / "docs" / "beta-terms.html").read_text(encoding="utf-8")
    assert 'id="10-personal-data"' in terms


def test_readme_does_not_promise_that_the_host_confirms_deletes() -> None:
    readme = " ".join((ROOT / "mcp_server" / "README.md").read_text(encoding="utf-8").split())
    assert "the host asks you to confirm" not in readme
    assert "delete_sandbox` is marked destructive" in readme
    assert "so a host can ask you to confirm" in readme


def test_readme_has_no_sentence_that_goes_stale_on_release() -> None:
    readme = " ".join((ROOT / "mcp_server" / "README.md").read_text(encoding="utf-8").split())
    assert "ship with the next" not in readme
    assert "next `sandfort-mcp` release" not in readme

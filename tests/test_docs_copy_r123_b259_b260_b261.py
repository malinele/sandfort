"""Round 123 copy fixes: B259 deploy sentence, B260 MCP publish state, B261 keyless digests.

The tests read repository files, and one builds the docs site into a temporary directory so a
stale committed page cannot hide a drift. They pin the wording facts, not whole paragraphs.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

from sandfort.preflight import UNKEYED_AUDIT_CHAIN_MESSAGE
from sandfort.services.audit import DIGESTED_KEYS

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import build_docs_site  # noqa: E402

SENTENCE_DOC = ROOT / "docs" / "connect-guide.md"


def _flat(path: Path) -> str:
    return " ".join(path.read_text(encoding="utf-8").split())


def test_landing_deploy_lede_names_one_machine_with_docker_and_sqlite() -> None:
    text = _flat(ROOT / "site" / "index.html")
    pattern = r'<p class="lede">(The same package runs as[^<]*(?:<code>[^<]*</code>[^<]*)*)</p>'
    match = re.search(pattern, text)
    assert match is not None
    lede = match.group(1)
    assert "laptop" not in lede
    assert "one process with SQLite on one machine with a Docker daemon" in lede
    assert "<code>api</code>" in lede and "<code>worker</code>" in lede


def test_connect_guide_says_mcp_0_1_3_is_not_on_pypi() -> None:
    text = _flat(SENTENCE_DOC)
    start = text.index("Version 0.1.3 adds")
    sentence = text[start : text.index("Version 0.1.3 needs `sandfort-sdk` 0.1.0b97", start)]
    assert "19 tools" in sentence
    assert "not published on PyPI" in sentence
    assert "0.1.2" in sentence and "17 tools" in sentence


def test_guide_html_carries_the_published_state() -> None:
    html = _flat(ROOT / "site" / "docs" / "guide.html")
    assert "not published on PyPI" in html


def test_operations_doc_says_unkeyed_rows_keep_only_the_length() -> None:
    text = _flat(ROOT / "docs" / "operations.md")
    expected = "keeps only the byte length of `stdin`, `command`, `code`, `args`, `cmd` and `token`"
    assert expected in text


def _digest_names_in_html(html: str) -> set[str]:
    lead = "An audit row written without the key keeps only the byte length of "
    start = html.index(lead) + len(lead)
    listed = html[start : html.index(", so it does not show", start)]
    return set(re.findall(r"<code>([a-z]+)</code>", listed))


def test_built_operations_page_names_every_digested_field(tmp_path: Path) -> None:
    """The page built from docs/operations.md lists exactly the fields the audit service
    digests. It reads a fresh build, not site/docs, so a stale committed page cannot pass it."""
    build_docs_site.build(tmp_path)
    html = _flat(tmp_path / "operations.html")

    assert _digest_names_in_html(html) == set(DIGESTED_KEYS)


def test_preflight_message_names_the_length_only_rows() -> None:
    message = UNKEYED_AUDIT_CHAIN_MESSAGE
    assert "SANDFORT_UNKEYED_AUDIT_CHAIN_ACKNOWLEDGED=true" in message
    assert "keeps only the byte length of stdin, command, code, args, cmd and token" in message
    assert "\n" not in message

"""B19: the sandbox review checklist answers the seven groups of a public rubric.

The page is written for a reviewer who has a list of questions about a sandbox. It answers
each question with a repository path and states the losses in the open. It carries no
competitor column and no mark for Sandfort.
"""

import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PAGE = ROOT / "docs" / "sandbox-review-checklist.md"
PAGE_NAME = "sandbox-review-checklist.html"
SOURCE_URL = "https://kudelskisecurity.com/research/sandboxing-coding-agents"

GROUPS = (
    "General",
    "Filesystem access",
    "Network",
    "Secrets",
    "System (process restrictions)",
    "Dynamic changes and visibility",
    "Coding agent support and usability",
)
FORBIDDEN_HEADER_WORDS = ("score", "/5", "rating", "E2B", "Daytona", "OpenShell")
FORBIDDEN_ANYWHERE = ("/5", "E2B", "Daytona", "OpenShell")
LOSS_PHRASES = (
    "handed to the sandbox",
    "TLS-terminated",
    "agent profiles",
    "rollback",
    "no guest cap",
    "0.1.0",
)
PATH_CHARS = re.compile(r"^[A-Za-z0-9_./-]+$")
FILE_EXTENSIONS = (".md", ".py", ".sh", ".json", ".yaml", ".yml", ".toml", ".ts", ".css")
TOP_LEVEL = {entry.name for entry in ROOT.iterdir()} | {".context"}


def text() -> str:
    return PAGE.read_text(encoding="utf-8")


def backticked(content: str) -> list[str]:
    return re.findall(r"`([^`\n]+)`", content)


def repo_path_candidates(content: str) -> list[str]:
    found = []
    for token in backticked(content):
        if not PATH_CHARS.match(token) or token.startswith("/"):
            continue
        first = token.split("/", 1)[0]
        if token.endswith(FILE_EXTENSIONS) or ("/" in token and first in TOP_LEVEL):
            found.append(token)
    return found


def table_header_lines(content: str) -> list[str]:
    lines = content.splitlines()
    return [
        line
        for index, line in enumerate(lines[:-1])
        if line.startswith("|") and re.match(r"^\|[\s:|-]+\|$", lines[index + 1])
    ]


def test_page_exists_and_has_one_title() -> None:
    assert PAGE.is_file()
    assert len(re.findall(r"^# ", text(), flags=re.M)) == 1


def test_exactly_seven_group_headings_with_the_rubric_names() -> None:
    headings = re.findall(r"^## (.+)$", text(), flags=re.M)
    assert headings == list(GROUPS)


def test_every_group_has_a_table_and_a_losses_line() -> None:
    parts = re.split(r"^## .+$", text(), flags=re.M)[1:]
    assert len(parts) == len(GROUPS)
    for name, part in zip(GROUPS, parts, strict=True):
        assert table_header_lines(part), f"{name}: no table"
        assert "**Where Sandfort falls short.**" in part, f"{name}: no losses line"


def test_every_backticked_repo_path_exists() -> None:
    candidates = repo_path_candidates(text())
    assert len(candidates) >= 40
    missing = [path for path in dict.fromkeys(candidates) if not (ROOT / path).exists()]
    assert missing == []


def test_path_detection_catches_a_missing_path() -> None:
    assert repo_path_candidates("see `src/sandfort/nope_missing.py` and `cap_drop=ALL`") == [
        "src/sandfort/nope_missing.py"
    ]


@pytest.mark.parametrize("doc", ("docs/security.md", "docs/audit-for-reviewers.md"))
def test_neighbouring_docs_link_the_page(doc: str) -> None:
    link = f"https://docs.sandfort.dev/{PAGE_NAME}"
    assert link in (ROOT / doc).read_text(encoding="utf-8")


def test_docs_site_builder_publishes_the_page() -> None:
    sys.path.insert(0, str(ROOT / "scripts"))
    import build_docs_site

    pages = {page.source: page.output for page in build_docs_site.MARKDOWN_PAGES}
    assert pages.get("docs/sandbox-review-checklist.md") == PAGE_NAME


def test_table_headers_carry_no_mark_and_no_competitor() -> None:
    headers = table_header_lines(text())
    assert headers
    for header in headers:
        for word in FORBIDDEN_HEADER_WORDS:
            assert word.lower() not in header.lower(), f"{word!r} in {header!r}"


def test_no_competitor_name_or_fraction_mark_anywhere() -> None:
    for word in FORBIDDEN_ANYWHERE:
        assert word not in text()


def losses_block(content: str) -> str:
    start = content.index("**The losses, stated first.**")
    end = content.index("\n## ", start)
    return " ".join(content[start:end].split())


def table_rows(content: str) -> list[list[str]]:
    rows = []
    for line in content.splitlines():
        if not line.startswith("|") or re.match(r"^\|[\s:|-]+\|$", line):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if cells and cells[0] not in ("Question",):
            rows.append(cells)
    return rows


def row_for(content: str, needle: str) -> list[str]:
    rows = [row for row in table_rows(content) if needle in row[0]]
    assert len(rows) == 1, f"{needle!r} matches {len(rows)} rows"
    return rows[0]


def test_the_losses_are_stated_in_the_losses_first_block() -> None:
    block = losses_block(text())
    for phrase in LOSS_PHRASES:
        assert phrase in block, phrase


def test_losses_block_check_ignores_the_rest_of_the_page() -> None:
    page = "# T\n\n**The losses, stated first.**\n\n- only one\n\n## General\n\nrollback 0.1.0\n"
    assert "rollback" not in losses_block(page)


def test_every_table_row_names_an_existing_repo_path_in_the_where_cell() -> None:
    rows = table_rows(text())
    assert len(rows) >= 50
    for row in rows:
        assert len(row) == 3, row
        paths = [t for t in backticked(row[2]) if PATH_CHARS.match(t)]
        assert paths, f"no path in the Where cell of {row[0]!r}"
        missing = [t for t in paths if not (ROOT / t).exists()]
        assert missing == [], f"{row[0]!r}: {missing}"


def test_where_cell_check_catches_a_row_with_none() -> None:
    rows = table_rows("| Q | A | W |\n|---|---|---|\n| Stars? | no | none |\n")
    assert [t for t in backticked(rows[0][2]) if PATH_CHARS.match(t)] == []


def test_egress_rows_describe_the_startup_probe_not_a_bare_acknowledgement() -> None:
    page = text()
    metadata = row_for(page, "Cloud metadata and private ranges")
    answer = " ".join(metadata[1].split())
    assert "egress probe" in answer
    assert "SANDFORT_EGRESS_ACKNOWLEDGED" in answer
    assert "relies on the operator" not in answer
    assert "src/sandfort/api/app.py" in metadata[2]


def test_system_row_lists_the_refusals_the_code_makes() -> None:
    row = row_for(text(), "Can the host start refuse")
    answer = " ".join(row[1].split())
    assert "egress acknowledgement is not set" not in answer
    for phrase in ("disk quota", "egress probe", "webhook", "host capacity", "audit chain key"):
        assert phrase in answer, phrase
    assert "src/sandfort/api/app.py" in row[2]
    assert "src/sandfort/preflight.py" in row[2]


def test_ssh_row_states_the_http_gap() -> None:
    page = text()
    row = row_for(page, "SSH integration")
    answer = " ".join(row[1].split())
    assert "only the https transport" not in answer
    assert "http(s)" in answer
    assert "allow_insecure_http" in answer
    assert "src/sandfort/toolbox/git_url_policy.py" in row[2]
    secrets = page[page.index("## Secrets") : page.index("## System")]
    assert "http://" in secrets.split("**Where Sandfort falls short.**")[1]


def test_block_all_row_cites_the_files_that_hold_the_claim() -> None:
    row = row_for(text(), "Full block")
    assert "networks.py" not in row[2]
    assert "src/sandfort/drivers/docker/hardening.py" in row[2]
    assert "src/sandfort/domain/sandbox.py" in row[2]
    assert "NETWORK_NONE" in (ROOT / "src/sandfort/drivers/docker/hardening.py").read_text()
    assert "contradicts network.block_all" in (ROOT / "src/sandfort/domain/sandbox.py").read_text()


def test_security_page_does_not_claim_the_server_cannot_check_the_rules() -> None:
    security = " ".join((ROOT / "docs/security.md").read_text(encoding="utf-8").split())
    assert "The server cannot observe the rules" not in security
    assert "egress probe" in security


def test_source_url_and_fetch_date_are_quoted() -> None:
    content = text()
    assert SOURCE_URL in content
    assert "2026-12-02" in content


def test_plain_punctuation() -> None:
    content = text()
    assert ";" not in content
    assert "—" not in content
    assert "–" not in content

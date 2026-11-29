"""The committed docs site copies of the specification follow the repository file.

Round 103 added `browser_url` to openapi/sandfort.v1.json without rebuilding site/docs, so the
committed sidecar held the hash of the old file and the compact copy lacked the new field. The
expected values are computed here from the repository file, not taken from the site builder.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPEC_SOURCE = ROOT / "openapi" / "sandfort.v1.json"
SITE_DOCS = ROOT / "site" / "docs"
SIDECAR_LABEL = "openapi/sandfort.v1.json"


def _spec() -> dict[str, object]:
    spec: dict[str, object] = json.loads(SPEC_SOURCE.read_text(encoding="utf-8"))
    return spec


def test_committed_sidecar_is_the_sha256sum_line_of_the_specification() -> None:
    digest = hashlib.sha256(SPEC_SOURCE.read_bytes()).hexdigest()
    committed = (SITE_DOCS / "openapi.json.sha256").read_text(encoding="utf-8")
    assert committed == f"{digest}  {SIDECAR_LABEL}\n"


def test_committed_spec_copy_parses_to_the_specification() -> None:
    copy = json.loads((SITE_DOCS / "openapi.json").read_text(encoding="utf-8"))
    assert copy == _spec()


def test_committed_spec_copy_is_compact_and_keeps_the_key_order() -> None:
    committed = (SITE_DOCS / "openapi.json").read_text(encoding="utf-8")
    expected = json.dumps(_spec(), separators=(",", ":"), ensure_ascii=False, sort_keys=False)
    assert committed == expected


def test_committed_spec_copy_carries_the_preview_browser_url() -> None:
    copy = json.loads((SITE_DOCS / "openapi.json").read_text(encoding="utf-8"))
    properties = copy["components"]["schemas"]["PreviewTokenResponse"]["properties"]
    assert list(properties)[0] == "browser_url"
    assert properties["browser_url"]["title"] == "Browser Url"


HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head")
LANDING_PAGES = ("index.html", "run-ai-code-on-your-own-hosts.html")
STATED_COUNT = re.compile(r"(\d+)(?:</b>)? HTTP operations")
PATH_COUNT = re.compile(r"\d+ HTTP operations on (\d+) paths")


def _spec_counts() -> tuple[int, int]:
    paths = _spec()["paths"]
    assert isinstance(paths, dict)
    operations = sum(1 for item in paths.values() for method in HTTP_METHODS if method in item)
    return operations, len(paths)


def test_landing_pages_state_the_operation_count_of_the_specification() -> None:
    operations, paths = _spec_counts()
    for name in LANDING_PAGES:
        page = (ROOT / "site" / name).read_text(encoding="utf-8")
        stated = STATED_COUNT.findall(page)
        assert stated, name
        assert {int(count) for count in stated} == {operations}, name
        assert {int(count) for count in PATH_COUNT.findall(page)} <= {paths}, name


def test_measured_note_of_the_landing_page_names_the_current_count() -> None:
    operations, paths = _spec_counts()
    page = (ROOT / "site" / "index.html").read_text(encoding="utf-8")
    note = page.split('id="measured"', 1)[1].split("</details>", 1)[0]
    assert f"{operations} operations on {paths} paths" in note

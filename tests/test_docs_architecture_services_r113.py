"""B102: module trees and brace paths in docs/architecture.md match the real files."""

from __future__ import annotations

import itertools
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "sandfort"
DOC = (ROOT / "docs" / "architecture.md").read_text(encoding="utf-8")
LINES = DOC.splitlines()


def _expand(path: str) -> list[str]:
    match = re.search(r"\{([^{}]*)\}", path)
    if not match:
        return [path]
    out: list[str] = []
    for option in match.group(1).split(","):
        out.extend(_expand(path[: match.start()] + option + path[match.end() :]))
    return out


def _tree_block(header: str, indent: int) -> list[str]:
    """Lines under `header` (a tree directory line) that are indented deeper than it."""
    start = next(i for i, ln in enumerate(LINES) if ln.rstrip().split("(")[0].rstrip() == header)
    block: list[str] = []
    for ln in LINES[start + 1 :]:
        if ln.strip() and len(ln) - len(ln.lstrip()) <= indent:
            break
        block.append(ln)
    return block


def test_services_tree_lists_only_existing_modules() -> None:
    block = _tree_block("  services/", 2)
    names = [m for ln in block for m in re.findall(r"^\s{4}(\w+\.py)\s", ln)]
    assert names, "services/ block not found"
    missing = [n for n in names if not (SRC / "services" / n).is_file()]
    assert missing == []


def test_repositories_tree_lists_only_existing_modules() -> None:
    block = _tree_block("    repositories/", 4)
    names = list(
        itertools.chain.from_iterable(
            re.findall(r"\b(\w+\.py)\b", ln.split("(")[0]) for ln in block
        )
    )
    assert "ports.py" in names
    missing = [n for n in names if not (SRC / "db" / "repositories" / n).is_file()]
    assert missing == []


def test_brace_paths_under_services_and_repositories_exist() -> None:
    pattern = re.compile(r"`((?:services|db/repositories)/[^`\s]*)`")
    checked = 0
    missing: list[str] = []
    for ln in LINES:
        for raw in pattern.findall(ln):
            for path in _expand(raw):
                if not path.endswith(".py"):
                    continue
                checked += 1
                if not (SRC / path).is_file():
                    missing.append(path)
    assert checked > 10
    assert missing == []


def _webhook_table_routes(text: str) -> set[tuple[str, str]]:
    """(method, path) pairs of the `/v1/webhooks` rows in the API table, ids as `{}`."""
    routes: set[tuple[str, str]] = set()
    for ln in text.splitlines():
        cells = [c.strip() for c in ln.split("|")]
        if len(cells) < 4 or not cells[2].startswith("`/v1/webhooks"):
            continue
        raw = cells[2].strip("`")
        methods = [m.strip().lower() for m in cells[1].split("/")]
        pairs = [(m, raw) for m in methods]
        if "[/{id}]" in raw:
            # `GET / PATCH / DELETE /x[/{id}]`: every method on the item, only GET lists.
            pairs = [(m, raw.replace("[/{id}]", "/{id}")) for m in methods]
            pairs += [("get", raw.replace("[/{id}]", ""))] if "get" in methods else []
        routes.update((m, re.sub(r"\{[^}]+\}", "{}", p)) for m, p in pairs)
    return routes


def _spec_routes() -> set[tuple[str, str]]:
    import json

    spec = json.loads((ROOT / "openapi" / "sandfort.v1.json").read_text(encoding="utf-8"))
    return {
        (method, re.sub(r"\{[^}]+\}", "{}", path))
        for path, ops in spec["paths"].items()
        for method in ops
    }


def test_webhook_rows_in_the_api_table_exist_in_the_spec() -> None:
    """B102: the table named `POST /v1/webhooks/{id}/test`, which no route serves."""
    doc_routes = _webhook_table_routes(DOC)
    assert len(doc_routes) >= 7
    assert sorted(doc_routes - _spec_routes()) == []


def test_every_repository_module_is_listed() -> None:
    block = _tree_block("    repositories/", 4)
    listed = {
        name
        for ln in block
        for name in re.findall(r"\b(\w+\.py)\b", ln.split("(")[0])
    }
    on_disk = {
        p.name
        for p in (SRC / "db" / "repositories").glob("*.py")
        if p.name != "__init__.py"
    }
    assert sorted(on_disk - listed) == []

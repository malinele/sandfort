"""Round 108 (B52): old CHANGELOG rounds name their commit hash, not "this commit".

A commit cannot name its own hash, so the newest round section may still say "this commit".
The next round replaces every such placeholder with the real hash from `git log`.
"""

import re
from pathlib import Path

CHANGELOG = Path(__file__).resolve().parent.parent / "CHANGELOG.md"
ROUND_HEADING = re.compile(r"^#### Round (\S+)", re.MULTILINE)
SECTION_END = re.compile(r"^#{2,4} ", re.MULTILINE)
# Sections older than this one still hold placeholders from before the sweep (B52 covers 94 to 106).
OLDEST_CHECKED_ROUND = "94"
PLACEHOLDER = re.compile(r"this\s+commit(?!')")


def _round_sections() -> list[tuple[str, str]]:
    text = CHANGELOG.read_text(encoding="utf-8")
    sections: list[tuple[str, str]] = []
    for heading in ROUND_HEADING.finditer(text):
        end = SECTION_END.search(text, heading.end())
        stop = end.start() if end else len(text)
        sections.append((heading.group(1), text[heading.start() : stop]))
    return sections


def _checked_sections() -> list[tuple[str, str]]:
    sections = _round_sections()
    names = [name for name, _ in sections]
    assert OLDEST_CHECKED_ROUND in names, "round 94 section is missing from CHANGELOG.md"
    # sections[0] is the newest round and may still hold the placeholder.
    return sections[1 : names.index(OLDEST_CHECKED_ROUND) + 1]


def test_sections_are_found_newest_first() -> None:
    sections = _round_sections()
    assert len(sections) > 10
    assert len(_checked_sections()) >= 10


def test_no_this_commit_placeholder_in_rounds_older_than_the_newest() -> None:
    offenders: list[str] = []
    for name, body in _checked_sections():
        for match in PLACEHOLDER.finditer(body):
            line = body.count("\n", 0, match.start()) + 1
            offenders.append(f"round {name}, section line {line}")
    assert not offenders, "replace 'this commit' with the commit hash: " + "; ".join(offenders)

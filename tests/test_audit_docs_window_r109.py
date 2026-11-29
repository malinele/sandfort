"""Round 109 (B59, B63): the reviewer guide and the governance page on window exports.

Any of ``from``, ``to``, ``request_id`` or ``outcome`` marks an export ``filtered``, an export with
none of them is marked ``unfiltered`` and runs from the oldest row still held to the newest row read
at signing, and a reviewer who needs the complete log uses ``--require-complete``, which passes only
``unfiltered``. A head from an older server carries neither marker even when ``from`` or ``to`` cut
it, and the pages say so (the B59 follow-up: the absence of ``filtered`` proves nothing). The
reviewer guide no longer says that the feed and evidence calls write no audit row (B63).

The checks pin whole sentences: the page is split into paragraphs and list items, each joined on
one line, then into sentences, and a pinned sentence must be one of them exactly. A sentence with
an added "not", or with one of the four filters left out, does not match.
"""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
REVIEWERS = ROOT / "docs" / "audit-for-reviewers.md"
GOVERNANCE = ROOT / "docs" / "governance.md"
SENTENCE_END = re.compile(r"(?:(?<=\.)|(?<=\.\*\*))\s+(?=[A-Z`\"(*])")
ITEM = re.compile(r"^\s*- ")

REVIEWER_SENTENCES = (
    "An export with any of `--from`, `--to`, `--request-id` or `--outcome` is marked `filtered`, "
    "and its head lists the values given in `filters`.",
    "Do not treat a filtered export as complete.",
    "A server from round 109 on marks an export without any of these filters `unfiltered`.",
    "An export marked `unfiltered` runs from the oldest row the server still holds to the newest "
    "row the server read when it signed the export at `signed_at`.",
    "A head from an older server carries neither marker, even when `--from` or `--to` cut the "
    "export, so a head without a marker does not tell you whether the file is complete.",
    "If you need the complete log, run `verify-head` with `--require-complete`.",
    "It passes only a head marked `unfiltered`, fails a filtered export with reason "
    "`filtered_export` and fails a head with neither marker with reason `completeness_unknown`.",
    "A file from an older server therefore cannot pass, so take a new export.",
    "An export marked `filtered` fails with `filtered_export`, and a head with neither marker (an "
    "older server) fails with `completeness_unknown`.",
    "with `--require-complete`, that the server marked the export `unfiltered`, so no filter cut "
    "it.",
    "every row belongs to the head's org, the last row is the head's row, and, on an export that "
    "is not marked `filtered`, the rows link to each other,",
    "A `to` in the past gives a fresh `signed_at` over an older window, so also check that the "
    "head is marked `unfiltered`.",
    "A head from an older server carries no marker even when `from` or `to` cut the export, and "
    "`--require-complete` fails it with reason `completeness_unknown`.",
    "A file from an older server fails with `completeness_unknown`, so take a new export.",
    "Any of `from`, `to`, `request_id` or `outcome` marks the export `filtered`, and the CLI then "
    "prints the bounds and says that the file is not the complete log.",
    "Both calls need only the audit-only key.",
    "Each export writes one `audit.exported` row, and a list or verify writes at most one "
    "`audit.read` row per key, route and hour.",
)
GOVERNANCE_SENTENCES = (
    "With any of the `from`, `to`, `request_id` or `outcome` filters the head is marked "
    "`filtered: true` and carries `filters` (the values given, as text), so a `to` bound that "
    "cuts the newest rows shows in the signed head.",
    "Since round 109 an export without any of these filters, and every operator `audit-export` "
    "head, is marked `unfiltered: true` instead, covered by the HMAC and the signature like "
    "`filtered`.",
    "An export marked unfiltered runs from the oldest row the server still holds to the newest "
    "row the server read when it signed the export.",
    "A head signed before round 109 carries neither marker, also when `from` or `to` cut the "
    "export, so the absence of `filtered` does not show that an export is complete.",
    "`completeness_unknown`: the head carries neither marker, because a server before round 109 "
    "signed it (such a server marked a `from` or `to` export with nothing either), so take a new "
    "export.",
    "A filtered export (`filtered: true`, set by any of `from`, `to`, `request_id` or `outcome`) "
    "binds its content but not that the rows are all of the matching rows in the chain, and it is "
    "not the complete log.",
    "`verify-head --require-complete` (Python SDK `require_unfiltered=True`, TypeScript SDK "
    "`requireUnfiltered: true`) fails it with reason `filtered_export`, and fails a head with "
    "neither marker with reason `completeness_unknown`.",
    "A filtered head adds a note that names its filters and says that linkage was not checked.",
    "The head names the last row of the export and its digest, and any of the `from`, `to`, "
    "`request_id` or `outcome` filters marks it `filtered`.",
)
GONE = (
    (REVIEWERS, "Neither writes an audit row."),
    (
        REVIEWERS,
        "An export that is not marked `filtered` runs from the oldest row the server still holds "
        "to the newest row the server read when it signed the export at `signed_at`.",
    ),
    (
        GOVERNANCE,
        "An export that is not marked filtered runs from the oldest row the server still holds to "
        "the newest row the server read when it signed the export.",
    ),
    (REVIEWERS, "An export cut by `--request-id` or `--outcome` is marked `filtered`."),
    (
        GOVERNANCE,
        "With a `request_id` or `outcome` filter the head is marked `filtered: true` and "
        "carries `filters` (the filter values, as text).",
    ),  # fmt: skip
)


def blocks(path: Path) -> list[str]:
    """The paragraphs and list items of ``path``, each joined on one line."""
    found: list[str] = []
    current: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip() or ITEM.match(line):
            if current:
                found.append(" ".join(current))
            current = [ITEM.sub("", line).strip()] if line.strip() else []
            continue
        current.append(line.strip())
    if current:
        found.append(" ".join(current))
    return found


def sentences(path: Path) -> set[str]:
    return {part for block in blocks(path) for part in SENTENCE_END.split(block)}


def test_the_parser_splits_a_list_item_into_its_sentences(tmp_path: Path) -> None:
    page = tmp_path / "page.md"
    page.write_text("Intro line one\ncontinued. Second.\n\n- **Bold.** Item text\n  goes on.\n")

    assert sentences(page) == {
        "Intro line one continued.",
        "Second.",
        "**Bold.**",
        "Item text goes on.",
    }


@pytest.mark.parametrize("sentence", REVIEWER_SENTENCES)
def test_the_reviewer_guide_has_the_sentence(sentence: str) -> None:
    assert sentence in sentences(REVIEWERS)


@pytest.mark.parametrize("sentence", GOVERNANCE_SENTENCES)
def test_the_governance_page_has_the_sentence(sentence: str) -> None:
    assert sentence in sentences(GOVERNANCE)


@pytest.mark.parametrize(("path", "sentence"), GONE)
def test_the_old_sentence_is_gone(path: Path, sentence: str) -> None:
    assert sentence not in sentences(path)
    assert " ".join(sentence.split()) not in " ".join(path.read_text(encoding="utf-8").split())

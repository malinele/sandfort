"""B200: the two articles that describe audit redaction do not call the stdin digest unsalted.

Since round 119 (B192) the stdin of an exec keeps a per-org HMAC digest under the audit chain
key (only its length without `SANDFORT_AUDIT_CHAIN_KEY`). Command text, code and args keep an
unsalted SHA-256 digest and the byte length, and rows written before 0.1.0b97 keep the unsalted
digest for stdin. The copy is scoped to the released build so it stays true when args are keyed
for every organization later (B199).

The tests read `site/*.html` only (it is exported), no browser and no network.
"""

from __future__ import annotations

import re
from html import unescape
from pathlib import Path

import pytest

SITE = Path(__file__).resolve().parent.parent / "site"
PAGES = [
    "audit-chain-verification-ai-agent-sandbox.html",
    "anthropic-siren-agent-sandbox.html",
]


def _text(page: str) -> str:
    return unescape(re.sub(r"<[^>]+>", "", (SITE / page).read_text(encoding="utf-8")))


def _units(page: str) -> list[str]:
    """Every list item and paragraph as one unit, and every sentence inside each as its own unit."""
    html = (SITE / page).read_text(encoding="utf-8")
    blocks = [
        unescape(re.sub(r"<[^>]+>", "", b))
        for _, b in re.findall(r"<(li|p)[^>]*>(.*?)</\1>", html, re.DOTALL)
    ]
    sentences = [s for b in blocks for s in re.split(r"(?<=[.!?])\s+", b)]
    return blocks + sentences


def _units_with(page: str, word: str) -> list[str]:
    return [u for u in _units(page) if word in u.lower()]


def _sentences(page: str) -> list[str]:
    return [u for u in _units(page) if len(u) < 600]


@pytest.mark.parametrize("page", PAGES)
def test_stdin_is_called_unsalted_only_for_rows_before_0_1_0b97(page: str) -> None:
    """A sentence may pair stdin with unsalted only when the old-row scope comes first."""
    scope = "before 0.1.0b97"
    offenders = []
    for sentence in _sentences(page):
        lower = sentence.lower()
        if "stdin" not in lower or "unsalted" not in lower:
            continue
        if scope not in sentence or sentence.index(scope) > lower.index("unsalted"):
            offenders.append(sentence)

    assert not offenders, (
        f"{page} puts stdin and unsalted together without the release scope: {offenders}"
    )


@pytest.mark.parametrize("page", PAGES)
def test_the_keyed_stdin_digest_is_named(page: str) -> None:
    keyed = [u for u in _units_with(page, "hmac") if "stdin" in u.lower()]

    assert keyed, f"{page} does not tie an HMAC digest to stdin"


@pytest.mark.parametrize("page", PAGES)
def test_command_and_code_are_still_called_unsalted(page: str) -> None:
    unsalted = " ".join(_units_with(page, "unsalted")).lower()

    assert "command" in unsalted and "code" in unsalted


@pytest.mark.parametrize("page", PAGES)
def test_the_copy_is_scoped_to_the_released_build(page: str) -> None:
    text = _text(page)

    assert "before 0.1.0b97" in text, f"{page} does not say old rows keep the unsalted stdin digest"


@pytest.mark.parametrize("page", PAGES)
def test_the_copy_does_not_claim_every_org_for_code_args(page: str) -> None:
    offenders = [u for u in _units_with(page, "args") if "every org" in u.lower()]

    assert not offenders, offenders


@pytest.mark.parametrize("page", PAGES)
def test_the_transcript_setting_is_named_with_the_command_text_it_stores(page: str) -> None:
    """The setting that keys code-run args also stores redacted command text, in the same text."""
    units = [u for u in _units(page) if "SANDFORT_EXEC_TRANSCRIPT_ORG_IDS" in u]
    stores_text = [u for u in units if "command text" in u and "512" in u]

    assert units, f"{page} does not name SANDFORT_EXEC_TRANSCRIPT_ORG_IDS"
    assert stores_text, f"{page} names the setting without saying it stores command text"


@pytest.mark.parametrize("page", PAGES)
def test_no_sentence_says_commands_keep_only_a_digest(page: str) -> None:
    offenders = [u for u in _sentences(page) if "keep only an unsalted" in u]

    assert not offenders, offenders

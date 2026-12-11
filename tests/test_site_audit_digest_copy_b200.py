"""B200 and B199: the two articles that describe audit redaction state the digest shape per release.

Since round 119 (B192) the stdin of an exec keeps a per-org HMAC digest under the audit chain
key (only its length without `SANDFORT_AUDIT_CHAIN_KEY`), and rows written before 0.1.0b97 keep
the unsalted digest for stdin. Since round 122 (B199, release 0.1.0b98) the command, code, args,
cmd and token fields get the same `{hmac_sha256, length}` entry, or `{length}` alone without the
chain key. Rows written before 0.1.0b98 keep an unsalted SHA-256 digest and the byte length. The
copy scopes every "unsalted" to the release that stopped writing it, so it stays true after the
upgrade.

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
def test_unsalted_command_code_and_args_digests_are_scoped_to_rows_before_0_1_0b98(
    page: str,
) -> None:
    """A sentence that calls the command, code or args digest unsalted names the old rows first."""
    scope = "before 0.1.0b98"
    scoped = []
    offenders = []
    for sentence in _sentences(page):
        lower = sentence.lower()
        if "unsalted" not in lower or "stdin" in lower:
            continue
        if "before 0.1.0b97" in sentence and sentence.index("before 0.1.0b97") < lower.index(
            "unsalted"
        ):
            continue  # the stdin field, covered by the test above
        if scope in sentence and sentence.index(scope) < lower.index("unsalted"):
            scoped.append(sentence)
        else:
            offenders.append(sentence)

    assert not offenders, f"{page} calls a digest unsalted without the release scope: {offenders}"
    assert scoped, f"{page} does not say rows before 0.1.0b98 keep an unsalted digest"
    joined = " ".join(scoped).lower()
    assert "sha-256" in joined or "redacted-sha256:" in joined or "digest" in joined


@pytest.mark.parametrize("page", PAGES)
def test_the_shape_from_0_1_0b98_is_named_for_command_code_args_cmd_and_token(page: str) -> None:
    units = [
        u
        for u in _units(page)
        if "0.1.0b98" in u and "hmac_sha256" in u and "SANDFORT_AUDIT_CHAIN_KEY" in u
    ]
    assert units, f"{page} does not describe the keyed shape from 0.1.0b98"
    text = " ".join(units)
    for name in ("command", "code", "args", "cmd", "token"):
        assert name in text, f"{page} does not name {name} in the keyed shape"
    assert "length" in text
    assert "without that key" in text or "without it" in text


@pytest.mark.parametrize("page", PAGES)
def test_the_keyed_shape_names_its_limits(page: str) -> None:
    """The chain key holder can test a guess and the byte length is exact."""
    text = _text(page).lower()

    assert "holds the chain key" in text, f"{page} does not say the key holder can test a guess"
    assert "length is exact" in text, f"{page} does not say the byte length is exact"


@pytest.mark.parametrize("page", PAGES)
def test_the_copy_is_scoped_to_the_released_build(page: str) -> None:
    text = _text(page)

    assert "before 0.1.0b97" in text, f"{page} does not say old rows keep the unsalted stdin digest"
    assert "before 0.1.0b98" in text, f"{page} does not say old rows keep the unsalted digests"


@pytest.mark.parametrize("page", PAGES)
def test_no_present_tense_claim_that_the_digests_are_unsalted(page: str) -> None:
    text = _text(page)

    assert "These digests are unsalted" not in text
    assert "commands, code and args keep an unsalted SHA-256 digest" not in text
    assert "A row keeps redacted-sha256: and the byte length. " not in text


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


@pytest.mark.parametrize("page", PAGES)
def test_the_listed_org_code_run_args_keyed_since_0_1_0b97_are_named(page: str) -> None:
    """Rows before 0.1.0b98 are unsalted except a listed org's code-run args (B192, 0.1.0b97)."""
    units = [
        u
        for u in _sentences(page)
        if "SANDFORT_EXEC_TRANSCRIPT_ORG_IDS" in u and "keyed since 0.1.0b97" in u
    ]

    assert units, f"{page} drops the listed-org code-run args keyed since 0.1.0b97"


@pytest.mark.parametrize("page", PAGES)
def test_the_stdin_shape_is_not_tied_to_0_1_0b97_alone(page: str) -> None:
    text = _text(page)

    assert "In 0.1.0b97 a row keeps" not in text
    assert "In 0.1.0b97 the stdin" not in text

"""Round 107 (B37): the edge transport policy is recorded in the deployment memory page.

Static checks of the private deployment memory page, `docs/release.md` and the built release
page. The probe commands stay in `docs/operations.md` ("Edge transport policy"), they are not
copied. The checks of the private page skip when it is absent (the public tree).
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DEPLOYMENT = ROOT / ".context" / "deployment.md"
RELEASE = ROOT / "docs" / "release.md"
OPERATIONS = ROOT / "docs" / "operations.md"
needs_private_memory = pytest.mark.skipif(
    not DEPLOYMENT.is_file(),
    reason="private deployment memory page not present in public tree",
)
SECTION = "## Transport"
PROBE_SECTION = "Edge transport policy"
LINE_LIMIT = 400

sys.path.insert(0, str(ROOT / "scripts"))
import build_docs_site  # noqa: E402


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _transport_section() -> str:
    text = _text(DEPLOYMENT)
    assert SECTION in text, "missing Transport section in the deployment memory page"
    body = text[text.index(SECTION) :]
    rest = body[len(SECTION) :]
    end = rest.find("\n## ")
    return body if end == -1 else body[: len(SECTION) + end]


def _items(lines: list[str]) -> list[str]:
    """The ``- `` bullets of ``lines``, each with its continuation lines joined on one line.

    A non-blank line that is not a ``- `` bullet or a two-space continuation under a bullet is an
    error. Markdown renders such a line (a lazy continuation, ``-text`` with no space) as visible
    text, so a parser that skipped it would let a changed sentence through.
    """
    items: list[str] = []
    for line in lines:
        if not line.strip():
            continue
        if line.startswith("- "):
            items.append(line[2:].strip())
        elif line.startswith("  ") and not line.startswith("   ") and items:
            items[-1] = f"{items[-1]} {line.strip()}"
        else:
            raise AssertionError(f"line in the Transport section the parser does not use: {line!r}")
    return items


def _split_section() -> tuple[str, list[str], list[str], str]:
    """The intro sentences, the fact bullets, the open item bullets and the closing paragraph."""
    lines = _transport_section().splitlines()[1:]
    opening = lines.index("Open items:")
    facts = lines[:opening]
    first_bullet = next(i for i, line in enumerate(facts) if line.startswith("- "))
    intro_lines = facts[:first_bullet]
    for line in intro_lines:
        assert not line.startswith(" "), f"indented line in the intro: {line!r}"
    intro = " ".join(line.strip() for line in intro_lines if line)
    tail = lines[opening + 1 :]
    closing_at = next(
        i for i, line in enumerate(tail) if line and not line.startswith(("- ", "  "))
    )
    closing_lines = tail[closing_at:]
    for line in closing_lines:
        assert not line.startswith((" ", "-")), f"bullet or indent in the closing: {line!r}"
    closing = " ".join(line.strip() for line in closing_lines if line)
    return intro, _items(facts[first_bullet:]), _items(tail[:closing_at]), closing


EXPECTED_INTRO = (
    "The hosted-beta edge is shared ingress-nginx v1.13.3. None of the transport policy below is "
    "set by this repository. It comes from the controller defaults, or from live-only annotations "
    "on the beta Ingress objects, so a controller upgrade can change it. Read live on 2026-11-27."
)
EXPECTED_FACTS = [
    "TLS 1.2 and TLS 1.3 only. TLS 1.0 and 1.1 handshakes get a `protocol version` alert.",
    "AEAD suites with ECDHE key exchange. One suite per version was probed, not the whole list.",
    "HSTS: `max-age=31536000` (one year) with `includeSubDomains`.",
    "Plain HTTP gets a `308` redirect to the same path on https.",
    "Preview Ingress: `proxy-body-size` 512m. The example in `deploy/k8s/ingress.yaml` carries "
    "the same value, the live annotation is the one that counts.",
    "The Let's Encrypt certificates are CRL-only. They list a CRL distribution point and no "
    "OCSP responder URI (checked 2026-11-27), so there is nothing to staple and revocation "
    "checking is by CRL.",
]
EXPECTED_OPEN_ITEMS = [
    "The shared ConfigMap is not pinned. Pinning `ssl-protocols` and the HSTS keys in "
    "`ingress-nginx/ingress-nginx-controller` is an owner step in a window, because it touches "
    "every site on the controller (B37).",
    "Moving to another controller is B41. The migration plan has to carry these settings over.",
]
EXPECTED_CLOSING = (
    'Probe commands and the expected output: `docs/operations.md`, section "Edge transport '
    'policy". Run them after each controller upgrade and before each release '
    "(`docs/release.md`)."
)


@needs_private_memory
def test_transport_section_intro_names_the_controller_and_the_read_date() -> None:
    intro, _, _, _ = _split_section()
    assert intro == EXPECTED_INTRO


@needs_private_memory
def test_transport_section_states_the_tls_and_hsts_facts() -> None:
    _, facts, _, _ = _split_section()
    assert facts == EXPECTED_FACTS


@needs_private_memory
def test_transport_section_records_crl_only_certificates() -> None:
    _, facts, _, _ = _split_section()
    [crl] = [fact for fact in facts if "CRL" in fact]
    assert crl == EXPECTED_FACTS[-1]
    assert "no OCSP responder URI" in crl
    assert "an OCSP" not in crl


@needs_private_memory
def test_transport_section_names_the_open_owner_steps() -> None:
    _, _, open_items, _ = _split_section()
    assert open_items == EXPECTED_OPEN_ITEMS


@needs_private_memory
def test_transport_section_closes_with_the_probe_pointer() -> None:
    _, _, _, closing = _split_section()
    assert closing == EXPECTED_CLOSING


@needs_private_memory
def test_transport_section_is_exactly_the_expected_text() -> None:
    """Every visible word, whitespace normalised, so no line can slip past the parser."""
    expected = " ".join(
        [
            SECTION,
            EXPECTED_INTRO,
            *(f"- {fact}" for fact in EXPECTED_FACTS),
            "Open items:",
            *(f"- {item}" for item in EXPECTED_OPEN_ITEMS),
            EXPECTED_CLOSING,
        ]
    )
    assert " ".join(_transport_section().split()) == expected


@pytest.mark.parametrize(
    "lines",
    [
        ["- a bullet", " Correction: TLS 1.1 handshakes are accepted as well."],
        ["  The ConfigMap pin (B37) is done.", "- a bullet"],
        ["- a bullet", "-B37 resolved 2026-11-28, the ConfigMap is pinned."],
        ["- a bullet", "   three-space line"],
    ],
)
def test_transport_parser_rejects_lines_it_does_not_use(lines: list[str]) -> None:
    with pytest.raises(AssertionError):
        _items(lines)


@needs_private_memory
def test_transport_open_items_are_not_marked_done() -> None:
    _, _, open_items, _ = _split_section()
    assert len(open_items) == 2
    text = " ".join(open_items).lower()
    for word in ("done", "completed", "pinned on", "resolved", "closed"):
        assert word not in text, word


@needs_private_memory
def test_transport_section_links_the_probe_instead_of_copying_it() -> None:
    section = _transport_section()
    assert "docs/operations.md" in section
    assert PROBE_SECTION in section
    assert "openssl s_client" not in section
    assert "curl -sI" not in section


@needs_private_memory
def test_transport_section_has_no_semicolons_or_em_dashes() -> None:
    section = _transport_section()
    assert ";" not in section
    assert "—" not in section


def test_the_probe_section_exists_in_the_runbook() -> None:
    assert f"### {PROBE_SECTION}" in _text(OPERATIONS)


def test_release_checklist_line_points_at_the_probe() -> None:
    text = _text(RELEASE)
    assert "## Release checklist" in text
    body = text[text.index("## Release checklist") :]
    body = body[: body.index("\n## ", 5)]
    lines = [line for line in body.splitlines() if line.startswith("- ")]
    assert len(lines) == 1
    assert "docs/operations.md" in lines[0]
    assert PROBE_SECTION in lines[0]
    assert ";" not in lines[0]


@pytest.mark.parametrize("path", [pytest.param(DEPLOYMENT, marks=needs_private_memory), RELEASE])
def test_edited_files_stay_under_the_line_limit(path: Path) -> None:
    assert len(_text(path).splitlines()) < LINE_LIMIT


def test_built_release_page_shows_the_checklist_line(tmp_path: Path) -> None:
    build_docs_site.build(tmp_path)
    page = (tmp_path / "release.html").read_text(encoding="utf-8")
    assert "Release checklist" in page
    assert PROBE_SECTION in page


def test_committed_release_page_matches_the_checklist_line() -> None:
    page = (ROOT / "site" / "docs" / "release.html").read_text(encoding="utf-8")
    assert "Release checklist" in page
    assert PROBE_SECTION in page

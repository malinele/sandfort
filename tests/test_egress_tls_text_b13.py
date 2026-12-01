"""B13-1d follow-up: every text about ``egress_tls`` matches the round 114 proxy.

No proxy terminates TLS yet. A current proxy admits the plain hosts of ``egress_allowlist`` and
refuses every host listed in ``egress_tls`` with 403, a proxy older than round 114 refuses all of
the sandbox's traffic, and the TLS rule matches a name at CONNECT only (opaque tunnel).
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python" / "src"))

from sandfort.api.schemas.egress_tls import NOT_ENFORCED_NOTE  # noqa: E402
from sandfort.domain import egress_tls as domain_egress_tls  # noqa: E402

TEXT_FILES = (
    "src/sandfort/api/schemas/egress_tls.py",
    "src/sandfort/domain/egress_tls.py",
    "sdk/python/src/sandfort_sdk/client.py",
    "sdk/python/src/sandfort_sdk/egress_tls.py",
    "sdk/python/src/sandfort_sdk/briefing.py",
    "mcp_server/sandfort_mcp_sandboxes.py",
    "mcp_server/README.md",
    "sdk/typescript/src/egress-tls.ts",
    "docs/operations.md",
    "docs/credential-injection-design.md",
)
STALE = re.compile(
    r"including the plain hosts|plain allowlist hosts included|plain allowlist hosts,? included"
    r"|every current (?:egress )?proxy refuses|refuses the sandbox's traffic, the plain",
    re.IGNORECASE,
)
# Files that carry the full statement: a current proxy refuses the egress_tls hosts with 403 and
# an older proxy refuses everything.
CURRENT_AND_OLDER = (
    "src/sandfort/api/schemas/egress_tls.py",
    "src/sandfort/domain/egress_tls.py",
    "sdk/python/src/sandfort_sdk/client.py",
    "sdk/python/src/sandfort_sdk/egress_tls.py",
    "mcp_server/sandfort_mcp_sandboxes.py",
    "mcp_server/README.md",
    "sdk/typescript/src/egress-tls.ts",
    "docs/operations.md",
)
OPAQUE_LIMIT = "compares the CONNECT name only"
OTHER_NAME = "another admitted name"


def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def flat(text: str) -> str:
    """Text with comment and docstring line breaks folded into single spaces."""
    return re.sub(r"\s*\n\s*(?:(?:#|\*|//)\s*)?", " ", text)


def test_no_text_still_says_the_plain_hosts_are_refused() -> None:
    for path in TEXT_FILES:
        assert STALE.search(flat(read(path))) is None, path
    assert STALE.search(NOT_ENFORCED_NOTE) is None
    assert STALE.search(domain_egress_tls.__doc__ or "") is None


def test_the_schema_note_states_the_current_behaviour_and_the_opaque_limit() -> None:
    assert "No proxy terminates TLS yet" in NOT_ENFORCED_NOTE
    assert "refuse every host listed in `egress_tls` with 403" in NOT_ENFORCED_NOTE
    assert "admit the plain hosts of `egress_allowlist`" in NOT_ENFORCED_NOTE
    assert "older than round 114" in NOT_ENFORCED_NOTE
    assert OPAQUE_LIMIT in NOT_ENFORCED_NOTE
    for case in (OTHER_NAME, "domain rule", "CIDR rule", "IP-literal", "SNI or Host"):
        assert case in NOT_ENFORCED_NOTE, case


def test_the_other_texts_say_403_and_older_proxies() -> None:
    for path in CURRENT_AND_OLDER:
        text = flat(read(path))
        assert "403" in text, path
        assert re.search(r"older than (?:round 114|this release)", text), path
        assert re.search(r"admits? the (?:plain|other) ", text), path


def test_the_create_docstring_says_the_plain_hosts_are_admitted() -> None:
    text = flat(read("sdk/python/src/sandfort_sdk/client.py"))
    assert "round 114+" not in text
    assert "admits the plain hosts of the allowlist" in text


CLAIM = re.compile(r"terminates? TLS|TLS (?:is|are) terminated")
HEDGE = re.compile(r"\b(?:no|not|until|yet|ingress)\b|later", re.IGNORECASE)


def sentences(text: str) -> list[str]:
    return [part for part in re.split(r"(?<=[.:;])\s+", text) if part]


def unhedged_claims(text: str) -> list[str]:
    """Sentences that say a proxy terminates TLS with no hedge before the verb in that sentence."""
    found = []
    for sentence in sentences(text):
        for match in CLAIM.finditer(sentence):
            if HEDGE.search(sentence[: match.end()]) is None:
                found.append(sentence)
    return found


def test_no_text_claims_that_tls_is_terminated() -> None:
    for path in TEXT_FILES:
        assert unhedged_claims(flat(read(path))) == [], path


def test_the_termination_check_catches_a_mutated_claim() -> None:
    flatter = "Create (no git). A proxy of round 114 terminates TLS for these hosts."
    assert unhedged_claims(flatter) != []
    assert unhedged_claims("No proxy terminates TLS yet.") == []
    assert unhedged_claims("Until phase 1f the proxy only refuses; later it terminates TLS.") == []


def test_the_opaque_limit_is_stated_in_every_text() -> None:
    for path in (*CURRENT_AND_OLDER, "docs/security.md"):
        if path.endswith("client.py"):
            continue  # the create docstring has no line to spare, EgressTlsRule carries the limit
        text = flat(read(path))
        assert re.search(r"compares? the CONNECT name only", text), path
        assert re.search(r"another admitted name|another host entry", text), path
        assert "IP-literal" in text, path


def test_the_briefing_names_hosts_not_connections() -> None:
    text = flat(read("sdk/python/src/sandfort_sdk/briefing.py"))
    assert "connections to its egress_tls hosts are refused" not in text


def test_operations_does_not_say_the_proxy_only_refuses() -> None:
    assert "and the proxy only refuses" not in flat(read("docs/operations.md"))


def test_the_design_doc_defines_the_phase_labels() -> None:
    text = flat(read("docs/credential-injection-design.md"))
    for label in ("Phase 1b.", "Phase 1c.", "Phase 1d.", "Phase 1f."):
        assert label in text, label


def test_the_design_doc_status_names_phases_1c_and_1d() -> None:
    text = flat(read("docs/credential-injection-design.md"))
    assert "Phase 1c landed in round 114" in text
    assert "Phase 1d landed in round 114" in text

"""docs/isolation-tiers.md states who patches the kernels (B274-3) and makes no strength claim.

Reads only the public doc file, so no export exclusion is needed.
"""

from __future__ import annotations

import re
from pathlib import Path

CLAIM = re.compile(
    r"\b(strong(er|est)|(more|most) secure|saf(er|est)|better isolat\w*)\b", re.IGNORECASE
)
DOC = Path(__file__).resolve().parent.parent / "docs" / "isolation-tiers.md"


def _flat() -> str:
    return re.sub(r"\s+", " ", DOC.read_text(encoding="utf-8"))


def _sentences() -> list[str]:
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+", _flat()) if s.strip()]


def _patching_sentence() -> str:
    hits = [
        s
        for s in _sentences()
        if re.search(r"\bpatch", s, re.IGNORECASE) and "operator" in s and "host kernel" in s
    ]
    assert len(hits) == 1, hits
    return hits[0]


def test_one_sentence_makes_kernel_and_runtime_patching_the_operators_job() -> None:
    hits = [
        s
        for s in _sentences()
        if re.search(r"\bpatch", s, re.IGNORECASE)
        and "operator" in s
        and "host kernel" in s
        and "KVM" in s
        and "Kata" in s
        and "gVisor" in s
    ]
    assert len(hits) == 1, hits
    sentence = hits[0]
    assert "runsc" in sentence
    assert "container" in sentence


def test_patching_sentence_names_the_nested_vm_kernel_and_is_not_negated() -> None:
    sentence = _patching_sentence()
    assert "inside a VM" in sentence
    assert re.search(r"kernel of that VM|VM's kernel|kernel of the VM", sentence)
    assert re.search(r"\boperator's job\b", sentence)
    assert not re.search(r"\bnot\b[^.]*operator", sentence)


def test_patching_sentence_does_not_give_the_outer_host_to_the_operator() -> None:
    sentence = _patching_sentence()
    assert "KVM host kernel" not in sentence
    assert re.search(r"outer host kernel is patched by whoever runs that host", sentence)


def test_no_sentence_calls_microvm_stronger_or_safer_than_another_tier() -> None:
    offenders = [
        s for s in _sentences() if re.search(r"microvm", s, re.IGNORECASE) and CLAIM.search(s)
    ]
    assert offenders == []

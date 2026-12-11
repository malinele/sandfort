"""B5 phase 2b: the shipped api Ingress answers 404 for ``/internal/`` (design note section 2).

The internal egress routes (policy and report) are for the proxy on the private network. The rule
sits on the ``sandfort-api`` Ingress only: on ``sandfort-preview`` it would answer 404 for a
sandbox app's own ``/internal/`` paths.
"""

from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
INGRESS = ROOT / "deploy" / "k8s" / "ingress.yaml"
SNIPPET = "nginx.ingress.kubernetes.io/server-snippet"
RULE = "location ^~ /internal/ { return 404; }"


def ingresses() -> dict[str, dict[str, Any]]:
    docs = [d for d in yaml.safe_load_all(INGRESS.read_text(encoding="utf-8")) if d]
    return {d["metadata"]["name"]: d for d in docs if d["kind"] == "Ingress"}


def test_the_api_ingress_answers_404_for_internal_and_metrics() -> None:
    snippet = ingresses()["sandfort-api"]["metadata"]["annotations"][SNIPPET]
    lines = [line.strip() for line in snippet.splitlines()]
    assert RULE in lines
    assert "location = /metrics { return 404; }" in lines


def test_the_preview_ingress_has_no_internal_rule() -> None:
    annotations = ingresses()["sandfort-preview"]["metadata"]["annotations"]
    assert "/internal/" not in annotations.get(SNIPPET, "")
    assert "/internal/" not in yaml.safe_dump(ingresses()["sandfort-preview"])


def test_the_comment_explains_the_internal_rule_and_its_limits() -> None:
    text = INGRESS.read_text(encoding="utf-8")
    comment = text.split("apiVersion:", 1)[0]
    assert "/internal/" in comment
    assert "server-snippet" in comment or "snippet annotations" in comment
    assert "hostNetwork" in comment and "8000" in comment

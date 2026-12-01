"""B13 phases 1a and 1d: the briefing says what an egress_tls sandbox can reach.

No egress proxy terminates TLS. A current proxy refuses the egress_tls hosts and admits the other
allowlist hosts, an older proxy refuses everything. The briefing says the egress_tls hosts are
refused, that the rest is reachable only through a current proxy, and never claims TLS is
terminated or lists the hosts as reachable.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python" / "src"))

from sandfort_sdk.briefing import build_briefing  # noqa: E402
from sandfort_sdk.egress_tls import EgressTlsRule  # noqa: E402
from sandfort_sdk.models import Resources, SandboxInfo  # noqa: E402


def info(**fields: object) -> SandboxInfo:
    base: dict[str, object] = {
        "id": "sbx_01HZZZZZZZZZZZZZZZZZZZZZZZ",
        "name": "demo",
        "state": "started",
        "resources": Resources(cpu_millicores=1500, memory_mib=2048, disk_gib=5),
        "isolation": "gvisor",
    }
    base.update(fields)
    return SandboxInfo(**base)  # type: ignore[arg-type]


def network_line(text: str) -> str:
    return next(line for line in text.splitlines() if line.startswith("Network:"))


def test_an_egress_tls_sandbox_is_not_described_as_reaching_its_allowlist() -> None:
    text = build_briefing(
        info(
            egress_allowlist=("api.example.com", "pypi.org"),
            egress_tls=(EgressTlsRule("api.example.com"),),
        )
    )

    line = network_line(text)
    assert "egress_tls" in line
    assert "its egress_tls hosts are refused" in line
    assert "no egress proxy terminates TLS" in line
    assert "only through a current egress proxy" in line
    assert "an older proxy refuses every outbound connection" in line
    assert "allowed only to these destinations" not in line
    assert "api.example.com" not in line
    assert "TLS is terminated" not in line


def test_an_empty_egress_tls_list_does_not_say_everything_is_refused() -> None:
    text = build_briefing(info(egress_allowlist=("pypi.org",), egress_tls=()))

    line = network_line(text)
    assert "egress_tls" in line
    assert "No host is refused for that reason" in line
    assert "its egress_tls hosts are refused" not in line
    assert "every outbound connection is refused" not in line
    assert "allowed only to these destinations" not in line
    assert "pypi.org" not in line


def test_block_network_still_wins_over_egress_tls() -> None:
    text = build_briefing(
        info(
            block_network=True,
            egress_allowlist=("a.test",),
            egress_tls=(EgressTlsRule("a.test"),),
        )
    )

    assert network_line(text).startswith("Network: blocked.")


def test_a_sandbox_without_egress_tls_keeps_the_allowlist_line() -> None:
    text = build_briefing(info(egress_allowlist=("pypi.org",), egress_tls=None))

    assert "allowed only to these destinations" in network_line(text)
    assert "pypi.org" in network_line(text)

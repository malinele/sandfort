"""deploy/host-setup.sh loads the guard and proxy chains in the same atomic restore (B56, r108).

Round 107 moved SANDFORT-EGRESS, SANDFORT-EGRESS-BUILD and SANDFORT-CONNCAP into one
iptables-restore --noflush ruleset per family. The host guard (SANDFORT-HOST-GUARD), the proxy
forward chain (SANDFORT-EGRESS-PROXY) and the proxy INPUT guard (SANDFORT-HOST-GUARD-PROXY) were
still flushed and refilled one rule at a time. They now travel in the same ruleset, so no live
chain is ever empty and the DNS sink exception arrives with its chain. The IPv6 proxy jump used to
be inserted again on every rerun because the old jumps were removed with iptables only. These
tests run the script for real against stubs, in the style of test_host_setup_atomic_r107.py.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from test_host_setup_atomic_r107 import (
    SCRIPT,
    Host,
    first_index,
    write_stub,
)

V4_CHAINS = {
    "SANDFORT-EGRESS",
    "SANDFORT-EGRESS-BUILD",
    "SANDFORT-CONNCAP",
    "SANDFORT-HOST-GUARD",
    "SANDFORT-EGRESS-PROXY",
    "SANDFORT-HOST-GUARD-PROXY",
    "SANDFORT-DOCKERD-OUT",
}
V6_CHAINS = {
    "SANDFORT-EGRESS",
    "SANDFORT-CONNCAP",
    "SANDFORT-EGRESS-PROXY",
    "SANDFORT-DOCKERD-OUT",
}
SINK = "172.19.0.1"
DOCKER0 = {"SF_DEFAULT_BRIDGE_IFACE": "docker0", "SF_BUILD_DNS": "10.1.2.3"}

# A stub that remembers the rules inserted and deleted, so a rerun sees the jumps of the first run.
STATEFUL_IPTABLES = """
state="{state}/$(basename "$0")"
touch "$state"
echo "$(basename "$0") $*" >> {log}
case "$1" in
    -n)
        [ "$3" = "DOCKER-USER" ] && exit 0
        [ "${{STUB_CHAINS_EXIST:-0}}" = "1" ] && exit 0
        exit 1 ;;
    -S) grep "^$2 " "$state" | sed 's/^/-A /' ; exit 0 ;;
    -I) chain="$2"; shift 3; {{ echo "$chain $*"; cat "$state"; }} > "$state.new"
        mv "$state.new" "$state"; exit 0 ;;
    -D) chain="$2"; shift 2; want="$chain $*"
        awk -v want="$want" '$0 == want && !done {{ done = 1; next }} {{ print }}' "$state" \\
            > "$state.new"
        mv "$state.new" "$state"; exit 0 ;;
esac
exit 0
"""


@pytest.fixture
def host(tmp_path: Path) -> Host:
    return Host(tmp_path)


@pytest.fixture
def stateful_host(tmp_path: Path) -> Host:
    stub_host = Host(tmp_path)
    state = tmp_path / "state"
    state.mkdir()
    for name in ("iptables", "ip6tables"):
        write_stub(stub_host.bin, name, STATEFUL_IPTABLES.format(state=state, log=stub_host.log))
    return stub_host


def declared(ruleset: str) -> set[str]:
    return {line[1:].split()[0] for line in ruleset.splitlines() if line.startswith(":")}


def jump_count(host: Host, tool: str, parent: str, chain: str) -> int:
    lines = (host.bin.parent / "state" / tool).read_text().splitlines()
    return len([ln for ln in lines if ln.startswith(f"{parent} ") and ln.endswith(f"-j {chain}")])


def test_one_restore_per_family_carries_every_owned_chain(host: Host) -> None:
    result = host.run(env=DOCKER0)

    assert result.returncode == 0, result.stderr
    [v4] = host.rulesets("iptables")
    [v6] = host.rulesets("ip6tables")
    assert declared(v4) == V4_CHAINS
    assert declared(v6) == V6_CHAINS
    assert len([c for c in host.calls() if "-restore" in c]) == 2


def test_guard_and_proxy_rules_arrive_inside_the_restore_input(host: Host) -> None:
    result = host.run(env={**DOCKER0, "SANDFORT_EGRESS_DNS_SINK_ADDRESS": SINK})

    assert result.returncode == 0, result.stderr
    [v4] = host.rulesets("iptables")
    lines = v4.splitlines()
    reject = "-j REJECT --reject-with icmp-admin-prohibited"
    keep = "-m conntrack --ctstate ESTABLISHED,RELATED -j RETURN"
    assert [ln for ln in lines if ln.startswith("-A SANDFORT-HOST-GUARD ")] == [
        f"-A SANDFORT-HOST-GUARD {keep}",
        f"-A SANDFORT-HOST-GUARD {reject}",
    ]
    proxy = "-p tcp -d 10.0.0.5 --dport 3128 -j RETURN"
    assert [ln for ln in lines if ln.startswith("-A SANDFORT-EGRESS-PROXY ")] == [
        f"-A SANDFORT-EGRESS-PROXY {keep}",
        f"-A SANDFORT-EGRESS-PROXY {proxy}",
        f"-A SANDFORT-EGRESS-PROXY {reject}",
    ]
    assert [ln for ln in lines if ln.startswith("-A SANDFORT-HOST-GUARD-PROXY ")] == [
        f"-A SANDFORT-HOST-GUARD-PROXY {keep}",
        f"-A SANDFORT-HOST-GUARD-PROXY {proxy}",
        f"-A SANDFORT-HOST-GUARD-PROXY -p udp -d {SINK} --dport 53 -j RETURN",
        f"-A SANDFORT-HOST-GUARD-PROXY -p tcp -d {SINK} --dport 53 -j RETURN",
        f"-A SANDFORT-HOST-GUARD-PROXY {reject}",
    ]
    [v6] = host.rulesets("ip6tables")
    assert [ln for ln in v6.splitlines() if ln.startswith("-A SANDFORT-EGRESS-PROXY ")] == [
        f"-A SANDFORT-EGRESS-PROXY {keep}",
        "-A SANDFORT-EGRESS-PROXY -j REJECT --reject-with icmp6-adm-prohibited",
    ]


def test_no_live_chain_is_flushed_or_filled_outside_the_restore(host: Host) -> None:
    result = host.run(env={**DOCKER0, "STUB_CHAINS_EXIST": "1"})

    assert result.returncode == 0, result.stderr
    direct = []
    for line in host.calls():
        parts = line.split()
        if len(parts) >= 3 and parts[1] in {"-F", "-N", "-X", "-A"} and parts[2] in V4_CHAINS:
            direct.append(line)
    assert direct == []


def test_the_restore_runs_before_every_jump(host: Host) -> None:
    result = host.run(env=DOCKER0)

    assert result.returncode == 0, result.stderr
    calls = host.calls()
    first_jump = min(
        first_index(calls, prefix)
        for prefix in ("iptables -I DOCKER-USER", "iptables -I INPUT", "ip6tables -I DOCKER-USER")
    )
    assert first_index(calls, "iptables-restore") < first_jump
    assert first_index(calls, "ip6tables-restore") < first_jump


def test_a_rerun_leaves_one_jump_per_interface_for_ipv4_and_ipv6(stateful_host: Host) -> None:
    first = stateful_host.run(env=DOCKER0)
    second = stateful_host.run(env=DOCKER0)

    assert first.returncode == 0, first.stderr
    assert second.returncode == 0, second.stderr
    expected = [
        ("iptables", "DOCKER-USER", "SANDFORT-EGRESS", 1),
        ("iptables", "DOCKER-USER", "SANDFORT-EGRESS-BUILD", 1),
        ("iptables", "DOCKER-USER", "SANDFORT-EGRESS-PROXY", 1),
        ("iptables", "INPUT", "SANDFORT-HOST-GUARD", 2),
        ("iptables", "INPUT", "SANDFORT-HOST-GUARD-PROXY", 1),
        ("ip6tables", "DOCKER-USER", "SANDFORT-EGRESS", 2),
        ("ip6tables", "DOCKER-USER", "SANDFORT-EGRESS-PROXY", 1),
    ]
    for tool, parent, chain, count in expected:
        assert jump_count(stateful_host, tool, parent, chain) == count, (tool, parent, chain)


def test_both_runs_send_the_same_restore_input(stateful_host: Host) -> None:
    stateful_host.run(env=DOCKER0)
    stateful_host.run(env=DOCKER0)

    for tool in ("iptables", "ip6tables"):
        first, second = stateful_host.rulesets(tool)
        assert first == second


def test_a_failed_restore_leaves_the_guard_chains_and_jumps_alone(host: Host) -> None:
    write_stub(
        host.bin,
        "iptables-restore",
        f'echo "iptables-restore $*" >> {host.log}\ncat >/dev/null\nexit 1\n',
    )

    result = host.run(env=DOCKER0)

    assert result.returncode != 0
    assert "iptables-restore failed" in result.stderr
    touched = [
        c
        for c in host.calls()
        if c.split()[1:2] in (["-I"], ["-A"], ["-F"], ["-N"]) and "PROBE" not in c
    ]
    assert touched == []


def test_dry_run_stays_readable(host: Host) -> None:
    base = {k: v for k, v in os.environ.items() if not k.startswith(("SF_", "SANDFORT_"))}
    base.update(
        PATH=f"{host.bin}:/usr/bin:/bin",
        SF_EGRESS_PROXY="10.0.0.5:3128",
        SF_DEFAULT_BRIDGE_IFACE="docker0",
        SF_BUILD_DNS="10.1.2.3",
        SF_ENV_FILE=str(host.bin.parent / "absent.env"),
        SANDFORT_EGRESS_DNS_SINK_ADDRESS=SINK,
    )

    result = subprocess.run(
        ["sh", str(SCRIPT), "--dry-run"],
        capture_output=True,
        text=True,
        env=base,
        timeout=30,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    plan = [line for line in result.stdout.splitlines() if line.startswith("+ ")]
    restores = [p for p in plan if "-restore --noflush" in p]
    assert len(restores) == 2
    [v4_line] = [p for p in restores if p.startswith("+ iptables-restore")]
    for chain in V4_CHAINS:
        assert chain in v4_line
    assert "+ iptables -A SANDFORT-HOST-GUARD -j REJECT --reject-with icmp-admin-prohibited" in plan
    sink_rule = f"+ iptables -A SANDFORT-HOST-GUARD-PROXY -p udp -d {SINK} --dport 53 -j RETURN"
    assert sink_rule in plan
    assert not [p for p in plan if p.split()[1:3] in (["iptables", "-N"], ["iptables", "-F"])]
    assert not [p for p in plan if p.split()[1:3] in (["ip6tables", "-N"], ["ip6tables", "-F"])]
    assert plan.index(sink_rule) < plan.index(v4_line)
    assert host.rulesets("iptables") == []

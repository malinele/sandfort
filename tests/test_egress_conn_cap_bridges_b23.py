"""deploy/egress-conn-cap.sh: opt-in caps for the build and allowlist bridges (B23, round 116).

Two environment knobs extend the host connection cap. SF_BUILD_CONN_LIMIT covers image builds on
the default bridge (docker0), SF_ALLOWLIST_CONN_LIMIT covers allowlist sandboxes on sf-br1. Both
default to off. With both unset the ruleset is the one the sf-br0 cap already wrote. Dry run only,
against stub system executables, as in tests/test_host_setup_conn_cap_r98.py.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

DEPLOY = Path(__file__).resolve().parent.parent / "deploy"
SCRIPT = DEPLOY / "host-setup.sh"
HELPER = DEPLOY / "egress-conn-cap.sh"

_IPTABLES_STUB = (
    'if [ "$1 $2 $3" = "-n -L DOCKER-USER" ]; then exit 0; fi\n'
    'if [ "$1" = "-n" ]; then exit 1; fi\n'
    "exit 0\n"
)
STUBS = {
    "uname": "echo Linux\n",
    "id": "echo 0\n",
    "docker": '[ "$1 $2" = "network inspect" ] && exit 1\nexit 0\n',
    "ip": "exit 0\n",
    "iptables": _IPTABLES_STUB,
    "ip6tables": _IPTABLES_STUB,
    "iptables-restore": "cat >/dev/null\n",
    "ip6tables-restore": "cat >/dev/null\n",
}

BUILD_VAR = "SF_BUILD_CONN_LIMIT"
ALLOW_VAR = "SF_ALLOWLIST_CONN_LIMIT"
EGRESS = "SANDFORT-EGRESS"
BUILD = "SANDFORT-EGRESS-BUILD"
PROXY = "SANDFORT-EGRESS-PROXY"
PROXY_HOST = "SANDFORT-HOST-GUARD-PROXY"
CAP_CHAIN = "SANDFORT-CONNCAP"

pytestmark = pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX sh")


def cap_rule(tool: str, chain: str, iface: str, limit: int, mask: int) -> str:
    return (
        f"{tool} -A {chain} -i {iface} -m conntrack --ctstate NEW -m connlimit "
        f"--connlimit-above {limit} --connlimit-mask {mask} --connlimit-saddr -j {CAP_CHAIN}"
    )


@pytest.fixture
def stub_bin(tmp_path: Path) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in STUBS.items():
        path = bin_dir / name
        path.write_text("#!/bin/sh\n" + body)
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return bin_dir


def run_script(
    stub_bin: Path, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    base = {
        k: v for k, v in os.environ.items() if not k.startswith(("SF_", "DRY_RUN", "SANDFORT_"))
    }
    base["PATH"] = f"{stub_bin}:/usr/bin:/bin"
    base["SF_EGRESS_PROXY"] = "10.0.0.5:3128"
    base["SF_DEFAULT_BRIDGE_IFACE"] = "docker0"
    base["SF_ENV_FILE"] = str(stub_bin.parent / "absent.env")
    base["SF_RESOLV_CONF"] = str(stub_bin.parent / "absent-resolv.conf")
    base.update(env or {})
    argv = ["sh", str(SCRIPT), "--dry-run"]
    return subprocess.run(argv, capture_output=True, text=True, env=base, timeout=30, check=False)


def rules(result: subprocess.CompletedProcess[str]) -> list[str]:
    return [line[2:] for line in result.stdout.splitlines() if line.startswith("+ ")]


def connlimit(result: subprocess.CompletedProcess[str]) -> list[str]:
    return [r for r in rules(result) if "connlimit" in r]


def chain_rules(result: subprocess.CompletedProcess[str], tool: str, chain: str) -> list[str]:
    return [r for r in rules(result) if r.startswith(f"{tool} -A {chain} ")]


def test_both_knobs_unset_give_exactly_the_sandbox_bridge_cap(stub_bin: Path) -> None:
    result = run_script(stub_bin)

    assert result.returncode == 0, result.stderr
    assert connlimit(result) == [
        cap_rule("iptables", EGRESS, "sf-br0", 512, 32),
        cap_rule("ip6tables", EGRESS, "sf-br0", 512, 128),
    ]
    assert "docker0" not in " ".join(connlimit(result))
    assert "sf-br1" not in " ".join(connlimit(result))


@pytest.mark.parametrize("zero", ["0", ""])
def test_zero_and_empty_equal_unset(stub_bin: Path, zero: str) -> None:
    unset = run_script(stub_bin)
    explicit = run_script(stub_bin, {BUILD_VAR: zero, ALLOW_VAR: zero})

    assert explicit.returncode == 0, explicit.stderr
    assert explicit.stdout == unset.stdout


def test_build_knob_adds_one_docker0_rule_per_family(stub_bin: Path) -> None:
    result = run_script(stub_bin, {BUILD_VAR: "64"})

    assert result.returncode == 0, result.stderr
    assert chain_rules(result, "iptables", BUILD)[-2] == cap_rule(
        "iptables", BUILD, "docker0", 64, 32
    )
    assert chain_rules(result, "iptables", BUILD)[-1].endswith("-j RETURN")
    v6 = chain_rules(result, "ip6tables", EGRESS)
    assert v6[-2] == cap_rule("ip6tables", EGRESS, "docker0", 64, 128)
    assert v6[-1].endswith("-j RETURN")
    docker0 = [r for r in connlimit(result) if "-i docker0" in r]
    assert len(docker0) == 2
    assert not [r for r in connlimit(result) if "-i sf-br1" in r]
    assert cap_rule("iptables", EGRESS, "sf-br0", 512, 32) in connlimit(result)


def test_allowlist_knob_adds_sf_br1_rules_on_every_path(stub_bin: Path) -> None:
    """IPv4 has two paths: INPUT for a proxy on the host, FORWARD for a proxy at another address."""
    result = run_script(stub_bin, {ALLOW_VAR: "32"})

    assert result.returncode == 0, result.stderr
    v4 = chain_rules(result, "iptables", PROXY_HOST)
    v4_forward = chain_rules(result, "iptables", PROXY)
    v6 = chain_rules(result, "ip6tables", PROXY)
    assert cap_rule("iptables", PROXY_HOST, "sf-br1", 32, 32) in v4
    assert cap_rule("iptables", PROXY, "sf-br1", 32, 32) in v4_forward
    assert cap_rule("ip6tables", PROXY, "sf-br1", 32, 128) in v6
    assert len([r for r in connlimit(result) if "-i sf-br1" in r]) == 3
    assert not [r for r in connlimit(result) if "-i docker0" in r]
    for chain_list in (v4, v4_forward, v6):
        assert chain_list[0].endswith("--ctstate ESTABLISHED,RELATED -j RETURN")
        cap_index = next(i for i, r in enumerate(chain_list) if "connlimit" in r)
        assert cap_index == 1
        assert chain_list[-1].endswith("-j REJECT --reject-with icmp-admin-prohibited") or (
            "icmp6-adm-prohibited" in chain_list[-1]
        )


def test_knobs_work_with_the_sandbox_bridge_cap_off(stub_bin: Path) -> None:
    result = run_script(stub_bin, {"SF_SANDBOX_CONN_LIMIT": "0", BUILD_VAR: "64", ALLOW_VAR: "32"})

    assert result.returncode == 0, result.stderr
    assert len(connlimit(result)) == 5
    assert not [r for r in connlimit(result) if "-i sf-br0" in r]
    assert chain_rules(result, "iptables", CAP_CHAIN)
    assert chain_rules(result, "ip6tables", CAP_CHAIN)


def test_build_knob_without_a_default_bridge_adds_nothing(stub_bin: Path) -> None:
    result = run_script(stub_bin, {BUILD_VAR: "64", "SF_DEFAULT_BRIDGE_IFACE": ""})

    assert result.returncode == 0, result.stderr
    assert [r for r in connlimit(result) if "-i docker0" in r] == []


@pytest.mark.parametrize("var", [BUILD_VAR, ALLOW_VAR])
@pytest.mark.parametrize("value", ["0x10", "-1", "100001", "abc", "1.5", "0512", " 5"])
def test_invalid_value_exits_before_any_rule(stub_bin: Path, var: str, value: str) -> None:
    result = run_script(stub_bin, {var: value})

    assert result.returncode != 0
    assert rules(result) == []
    assert var in result.stderr


@pytest.mark.parametrize("var", [BUILD_VAR, ALLOW_VAR])
def test_upper_bound_is_accepted(stub_bin: Path, var: str) -> None:
    result = run_script(stub_bin, {var: "100000"})

    assert result.returncode == 0, result.stderr
    assert [r for r in connlimit(result) if "--connlimit-above 100000 " in r]


def test_two_runs_leave_each_jump_and_cap_rule_once(stub_bin: Path) -> None:
    env = {BUILD_VAR: "64", ALLOW_VAR: "32"}

    first = run_script(stub_bin, env)
    second = run_script(stub_bin, env)

    assert first.returncode == 0, first.stderr
    assert second.stdout == first.stdout
    for result in (first, second):
        lines = rules(result)
        expected = [
            ("iptables", "sf-br0", EGRESS),
            ("ip6tables", "sf-br0", EGRESS),
            ("iptables", "docker0", BUILD),
            ("ip6tables", "docker0", EGRESS),
            ("iptables", "sf-br1", PROXY),
            ("ip6tables", "sf-br1", PROXY),
        ]
        for tool, iface, chain in expected:
            jumps = [r for r in lines if r == f"{tool} -I DOCKER-USER 1 -i {iface} -j {chain}"]
            assert len(jumps) == 1, (tool, iface, chain)
        assert len(connlimit(result)) == 7
        assert len(set(connlimit(result))) == 7


def test_helper_is_valid_sh_and_names_the_knobs() -> None:
    syntax = subprocess.run(["sh", "-n", str(HELPER)], capture_output=True, text=True, check=False)

    assert syntax.returncode == 0, syntax.stderr
    text = HELPER.read_text()
    assert BUILD_VAR in text
    assert ALLOW_VAR in text

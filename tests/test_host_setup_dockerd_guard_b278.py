"""deploy/host-setup.sh and deploy/dockerd-egress-guard.sh: the dockerd OUTPUT guard (B278-3).

dockerd and containerd pull images for the platform, so a registry answer (a redirect, a token
realm, a mirror) could make them open TCP connections to loopback, private, link-local or CGNAT
addresses on the host's side. The guard is one chain, SANDFORT-DOCKERD-OUT, jumped from OUTPUT
for the cgroups of docker.service and containerd.service, that resets those connections. Dry-run
only, against stub system executables, in the style of tests/test_host_setup_conn_cap_r98.py.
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
HELPER = DEPLOY / "dockerd-egress-guard.sh"
CHAIN = "SANDFORT-DOCKERD-OUT"
GUARD_VAR = "SF_DOCKERD_GUARD"
CGROUPS_VAR = "SF_DOCKERD_GUARD_CGROUPS"
ALLOW_VAR = "SF_DOCKERD_GUARD_ALLOW"
DEFAULT_CGROUPS = ("system.slice/docker.service", "system.slice/containerd.service")
MAX_HOST_SETUP_LINES = 745
REJECT_V4 = (
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
)
REJECT_V6 = ("::1/128", "fc00::/7", "fe80::/10", "::ffff:0:0/96")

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

# Rerun variant: "-S OUTPUT" lists one guard jump left by an earlier run.
_OLD_JUMP = f"-A OUTPUT -m cgroup --path {DEFAULT_CGROUPS[0]} -j {CHAIN}"
_IPTABLES_RERUN_STUB = (
    f'if [ "$1 $2" = "-S OUTPUT" ]; then echo "{_OLD_JUMP}"; exit 0; fi\n' + _IPTABLES_STUB
)
RERUN_STUBS = {**STUBS, "iptables": _IPTABLES_RERUN_STUB, "ip6tables": _IPTABLES_RERUN_STUB}

pytestmark = pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX sh")


def write_stubs(tmp_path: Path, stubs: dict[str, str]) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in stubs.items():
        path = bin_dir / name
        path.write_text("#!/bin/sh\n" + body)
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return bin_dir


@pytest.fixture
def stub_bin(tmp_path: Path) -> Path:
    return write_stubs(tmp_path, STUBS)


@pytest.fixture
def rerun_bin(tmp_path: Path) -> Path:
    return write_stubs(tmp_path, RERUN_STUBS)


def run_script(
    stub_bin: Path, env: dict[str, str] | None = None, script: Path = SCRIPT
) -> subprocess.CompletedProcess[str]:
    base = {
        k: v for k, v in os.environ.items() if not k.startswith(("SF_", "DRY_RUN", "SANDFORT_"))
    }
    base["PATH"] = f"{stub_bin}:/usr/bin:/bin"
    base["SF_EGRESS_PROXY"] = "10.0.0.5:3128"
    base["SF_DEFAULT_BRIDGE_IFACE"] = ""
    base["SF_ENV_FILE"] = str(stub_bin.parent / "absent.env")
    base.update(env or {})
    return subprocess.run(
        ["sh", str(script), "--dry-run"],
        capture_output=True,
        text=True,
        env=base,
        timeout=30,
        check=False,
    )


def rules(result: subprocess.CompletedProcess[str]) -> list[str]:
    return [line[2:] for line in result.stdout.splitlines() if line.startswith("+ ")]


def chain_rules(result: subprocess.CompletedProcess[str], tool: str) -> list[str]:
    prefix = f"{tool} -A {CHAIN} "
    return [r[len(prefix) :] for r in rules(result) if r.startswith(prefix)]


def expected_chain(
    rejects: tuple[str, ...], ifaces: tuple[str, ...], allow: tuple[str, ...]
) -> list[str]:
    head = [
        "-m conntrack --ctstate ESTABLISHED,RELATED -j RETURN",
        "! -p tcp -j RETURN",
        "-p tcp --dport 53 -j RETURN",
    ]
    outs = [f"-o {iface} -j RETURN" for iface in (*ifaces, "br-+")]
    allowed = [f"-d {cidr} -j RETURN" for cidr in allow]
    local = ["-p tcp -m addrtype --dst-type LOCAL -j REJECT --reject-with tcp-reset"]
    resets = [f"-p tcp -d {r} -j REJECT --reject-with tcp-reset" for r in rejects]
    return head + outs + allowed + local + resets


def test_scripts_are_valid_sh() -> None:
    for path in (SCRIPT, HELPER):
        syntax = subprocess.run(
            ["sh", "-n", str(path)], capture_output=True, text=True, check=False
        )
        assert syntax.returncode == 0, (path, syntax.stderr)


@pytest.mark.skipif(shutil.which("shellcheck") is None, reason="shellcheck not installed")
def test_scripts_pass_shellcheck() -> None:
    check = subprocess.run(
        ["shellcheck", "-s", "sh", "-x", str(SCRIPT), str(HELPER)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert check.returncode == 0, check.stdout


def test_host_setup_stays_within_its_allowlisted_size() -> None:
    assert len(SCRIPT.read_text().splitlines()) <= MAX_HOST_SETUP_LINES


@pytest.mark.parametrize("tool", ["iptables", "ip6tables"])
def test_default_run_declares_the_chain_in_the_restore(stub_bin: Path, tool: str) -> None:
    result = run_script(stub_bin)

    assert result.returncode == 0, result.stderr
    [restore] = [r for r in rules(result) if r.startswith(f"{tool}-restore --noflush")]
    assert CHAIN in restore


def test_default_v4_chain_holds_every_exemption_then_every_reject(stub_bin: Path) -> None:
    result = run_script(stub_bin)

    assert result.returncode == 0, result.stderr
    assert chain_rules(result, "iptables") == expected_chain(REJECT_V4, (), ())


def test_default_v6_chain_holds_every_exemption_then_every_reject(stub_bin: Path) -> None:
    result = run_script(stub_bin)

    assert result.returncode == 0, result.stderr
    assert chain_rules(result, "ip6tables") == expected_chain(REJECT_V6, (), ())


def test_default_bridge_is_exempted_when_set(stub_bin: Path) -> None:
    result = run_script(stub_bin, env={"SF_DEFAULT_BRIDGE_IFACE": "docker0"})

    assert result.returncode == 0, result.stderr
    assert chain_rules(result, "iptables") == expected_chain(REJECT_V4, ("docker0",), ())


@pytest.mark.parametrize("tool", ["iptables", "ip6tables"])
def test_one_output_jump_per_cgroup_after_the_restore(stub_bin: Path, tool: str) -> None:
    result = run_script(stub_bin)

    lines = rules(result)
    assert result.returncode == 0, result.stderr
    jumps = [r for r in lines if r.startswith(f"{tool} -I OUTPUT")]
    assert jumps == [
        f"{tool} -I OUTPUT 1 -m cgroup --path {path} -j {CHAIN}" for path in DEFAULT_CGROUPS
    ]
    restore = next(i for i, r in enumerate(lines) if r.startswith(f"{tool}-restore --noflush"))
    assert restore < lines.index(jumps[0])


def test_cgroups_come_from_the_environment(stub_bin: Path) -> None:
    result = run_script(stub_bin, env={CGROUPS_VAR: "system.slice/dockerd-custom.service"})

    assert result.returncode == 0, result.stderr
    jumps = [r for r in rules(result) if r.startswith("iptables -I OUTPUT")]
    assert jumps == [
        f"iptables -I OUTPUT 1 -m cgroup --path system.slice/dockerd-custom.service -j {CHAIN}"
    ]


def test_missing_cgroup_dir_only_warns_in_dry_run(stub_bin: Path) -> None:
    result = run_script(stub_bin, env={CGROUPS_VAR: "system.slice/no-such-unit.service"})

    assert result.returncode == 0, result.stderr
    warning = [line for line in result.stdout.splitlines() if "no-such-unit.service" in line]
    assert [line for line in warning if "warning" in line]
    assert "cgroup match probe skipped (dry run)" in result.stdout


def test_guard_off_writes_nothing_on_output(stub_bin: Path) -> None:
    result = run_script(stub_bin, env={GUARD_VAR: "0"})

    assert result.returncode == 0, result.stderr
    out = result.stdout + result.stderr
    assert not [line for line in out.splitlines() if CHAIN in line or "OUTPUT" in line]


@pytest.mark.parametrize(
    ("var", "value"),
    [
        (GUARD_VAR, "2"),
        (GUARD_VAR, "yes"),
        (ALLOW_VAR, "10.0.0.0/33"),
        (ALLOW_VAR, "abc"),
        (ALLOW_VAR, "10.0.0.0/8,,192.168.1.0/24"),
        (ALLOW_VAR, "300.1.1.1/32"),
        (ALLOW_VAR, ":"),
        (ALLOW_VAR, "1:2"),
        (ALLOW_VAR, "12345::/64"),
        (ALLOW_VAR, "1:2:3:4:5:6:7:8:9"),
        (ALLOW_VAR, "1::2::3"),
        (ALLOW_VAR, ":1::2"),
        (ALLOW_VAR, "1::2:"),
        (ALLOW_VAR, "1:2:3:4:5:6:7::8/64"),
        (CGROUPS_VAR, "/system.slice/docker.service"),
        (CGROUPS_VAR, "system.slice/../docker.service"),
    ],
)
def test_invalid_value_exits_before_any_rule(stub_bin: Path, var: str, value: str) -> None:
    result = run_script(stub_bin, env={var: value})

    assert result.returncode != 0
    assert var in result.stderr
    assert not [r for r in rules(result) if r.startswith(("iptables", "ip6tables"))]


def test_allow_cidrs_are_returns_before_the_rejects(stub_bin: Path) -> None:
    allow = "10.20.0.5/32, 192.168.7.0/24,fd12:3456::/48"

    result = run_script(stub_bin, env={ALLOW_VAR: allow})

    assert result.returncode == 0, result.stderr
    v4 = expected_chain(REJECT_V4, (), ("10.20.0.5/32", "192.168.7.0/24"))
    v6 = expected_chain(REJECT_V6, (), ("fd12:3456::/48",))
    assert chain_rules(result, "iptables") == v4
    assert chain_rules(result, "ip6tables") == v6


def test_summary_names_the_guard(stub_bin: Path) -> None:
    result = run_script(stub_bin)

    assert result.returncode == 0, result.stderr
    assert [line for line in result.stdout.splitlines() if "dockerd egress guard" in line]


def test_missing_helper_skips_the_guard(stub_bin: Path, tmp_path: Path) -> None:
    lone = tmp_path / "lone"
    lone.mkdir()
    shutil.copy(SCRIPT, lone / "host-setup.sh")

    result = run_script(stub_bin, script=lone / "host-setup.sh")

    assert result.returncode == 0, result.stderr
    assert "dockerd-egress-guard.sh not found next to host-setup.sh" in result.stdout
    assert "skipped" in result.stdout
    assert not [r for r in rules(result) if CHAIN in r]


@pytest.mark.parametrize(
    "cidr", ["::/0", "::1", "2001:db8::1/128", "1:2:3:4:5:6:7:8/64", "fe80::/10", "1::", "1::2:3"]
)
def test_valid_ipv6_allow_entries_become_returns(stub_bin: Path, cidr: str) -> None:
    result = run_script(stub_bin, env={ALLOW_VAR: cidr})

    assert result.returncode == 0, result.stderr
    assert f"-d {cidr} -j RETURN" in chain_rules(result, "ip6tables")


@pytest.mark.parametrize("tool", ["iptables", "ip6tables"])
def test_sandbox_bridges_get_no_exemption(stub_bin: Path, tool: str) -> None:
    result = run_script(stub_bin, env={"SF_DEFAULT_BRIDGE_IFACE": "docker0"})

    assert result.returncode == 0, result.stderr
    outs = [r for r in chain_rules(result, tool) if r.startswith("-o ")]
    assert outs == ["-o docker0 -j RETURN", "-o br-+ -j RETURN"]


@pytest.mark.parametrize("tool", ["iptables", "ip6tables"])
def test_host_local_addresses_are_reset_after_the_allow_list(stub_bin: Path, tool: str) -> None:
    result = run_script(stub_bin, env={ALLOW_VAR: "10.20.0.5/32,fd12::/16"})

    chain = chain_rules(result, tool)
    assert result.returncode == 0, result.stderr
    local = chain.index("-p tcp -m addrtype --dst-type LOCAL -j REJECT --reject-with tcp-reset")
    returns = [i for i, r in enumerate(chain) if r.endswith("-j RETURN")]
    resets = [i for i, r in enumerate(chain) if r.startswith("-p tcp -d ")]
    assert max(returns) < local < min(resets)


@pytest.mark.parametrize("tool", ["iptables", "ip6tables"])
def test_rerun_removes_the_old_jump_before_adding_new_ones(rerun_bin: Path, tool: str) -> None:
    result = run_script(rerun_bin)

    lines = rules(result)
    assert result.returncode == 0, result.stderr
    delete = f"{tool} -D OUTPUT -m cgroup --path {DEFAULT_CGROUPS[0]} -j {CHAIN}"
    inserts = [i for i, r in enumerate(lines) if r.startswith(f"{tool} -I OUTPUT")]
    assert lines.count(delete) == 1
    assert lines.index(delete) < min(inserts)


@pytest.mark.parametrize("tool", ["iptables", "ip6tables"])
def test_guard_off_removes_a_jump_left_by_an_earlier_run(rerun_bin: Path, tool: str) -> None:
    result = run_script(rerun_bin, env={GUARD_VAR: "0"})

    lines = rules(result)
    assert result.returncode == 0, result.stderr
    assert f"{tool} -D OUTPUT -m cgroup --path {DEFAULT_CGROUPS[0]} -j {CHAIN}" in lines
    assert not [r for r in lines if r.startswith(f"{tool} -I OUTPUT")]
    assert not [r for r in lines if f"-A {CHAIN}" in r]

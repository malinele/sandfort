"""deploy/host-setup.sh loads the egress chains in one atomic restore (B23 part 1, round 107).

A rerun used to flush SANDFORT-EGRESS and append its rules one by one, so for a moment the live
chain held no private-range rejects and no connection cap. The script now builds the egress
chains (SANDFORT-EGRESS, SANDFORT-EGRESS-BUILD and SANDFORT-CONNCAP, plus the IPv6 pair) as one
iptables-restore --noflush ruleset per family, which the kernel swaps in as a single transaction.
These tests run the script for real (not --dry-run) against stub executables that log every call
and record what iptables-restore reads on stdin, in the style of
tests/test_host_setup_conn_cap_r98.py.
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

LIVE_CHAINS = {
    "SANDFORT-EGRESS",
    "SANDFORT-EGRESS-BUILD",
    "SANDFORT-CONNCAP",
    "SANDFORT-HOST-GUARD",
    "SANDFORT-EGRESS-PROXY",
    "SANDFORT-HOST-GUARD-PROXY",
}
CALL_MARK = "### call"
CAP_RULE_V4 = (
    "-A SANDFORT-EGRESS -i sf-br0 -m conntrack --ctstate NEW -m connlimit "
    "--connlimit-above 512 --connlimit-mask 32 --connlimit-saddr -j SANDFORT-CONNCAP"
)
CAP_RULE_V6 = CAP_RULE_V4.replace("--connlimit-mask 32", "--connlimit-mask 128")

pytestmark = pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX sh")


def _iptables_stub(log: Path) -> str:
    return (
        f'echo "$(basename "$0") $*" >> {log}\n'
        'if [ "$1 $2 $3" = "-n -L DOCKER-USER" ]; then exit 0; fi\n'
        'if [ "$1" = "-n" ]; then [ "${STUB_CHAINS_EXIST:-0}" = "1" ] && exit 0; exit 1; fi\n'
        "exit 0\n"
    )


def _restore_stub(log: Path, store: Path, exit_code: int = 0) -> str:
    return (
        f'echo "$(basename "$0") $*" >> {log}\n'
        f'echo "{CALL_MARK} $*" >> {store}/$(basename "$0").in\n'
        f'cat >> {store}/$(basename "$0").in\n'
        f"exit {exit_code}\n"
    )


def write_stub(bin_dir: Path, name: str, body: str) -> None:
    path = bin_dir / name
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


class Host:
    """A stub PATH plus the log and stdin store the stubs write to."""

    def __init__(self, root: Path) -> None:
        self.bin = root / "bin"
        self.store = root / "store"
        self.log = root / "calls.log"
        self.bin.mkdir()
        self.store.mkdir()
        self.log.write_text("")
        write_stub(self.bin, "uname", "echo Linux\n")
        write_stub(self.bin, "id", "echo 0\n")
        write_stub(self.bin, "docker", '[ "$1 $2" = "network inspect" ] && exit 1\nexit 0\n')
        write_stub(self.bin, "ip", "exit 0\n")
        for name in ("iptables", "ip6tables"):
            write_stub(self.bin, name, _iptables_stub(self.log))
            write_stub(self.bin, f"{name}-restore", _restore_stub(self.log, self.store))

    def run(self, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        base = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("SF_", "DRY_RUN", "SANDFORT_", "STUB_"))
        }
        base["PATH"] = f"{self.bin}:/usr/bin:/bin"
        base["SF_EGRESS_PROXY"] = "10.0.0.5:3128"
        base["SF_DEFAULT_BRIDGE_IFACE"] = ""
        base["SF_ENV_FILE"] = str(self.bin.parent / "absent.env")
        base.update(env or {})
        return subprocess.run(
            ["sh", str(SCRIPT)], capture_output=True, text=True, env=base, timeout=30, check=False
        )

    def calls(self) -> list[str]:
        return self.log.read_text().splitlines()

    def rulesets(self, tool: str) -> list[str]:
        """The stdin of each <tool>-restore call, in order."""
        path = self.store / f"{tool}-restore.in"
        if not path.exists():
            return []
        parts = path.read_text().split(CALL_MARK)[1:]
        return [part.split("\n", 1)[1] for part in parts]


@pytest.fixture
def host(tmp_path: Path) -> Host:
    return Host(tmp_path)


def live_chain_commands(calls: list[str]) -> list[str]:
    """Direct iptables calls that create, flush, delete or append to an egress chain."""
    found = []
    for line in calls:
        parts = line.split()
        if len(parts) >= 3 and parts[1] in {"-F", "-N", "-X", "-A"} and parts[2] in LIVE_CHAINS:
            found.append(line)
    return found


def first_index(calls: list[str], prefix: str) -> int:
    return next(i for i, line in enumerate(calls) if line.startswith(prefix))


def test_each_family_loads_its_egress_rules_in_one_restore_call(host: Host) -> None:
    result = host.run()

    assert result.returncode == 0, result.stderr
    assert len(host.rulesets("iptables")) == 1
    assert len(host.rulesets("ip6tables")) == 1
    restores = [c for c in host.calls() if "-restore" in c]
    assert sorted(restores) == ["ip6tables-restore --noflush", "iptables-restore --noflush"]
    for tool in ("iptables", "ip6tables"):
        [ruleset] = host.rulesets(tool)
        lines = ruleset.splitlines()
        assert lines[0] == "*filter"
        assert lines[-1] == "COMMIT"


def test_rejects_and_cap_arrive_in_the_same_restore_input(host: Host) -> None:
    result = host.run()

    assert result.returncode == 0, result.stderr
    [v4] = host.rulesets("iptables")
    lines = v4.splitlines()
    assert ":SANDFORT-EGRESS - [0:0]" in lines
    assert ":SANDFORT-CONNCAP - [0:0]" in lines
    for rng in ("169.254.0.0/16", "100.64.0.0/10", "168.63.129.16/32", "10.0.0.0/8"):
        assert f"-A SANDFORT-EGRESS -d {rng} -j REJECT --reject-with icmp-admin-prohibited" in lines
    assert CAP_RULE_V4 in lines
    egress = [line for line in lines if line.startswith("-A SANDFORT-EGRESS ")]
    assert egress[-2:] == [CAP_RULE_V4, "-A SANDFORT-EGRESS -j RETURN"]
    assert "-A SANDFORT-CONNCAP -m limit --limit 1/min --limit-burst 5 -j LOG --log-prefix " in v4
    assert '--log-prefix "sandfort-conncap: " --log-level warning' in v4
    assert "-A SANDFORT-CONNCAP -p tcp -j REJECT --reject-with tcp-reset" in lines
    [v6] = host.rulesets("ip6tables")
    v6_lines = v6.splitlines()
    assert ":SANDFORT-EGRESS - [0:0]" in v6_lines
    assert ":SANDFORT-CONNCAP - [0:0]" in v6_lines
    for rng in ("fe80::/10", "fc00::/7"):
        want = f"-A SANDFORT-EGRESS -d {rng} -j REJECT --reject-with icmp6-adm-prohibited"
        assert want in v6_lines
    assert CAP_RULE_V6 in v6_lines
    assert "-A SANDFORT-CONNCAP -j REJECT --reject-with icmp6-adm-prohibited" in v6_lines


def test_no_live_egress_chain_is_flushed_or_appended_outside_the_restore(host: Host) -> None:
    result = host.run(env={"STUB_CHAINS_EXIST": "1"})

    assert result.returncode == 0, result.stderr
    assert live_chain_commands(host.calls()) == []


def test_restore_runs_before_any_jump_or_guard_chain_change(host: Host) -> None:
    result = host.run()

    assert result.returncode == 0, result.stderr
    calls = host.calls()
    jump = first_index(calls, "iptables -I DOCKER-USER")
    assert first_index(calls, "iptables-restore") < jump
    assert first_index(calls, "ip6tables-restore") < jump
    assert first_index(calls, "iptables-restore") < first_index(calls, "iptables -I INPUT")


def test_a_second_run_is_idempotent(host: Host) -> None:
    first = host.run(env={"STUB_CHAINS_EXIST": "1"})
    second = host.run(env={"STUB_CHAINS_EXIST": "1"})

    assert first.returncode == 0, first.stderr
    assert second.returncode == 0, second.stderr
    for tool in ("iptables", "ip6tables"):
        sets = host.rulesets(tool)
        assert len(sets) == 2
        assert sets[0] == sets[1]
    assert live_chain_commands(host.calls()) == []


def test_cap_off_keeps_every_reject_and_drops_only_the_cap(host: Host) -> None:
    result = host.run(env={"SF_SANDBOX_CONN_LIMIT": "0"})

    assert result.returncode == 0, result.stderr
    [v4] = host.rulesets("iptables")
    assert "connlimit" not in v4
    assert "SANDFORT-CONNCAP" not in v4
    assert "-A SANDFORT-EGRESS -d 10.0.0.0/8 -j REJECT" in v4
    assert "-A SANDFORT-EGRESS -j RETURN" in v4
    assert "connection cap: off" in result.stdout


def test_custom_limit_reaches_the_restore_input(host: Host) -> None:
    result = host.run(env={"SF_SANDBOX_CONN_LIMIT": "2048"})

    assert result.returncode == 0, result.stderr
    [v4] = host.rulesets("iptables")
    assert "--connlimit-above 2048 --connlimit-mask 32" in v4
    assert "--connlimit-above 512" not in v4


def test_docker0_build_chain_travels_in_the_same_restore(host: Host) -> None:
    result = host.run(env={"SF_DEFAULT_BRIDGE_IFACE": "docker0", "SF_BUILD_DNS": "10.1.2.3"})

    assert result.returncode == 0, result.stderr
    [v4] = host.rulesets("iptables")
    lines = v4.splitlines()
    assert ":SANDFORT-EGRESS-BUILD - [0:0]" in lines
    assert "-A SANDFORT-EGRESS-BUILD -p udp -d 10.1.2.3 --dport 53 -j RETURN" in lines
    assert "-A SANDFORT-EGRESS-BUILD -j RETURN" in lines
    build = [line for line in lines if line.startswith("-A SANDFORT-EGRESS-BUILD ")]
    assert not [line for line in build if "connlimit" in line]
    assert len(host.rulesets("iptables")) == 1


def test_a_failed_restore_stops_the_script_before_any_jump(host: Host) -> None:
    write_stub(host.bin, "iptables-restore", _restore_stub(host.log, host.store, exit_code=1))

    result = host.run()

    assert result.returncode != 0
    assert "iptables-restore" in result.stderr
    calls = host.calls()
    assert not [line for line in calls if line.startswith("iptables -I DOCKER-USER")]
    assert not [line for line in calls if line.startswith("ip6tables-restore")]


@pytest.mark.parametrize("missing", ["iptables-restore", "ip6tables-restore"])
def test_a_missing_restore_tool_is_refused_before_any_rule(host: Host, missing: str) -> None:
    (host.bin / missing).unlink()

    result = host.run()

    assert result.returncode != 0
    assert missing in result.stderr
    assert not [c for c in host.calls() if c.split()[1:2] in (["-A"], ["-N"], ["-F"], ["-I"])]


def test_dry_run_prints_one_restore_line_per_family(host: Host) -> None:
    base = {k: v for k, v in os.environ.items() if not k.startswith(("SF_", "SANDFORT_"))}
    base.update(
        PATH=f"{host.bin}:/usr/bin:/bin",
        SF_EGRESS_PROXY="10.0.0.5:3128",
        SF_DEFAULT_BRIDGE_IFACE="",
        SF_ENV_FILE=str(host.bin.parent / "absent.env"),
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
    assert len([p for p in plan if p.startswith("+ iptables-restore --noflush")]) == 1
    assert len([p for p in plan if p.startswith("+ ip6tables-restore --noflush")]) == 1
    assert not [
        p
        for p in plan
        if p.split()[1:3] in (["iptables", "-F"], ["iptables", "-N"])
        and p.split()[3] in LIVE_CHAINS
    ]
    assert not [c for c in host.calls() if "-restore" in c]
    assert host.rulesets("iptables") == []

"""deploy/kata-guest-limits.sh (B14 98c) after review: kernel spellings, TMPDIR and docs wording.

Uses the stubs and helpers of ``test_kata_guest_limits_b14``. Nothing here touches ``/etc``.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

import test_kata_guest_limits_b14 as base

SAMPLE, SCRIPT, TOKEN = base.SAMPLE, base.SCRIPT, base.TOKEN
kernel_params, run_script, write_stub = base.kernel_params, base.run_script, base.write_stub
stub_bin, config = base.stub_bin, base.config  # fixtures, found by name

pytestmark = pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX sh")


SPELLINGS = [
    (f"{TOKEN}=4096 console=hvc0 sysctl/kernel/threads-max=999999", f"{TOKEN}=4096 console=hvc0"),
    (f"{TOKEN}=4096 console=hvc0 sysctl.kernel/threads-max=999999", f"{TOKEN}=4096 console=hvc0"),
    (f"{TOKEN}=8000 console=hvc0 sysctl/kernel/threads-max=999999", f"{TOKEN}=4096 console=hvc0"),
    (f"sysctl/kernel/threads-max=1 console=hvc0 {TOKEN}=2", f"{TOKEN}=4096 console=hvc0"),
    ("sysctl/kernel/threads-max=999999 console=hvc0", f"{TOKEN}=4096 console=hvc0"),
    (
        f"sysctl.vm.swappiness=1 sysctlx.kernel.threads-max=7 {TOKEN}-more=3 {TOKEN}=1",
        f"sysctl.vm.swappiness=1 sysctlx.kernel.threads-max=7 {TOKEN}-more=3 {TOKEN}=4096",
    ),
]


@pytest.mark.parametrize(("before", "after"), SPELLINGS)
def test_every_spelling_the_guest_kernel_accepts_collapses_to_the_one_entry(
    stub_bin: Path, config: Path, before: str, after: str
) -> None:
    config.write_text(SAMPLE.replace("agent.log=debug console=hvc0", before))

    dry = run_script(stub_bin, "--config", str(config))
    result = run_script(stub_bin, "--config", str(config), "--apply")

    assert dry.returncode == 0, dry.stderr
    assert "already set" not in dry.stdout
    assert result.returncode == 0, result.stderr
    assert "already set" not in result.stdout
    assert kernel_params(config) == f'kernel_params = "{after}"'
    assert run_script(stub_bin, "--config", str(config)).stdout.count("already set") == 1


def test_a_mixed_spelling_after_the_right_entry_is_not_reported_as_already_set(
    stub_bin: Path, config: Path
) -> None:
    config.write_text(
        SAMPLE.replace("agent.log=debug", f"{TOKEN}=4096 sysctl/kernel/threads-max=9")
    )
    before = config.read_bytes()

    result = run_script(stub_bin, "--config", str(config))

    assert result.returncode == 0
    assert config.read_bytes() == before
    assert "already set" not in result.stdout
    assert (
        f'-kernel_params = "{TOKEN}=4096 sysctl/kernel/threads-max=9 console=hvc0"' in result.stdout
    )


@pytest.fixture
def mktemp_log(stub_bin: Path, tmp_path: Path) -> Path:
    """A ``mktemp`` stub that logs its arguments and then runs the real one."""
    real = shutil.which("mktemp")
    assert real is not None
    log = tmp_path / "mktemp.log"
    write_stub(stub_bin, "mktemp", f'echo "$*" >> "{log}"\nexec {real} "$@"\n')
    return log


def test_apply_builds_the_new_file_next_to_the_config_and_ignores_tmpdir(
    stub_bin: Path, config: Path, tmp_path: Path, mktemp_log: Path
) -> None:
    hostile = tmp_path / "shared-tmp"
    hostile.mkdir()

    result = run_script(
        stub_bin, "--config", str(config), "--apply", extra_env={"TMPDIR": str(hostile)}
    )

    assert result.returncode == 0, result.stderr
    calls = mktemp_log.read_text().splitlines()
    assert calls, "mktemp was never called"
    assert all(str(config.parent) in call and str(hostile) not in call for call in calls), calls
    assert not any(hostile.iterdir())
    assert sorted(p.name for p in config.parent.iterdir() if p.name.startswith(".")) == []
    assert TOKEN in kernel_params(config)


def test_the_docs_and_the_script_say_what_a_symlinked_config_costs() -> None:
    docs = " ".join((SCRIPT.parent.parent / "docs" / "isolation-tiers.md").read_text().split())
    changelog = " ".join((SCRIPT.parent.parent / "CHANGELOG.md").read_text().split())

    for text in (docs, changelog):
        assert "`node-setup.sh` keeps that regular file across Kata upgrades" in text
    assert "A pass covers 2 GiB only" in docs
    assert "test_docker_kata_threads_max_b14.py" in docs
    assert "test_docker_kata_threads_max_b14.py" in changelog
    assert "test_docker_kata_threads_max_b14.py" in SCRIPT.read_text()

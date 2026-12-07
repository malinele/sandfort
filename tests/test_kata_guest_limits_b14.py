"""deploy/kata-guest-limits.sh (B14 98c, round 116) on temporary copies of a sample config.

Stub executables stand in for ``id`` and the restart tools. Nothing here touches ``/etc`` or a
real Kata install, and the script is never run against the beta VM.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "deploy" / "kata-guest-limits.sh"
TOKEN = "sysctl.kernel.threads-max"
SAMPLE = (
    "# Kata runtime-rs sample\n"
    "[hypervisor.qemu]\n"
    'path = "/opt/kata/bin/qemu-system-x86_64"\n'
    '# kernel_params = "commented out, never touched"\n'
    'kernel_params = "agent.log=debug console=hvc0"\n'
    "default_vcpus = 1\n"
    "\n"
    "[agent.kata]\n"
    "enable_debug = false\n"
)

pytestmark = pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX sh")


def write_stub(bin_dir: Path, name: str, body: str) -> None:
    path = bin_dir / name
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


@pytest.fixture
def stub_bin(tmp_path: Path) -> Path:
    """Stubs: ``id -u`` answers 1000 (not root), and the restart tools only log a call."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "calls.log"
    write_stub(bin_dir, "id", "echo 1000\n")
    for name in ("systemctl", "docker", "sandfort", "service"):
        write_stub(bin_dir, name, f'echo "{name} $*" >> "{log}"\n')
    return bin_dir


@pytest.fixture
def config(tmp_path: Path) -> Path:
    path = tmp_path / "configuration.toml"
    path.write_text(SAMPLE)
    return path


def run_script(
    stub_bin: Path, *args: str, extra_env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("KATA_", "SANDFORT_"))}
    env["PATH"] = f"{stub_bin}:/usr/bin:/bin"
    env.update(extra_env or {})
    return subprocess.run(
        ["sh", str(SCRIPT), *args], capture_output=True, text=True, env=env, timeout=30, check=False
    )


def kernel_params(path: Path) -> str:
    lines = [ln for ln in path.read_text().splitlines() if ln.startswith("kernel_params")]
    assert len(lines) == 1, lines
    return lines[0]


def test_the_script_exists_and_is_valid_sh() -> None:
    assert SCRIPT.is_file()
    syntax = subprocess.run(["sh", "-n", str(SCRIPT)], capture_output=True, text=True, check=False)
    assert syntax.returncode == 0, syntax.stderr


def test_the_script_stays_under_400_lines_and_the_docs_name_it_as_not_applied() -> None:
    docs = (SCRIPT.parent.parent / "docs" / "isolation-tiers.md").read_text()
    flat = " ".join(docs.split())

    assert len(SCRIPT.read_text().splitlines()) < 400
    assert "`deploy/kata-guest-limits.sh`" in flat
    assert "It is not applied on the hosted beta, and today there is no guest cap" in flat
    assert "`microvm` stays without a guest process cap for now." in flat


def test_a_dry_run_leaves_the_file_byte_identical_and_prints_the_new_kernel_params(
    stub_bin: Path, config: Path
) -> None:
    before = config.read_bytes()

    result = run_script(stub_bin, "--config", str(config))

    assert result.returncode == 0, result.stderr
    assert config.read_bytes() == before
    assert f'+kernel_params = "agent.log=debug console=hvc0 {TOKEN}=4096"' in result.stdout
    assert not list(config.parent.glob("configuration.toml.bak*"))
    assert "dry run" in result.stdout


def test_apply_sets_the_value_once_and_a_second_apply_changes_nothing(
    stub_bin: Path, config: Path
) -> None:
    first = run_script(stub_bin, "--config", str(config), "--apply")
    after_first = config.read_bytes()
    second = run_script(stub_bin, "--config", str(config), "--apply")

    assert first.returncode == 0, first.stderr
    assert kernel_params(config) == f'kernel_params = "agent.log=debug console=hvc0 {TOKEN}=4096"'
    assert config.read_text().count(TOKEN) == 1
    assert second.returncode == 0, second.stderr
    assert config.read_bytes() == after_first
    assert "already" in second.stdout
    assert len(list(config.parent.glob("configuration.toml.bak*"))) == 1


def test_an_entry_that_is_already_right_keeps_odd_spacing_byte_for_byte(
    stub_bin: Path, config: Path
) -> None:
    odd = SAMPLE.replace("agent.log=debug console=hvc0", f"a   {TOKEN}=4096    b")
    config.write_text(odd)

    run_script(stub_bin, "--config", str(config), "--apply")

    assert config.read_text() == odd


def test_an_existing_different_value_is_replaced_in_place_and_other_entries_are_kept(
    stub_bin: Path, config: Path
) -> None:
    config.write_text(
        SAMPLE.replace(
            "agent.log=debug console=hvc0", f"quiet {TOKEN}=100 agent.log=debug console=hvc0"
        )
    )

    result = run_script(stub_bin, "--config", str(config), "--apply", "--threads-max", "8192")

    assert result.returncode == 0, result.stderr
    assert kernel_params(config) == (
        f'kernel_params = "quiet {TOKEN}=8192 agent.log=debug console=hvc0"'
    )
    assert config.read_text().count(TOKEN) == 1


def test_duplicate_entries_collapse_to_one(stub_bin: Path, config: Path) -> None:
    config.write_text(SAMPLE.replace("console=hvc0", f"{TOKEN}=1 console=hvc0 {TOKEN}=2"))

    result = run_script(stub_bin, "--config", str(config), "--apply")

    assert result.returncode == 0, result.stderr
    assert config.read_text().count(TOKEN) == 1
    assert kernel_params(config) == (f'kernel_params = "agent.log=debug {TOKEN}=4096 console=hvc0"')


def test_the_bak_copy_equals_the_original(stub_bin: Path, config: Path) -> None:
    original = config.read_bytes()

    result = run_script(stub_bin, "--config", str(config), "--apply")

    assert result.returncode == 0, result.stderr
    bak = config.parent / "configuration.toml.bak"
    assert bak.read_bytes() == original
    old, new = original.decode().splitlines(), config.read_text().splitlines()
    assert [i for i, (x, y) in enumerate(zip(old, new, strict=True)) if x != y] == [4]
    assert sorted(p.name for p in config.parent.iterdir() if p.name.startswith(".")) == []


def test_an_existing_bak_is_never_overwritten(stub_bin: Path, config: Path) -> None:
    bak = config.parent / "configuration.toml.bak"
    bak.write_text("the first original\n")

    result = run_script(stub_bin, "--config", str(config), "--apply")

    assert result.returncode == 0, result.stderr
    assert bak.read_text() == "the first original\n"
    assert (config.parent / "configuration.toml.bak.1").read_text() == SAMPLE


def test_a_trailing_comment_and_the_mode_of_the_file_survive(stub_bin: Path, config: Path) -> None:
    config.write_text(SAMPLE.replace('console=hvc0"', 'console=hvc0" # keep me'))
    config.chmod(0o640)

    result = run_script(stub_bin, "--config", str(config), "--apply")

    assert result.returncode == 0, result.stderr
    assert kernel_params(config).endswith(f'{TOKEN}=4096" # keep me')
    assert stat.S_IMODE(config.stat().st_mode) == 0o640


def test_an_empty_kernel_params_gets_just_the_entry(stub_bin: Path, config: Path) -> None:
    config.write_text(SAMPLE.replace('"agent.log=debug console=hvc0"', '""'))

    run_script(stub_bin, "--config", str(config), "--apply")

    assert kernel_params(config) == f'kernel_params = "{TOKEN}=4096"'


@pytest.mark.parametrize("value", ["512", "4096", "4194304"])
def test_the_edges_of_the_range_are_accepted(stub_bin: Path, config: Path, value: str) -> None:
    result = run_script(stub_bin, "--config", str(config), "--apply", "--threads-max", value)

    assert result.returncode == 0, result.stderr
    assert f"{TOKEN}={value}" in kernel_params(config)


@pytest.mark.parametrize(
    "value", ["100", "511", "4194305", "x", "", "-5", "4096.5", "0x1000", "04096", "99999999999999"]
)
def test_a_bad_threads_max_exits_non_zero_with_the_file_unchanged(
    stub_bin: Path, config: Path, value: str
) -> None:
    before = config.read_bytes()

    result = run_script(stub_bin, "--config", str(config), "--apply", "--threads-max", value)

    assert result.returncode != 0
    assert config.read_bytes() == before
    assert not list(config.parent.glob("configuration.toml.bak*"))
    assert "512" in result.stderr


@pytest.mark.parametrize("args", [["--threads-max"], ["--config"], ["--frobnicate"]])
def test_a_missing_value_or_unknown_option_is_a_usage_error(
    stub_bin: Path, args: list[str]
) -> None:
    result = run_script(stub_bin, *args)

    assert result.returncode == 2
    assert "usage" in result.stderr.lower()


def test_apply_on_a_path_under_etc_without_root_exits_1(stub_bin: Path) -> None:
    result = run_script(stub_bin, "--config", "/etc/kata-containers/configuration.toml", "--apply")

    assert result.returncode == 1
    assert "root" in result.stderr


def test_a_dry_run_under_etc_does_not_need_root(stub_bin: Path) -> None:
    result = run_script(stub_bin, "--config", "/etc/kata-containers/does-not-exist.toml")

    assert result.returncode == 1
    assert "root" not in result.stderr


def test_a_missing_config_file_exits_1(stub_bin: Path, tmp_path: Path) -> None:
    result = run_script(stub_bin, "--config", str(tmp_path / "absent.toml"), "--apply")

    assert result.returncode == 1
    assert "absent.toml" in result.stderr


@pytest.mark.parametrize(
    "text",
    [
        '[hypervisor.qemu]\n# kernel_params = "only commented"\n',
        'kernel_params = "a"\nkernel_params = "b"\n',
        "kernel_params = 'single quoted'\n",
        'kernel_params = "has \\" escaped quote"\n',
    ],
    ids=["no-active-line", "two-active-lines", "literal-string", "escaped-quote"],
)
def test_a_file_the_script_cannot_edit_safely_exits_1_unchanged(
    stub_bin: Path, config: Path, text: str
) -> None:
    config.write_text(text)

    result = run_script(stub_bin, "--config", str(config), "--apply")

    assert result.returncode == 1
    assert config.read_text() == text
    assert not list(config.parent.glob("configuration.toml.bak*"))


def test_a_symlinked_config_becomes_a_regular_file_and_the_target_is_untouched(
    stub_bin: Path, tmp_path: Path
) -> None:
    target = tmp_path / "packaged.toml"
    target.write_text(SAMPLE)
    link = tmp_path / "configuration.toml"
    link.symlink_to(target)

    result = run_script(stub_bin, "--config", str(link), "--apply")

    assert result.returncode == 0, result.stderr
    assert target.read_text() == SAMPLE
    assert not link.is_symlink()
    assert TOKEN in kernel_params(link)
    bak = tmp_path / "configuration.toml.bak"
    assert bak.is_symlink()
    assert bak.read_text() == SAMPLE
    assert "node-setup.sh keeps a regular file" in result.stdout
    assert f"restore the link with: mv {bak} {link}" in result.stdout


def test_it_restarts_nothing_and_prints_what_to_do_next(stub_bin: Path, config: Path) -> None:
    result = run_script(stub_bin, "--config", str(config), "--apply")

    assert result.returncode == 0, result.stderr
    assert not (config.parent / "calls.log").exists()
    assert "restart" in result.stdout.lower()
    assert "sandfort sandbox stop" in result.stdout
    assert "sudo systemctl restart docker" in result.stdout

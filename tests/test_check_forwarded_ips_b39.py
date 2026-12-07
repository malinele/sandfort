"""deploy/check-forwarded-ips.sh: warn about a wildcard forwarded-ips setting (B39, round 116).

The script reads one variable from an env file and prints it. A wildcard prints a warning and
still exits 0, because a refusal would block the redeploy that sets the right value. Only
--strict exits 2. deploy/redeploy-beta.sh calls it in the api step.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
CHECK = ROOT / "deploy" / "check-forwarded-ips.sh"
REDEPLOY = ROOT / "deploy" / "redeploy-beta.sh"
VAR = "SANDFORT_FORWARDED_ALLOW_IPS"
WARNING = (
    f"WARNING: {VAR} is *; set it to 10.0.2.2 "
    "(see docs/operations.md, Behind a TLS-terminating proxy)"
)

needs_sh = pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX sh")


def run_check(tmp_path: Path, content: str | None, *flags: str) -> subprocess.CompletedProcess[str]:
    env_file = tmp_path / "sandfort.env"
    if content is not None:
        env_file.write_text(content)
    return subprocess.run(
        ["sh", str(CHECK), *flags, str(env_file)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def test_script_exists_and_is_valid_sh() -> None:
    assert CHECK.is_file()
    syntax = subprocess.run(["sh", "-n", str(CHECK)], capture_output=True, text=True, check=False)
    assert syntax.returncode == 0, syntax.stderr


@needs_sh
@pytest.mark.parametrize("line", [f"{VAR}=*", f'{VAR}="*"', f"{VAR}='*'", f"{VAR}=* # edge"])
def test_wildcard_warns_and_exits_zero(tmp_path: Path, line: str) -> None:
    result = run_check(tmp_path, f"OTHER=1\n{line}\n")

    assert result.returncode == 0, result.stderr
    assert WARNING in result.stdout


@needs_sh
def test_star_inside_a_list_is_not_a_wildcard_but_is_reported(tmp_path: Path) -> None:
    """uvicorn 0.54 trusts every peer only when the whole value is exactly *. In a list it is a
    literal that never matches, so the value trusts only the other items."""
    for flags in ((), ("--strict",)):
        result = run_check(tmp_path, f"{VAR}=10.0.2.2, *\n", *flags)

        assert result.returncode == 0, result.stderr
        assert WARNING not in result.stdout
        assert f"WARNING: {VAR} has a * inside a list" in result.stdout
        assert "does not trust every peer" in result.stdout


@needs_sh
@pytest.mark.parametrize("cidr", ["0.0.0.0/0", "::/0", "10.0.2.2,0.0.0.0/0", "10.0.2.2, ::/0"])
def test_a_zero_prefix_range_trusts_every_peer(tmp_path: Path, cidr: str) -> None:
    result = run_check(tmp_path, f"{VAR}={cidr}\n")

    assert result.returncode == 0, result.stderr
    assert f"WARNING: {VAR} trusts every peer (" in result.stdout
    assert "set it to 10.0.2.2" in result.stdout
    strict = run_check(tmp_path, f"{VAR}={cidr}\n", "--strict")
    assert strict.returncode == 2


@needs_sh
def test_narrow_ranges_are_not_warned_about(tmp_path: Path) -> None:
    result = run_check(tmp_path, f"{VAR}=10.0.0.0/8,172.16.0.0/12,fd00::/8\n", "--strict")

    assert result.returncode == 0, result.stderr
    assert "WARNING" not in result.stdout


@needs_sh
def test_strict_exits_two_on_a_wildcard(tmp_path: Path) -> None:
    result = run_check(tmp_path, f"{VAR}=*\n", "--strict")

    assert result.returncode == 2
    assert WARNING in result.stdout


@needs_sh
def test_a_named_address_prints_the_value_and_exits_zero(tmp_path: Path) -> None:
    for flags in ((), ("--strict",)):
        result = run_check(tmp_path, f"{VAR}=10.0.2.2\n", *flags)

        assert result.returncode == 0, result.stderr
        assert "10.0.2.2" in result.stdout
        assert "WARNING" not in result.stdout


@needs_sh
def test_the_last_assignment_wins(tmp_path: Path) -> None:
    result = run_check(tmp_path, f"{VAR}=*\n{VAR}=10.0.2.2\n")

    assert result.returncode == 0, result.stderr
    assert "WARNING" not in result.stdout


@needs_sh
def test_a_missing_variable_prints_not_set(tmp_path: Path) -> None:
    result = run_check(tmp_path, "OTHER=1\n", "--strict")

    assert result.returncode == 0, result.stderr
    assert "not set" in result.stdout
    assert "WARNING" not in result.stdout


@needs_sh
def test_a_commented_out_variable_counts_as_not_set(tmp_path: Path) -> None:
    result = run_check(tmp_path, f"# {VAR}=*\n")

    assert result.returncode == 0, result.stderr
    assert "not set" in result.stdout


@needs_sh
def test_an_unreadable_env_file_is_an_error(tmp_path: Path) -> None:
    result = run_check(tmp_path, None)

    assert result.returncode == 1
    assert "sandfort.env" in result.stderr


@needs_sh
def test_unknown_flag_is_an_error(tmp_path: Path) -> None:
    result = run_check(tmp_path, f"{VAR}=*\n", "--bogus")

    assert result.returncode == 1


@pytest.mark.skipif(not REDEPLOY.is_file(), reason="private ops script not present in public tree")
def test_redeploy_calls_the_check_in_the_api_step() -> None:
    text = REDEPLOY.read_text()
    start = text.index("deploy_api() {")
    api_step = text[start : text.index("\n}\n", start)]
    dry_run_end = api_step.index("\n    return\n  fi\n") + len("\n    return\n  fi\n")
    dry_run_block, real_block = api_step[:dry_run_end], api_step[dry_run_end:]

    assert "--strict" not in api_step
    # The dry run only logs the call. The real call must follow it and must not abort the deploy.
    assert not [ln for ln in dry_run_block.splitlines() if ln.lstrip().startswith("vm ")]
    real_calls = [
        ln for ln in real_block.splitlines() if "check-forwarded-ips.sh" in ln
    ]
    assert len(real_calls) == 1
    assert real_calls[0].lstrip().startswith("vm ")
    assert "sh check-forwarded-ips.sh sandfort.env" in real_calls[0]
    assert "|| log" in real_calls[0]

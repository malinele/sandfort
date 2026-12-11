"""B213: every test that sources the deploy script runs with a stub kubectl and an empty kubeconfig.

The helper lives in ``tests/redeploy_sandbox_support.py``. These tests pin what it promises and
scan the test files that source the maintainer deploy script for a call that leaves it out.
"""

from __future__ import annotations

import ast
import shutil
import subprocess
from pathlib import Path

import pytest

from redeploy_sandbox_support import KUBECTL_MARKER, STUB_EXIT, sandboxed_env

ROOT = Path(__file__).resolve().parent.parent
REDEPLOY = ROOT / "deploy" / "redeploy-beta.sh"
TESTS = Path(__file__).resolve().parent
SOURCING_TESTS = (
    "test_redeploy_egress_r63o.py",
    "test_redeploy_status_retry_b22.py",
    "test_release_polish_r59.py",
)

needs_bash = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
needs_private_ops = pytest.mark.skipif(
    not REDEPLOY.is_file(), reason="private ops script not present in public tree"
)


@needs_bash
def test_the_stub_kubectl_is_first_on_path_and_leaves_a_marker(tmp_path: Path) -> None:
    result = subprocess.run(
        ["bash", "-c", "kubectl get pods"],
        capture_output=True,
        text=True,
        check=False,
        env=sandboxed_env(tmp_path),
    )
    assert result.returncode == STUB_EXIT == 97
    assert (tmp_path / KUBECTL_MARKER).read_text(encoding="utf-8").strip() == "get pods"


@needs_bash
def test_kubeconfig_names_an_empty_file(tmp_path: Path) -> None:
    env = sandboxed_env(tmp_path)
    assert Path(env["KUBECONFIG"]) == tmp_path / "empty-kubeconfig"
    assert Path(env["KUBECONFIG"]).read_text(encoding="utf-8") == ""


@needs_private_ops
@needs_bash
def test_sourcing_the_script_keeps_the_empty_kubeconfig(tmp_path: Path) -> None:
    env = sandboxed_env(tmp_path)
    result = subprocess.run(
        ["bash", "-c", 'source "$1"; printf "%s" "$KUBECONFIG"', "_", str(REDEPLOY)],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == env["KUBECONFIG"]
    assert Path(result.stdout).read_text(encoding="utf-8") == ""


def _sourcing_runs_without_env(path: Path) -> list[int]:
    """Lines of subprocess.run calls that source or run the deploy script, with no ``env=``.

    A call counts when its function sources a script (``source `` in the function text) or when
    the call itself names ``REDEPLOY`` (a ``--help`` or ``--print-host-setup-command`` run goes
    through ``main()`` with the developer's own kubeconfig).
    """
    text = path.read_text(encoding="utf-8")
    bad: list[int] = []
    for function in ast.walk(ast.parse(text)):
        if not isinstance(function, ast.FunctionDef):
            continue
        sources = "source " in (ast.get_source_segment(text, function) or "")
        for node in ast.walk(function):
            if not isinstance(node, ast.Call) or ast.unparse(node.func) != "subprocess.run":
                continue
            relevant = sources or "REDEPLOY" in ast.unparse(node)
            if relevant and all(keyword.arg != "env" for keyword in node.keywords):
                bad.append(node.lineno)
    return sorted(bad)


@pytest.mark.parametrize("name", SOURCING_TESTS)
def test_a_test_that_sources_the_script_imports_the_sandboxed_env(name: str) -> None:
    text = (TESTS / name).read_text(encoding="utf-8")
    assert "from redeploy_sandbox_support import" in text
    assert "sandboxed_env" in text.split("from redeploy_sandbox_support import", 1)[1]


@pytest.mark.parametrize("name", SOURCING_TESTS)
def test_no_subprocess_run_sources_the_script_without_env(name: str) -> None:
    assert _sourcing_runs_without_env(TESTS / name) == []


def test_the_scan_sees_a_call_that_leaves_the_env_out(tmp_path: Path) -> None:
    sample = tmp_path / "sample.py"
    sample.write_text(
        "import subprocess\n"
        "def bare():\n"
        "    subprocess.run(['bash', '-c', 'source x'])\n"
        "def sandboxed():\n"
        "    subprocess.run(['bash', '-c', 'source x'], env={})\n"
        "def other():\n"
        "    subprocess.run(['git', 'status'])\n"
        "def as_program():\n"
        "    subprocess.run(['bash', str(REDEPLOY), '--help'])\n"
        "def as_program_sandboxed():\n"
        "    subprocess.run(['bash', str(REDEPLOY), '--help'], env={})\n",
        encoding="utf-8",
    )
    assert _sourcing_runs_without_env(sample) == [3, 9]

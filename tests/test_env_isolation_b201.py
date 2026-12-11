"""B201: a chain or signing key exported in the developer shell must not reach the tests.

``tests/conftest.py`` clears the three audit variables around every test, so a suite run with
``SANDFORT_AUDIT_CHAIN_KEY`` exported behaves like one run without it. A test that wants a key
sets it itself with ``monkeypatch.setenv``.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
AUDIT_VARIABLES = (
    "SANDFORT_AUDIT_CHAIN_KEY",
    "SANDFORT_AUDIT_SIGNING_KEY",
    "SANDFORT_UNKEYED_AUDIT_CHAIN_ACKNOWLEDGED",
)
CHAIN_KEY_LENGTH = 40  # the value is built at run time, no key-shaped literal sits in this file
SUBPROCESS_TIMEOUT_S = 240


def test_the_audit_variables_are_absent_inside_a_test() -> None:
    assert [name for name in AUDIT_VARIABLES if name in os.environ] == []


def test_a_test_can_still_set_a_variable_for_itself(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(AUDIT_VARIABLES[0], "a" * CHAIN_KEY_LENGTH)
    assert os.environ[AUDIT_VARIABLES[0]] == "a" * CHAIN_KEY_LENGTH


def test_a_chain_test_passes_with_a_key_exported_in_the_shell() -> None:
    env = {**os.environ, AUDIT_VARIABLES[0]: "k" * CHAIN_KEY_LENGTH}
    src = os.pathsep.join(str(ROOT / part) for part in ("src", "sdk/python/src", "cli/src"))
    env["PYTHONPATH"] = src + os.pathsep + env.get("PYTHONPATH", "")
    run = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "tests/test_audit_chain.py::test_recorded_rows_link_to_their_predecessor",
            "-q",
            "-p",
            "no:cacheprovider",
        ],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=SUBPROCESS_TIMEOUT_S,
        check=False,
    )
    assert run.returncode == 0, run.stdout[-2000:] + run.stderr[-500:]

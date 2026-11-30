"""The timing-based load profile stays out of the default run.

The profile in ``tests/load/test_load_profile.py`` asserts p95 latencies against a real daemon,
so a busy host fails it with no code cause. It carries the ``load`` marker and ``pyproject.toml``
deselects that marker through ``addopts``. It runs only with ``-m load``, alone. The ``docker``
marker stays on it, because the unit job and the public export deselect it with
``-m "not docker"``.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
LOAD_PROFILE = "tests/load/test_load_profile.py"
LOAD_TEST_ID = LOAD_PROFILE + "::test_load_profile_meets_the_objectives_and_leaves_no_containers"
COLLECT_TIMEOUT_SECONDS = 120


def _collect(*args: str) -> subprocess.CompletedProcess[str]:
    env = {key: value for key, value in os.environ.items() if key != "PYTEST_ADDOPTS"}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", *args],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=COLLECT_TIMEOUT_SECONDS,
    )


def _selected(stdout: str) -> list[str]:
    return [line.strip() for line in stdout.splitlines() if "::" in line]


def _summary(stdout: str) -> str:
    lines = [line for line in stdout.splitlines() if line.strip()]
    return lines[-1] if lines else ""


def test_load_marker_is_registered(pytestconfig: pytest.Config) -> None:
    # Arrange
    entries = pytestconfig.getini("markers")

    # Act
    names = [str(entry).split(":", 1)[0].strip() for entry in entries]

    # Assert
    assert "load" in names


def test_default_run_deselects_only_the_load_profile() -> None:
    # Act
    done = _collect()

    # Assert
    assert done.returncode == 0, done.stdout[-2000:] + done.stderr[-2000:]
    assert LOAD_TEST_ID not in _selected(done.stdout)
    assert "(1 deselected)" in _summary(done.stdout)


def test_naming_the_file_without_m_load_still_deselects_it() -> None:
    # Act
    done = _collect(LOAD_PROFILE)

    # Assert
    assert done.returncode == pytest.ExitCode.NO_TESTS_COLLECTED
    assert _selected(done.stdout) == []
    assert "1 deselected" in done.stdout


def test_m_load_selects_exactly_the_load_profile() -> None:
    # Act
    done = _collect("-m", "load")

    # Assert
    assert done.returncode == 0, done.stdout[-2000:] + done.stderr[-2000:]
    assert _selected(done.stdout) == [LOAD_TEST_ID]


def test_unit_job_selection_still_excludes_the_load_profile() -> None:
    # Act
    done = _collect("-m", "not docker", LOAD_PROFILE)

    # Assert
    assert done.returncode == pytest.ExitCode.NO_TESTS_COLLECTED
    assert _selected(done.stdout) == []

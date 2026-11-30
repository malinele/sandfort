"""B117 on a real daemon: the pinned exec env beats a planted ``PATH`` (round 112).

Runs ``alpine/git:latest`` as uid 1000 with ``--network none`` and a container ``PATH`` that
puts ``/tmp/p`` first. The test plants ``sh``, ``env`` and ``git`` there, each of which appends
its name to ``/tmp/marker``. Every exec goes through the driver's own ``exec_run`` (with its
``sh -c`` wrapper), as the git toolbox's execs do:

1. premise: with only ``GIT_TERMINAL_PROMPT=0`` in the exec env, a planted program runs (runc
   looks the wrapper's ``sh`` up through the container ``PATH``);
2. with ``PINNED_EXEC_ENV`` added, ``env -u ... git --version`` runs the image's git and no
   planted program runs;
3. loader injection: a glibc image whose container env sets ``LD_PRELOAD``, ``LD_AUDIT`` or
   ``LD_LIBRARY_PATH`` breaks or taints every exec without the pinned env, and none with it.

Skipped without a daemon or without the image locally (it is never pulled here).
"""

import shutil
import subprocess
from collections.abc import Iterator, Mapping

import pytest

from sandfort.drivers.base import ExecRequest, ExecResult
from sandfort.drivers.docker.client import make_client
from sandfort.drivers.docker.exec import exec_run
from sandfort.toolbox.git_hardening import isolated

pytestmark = pytest.mark.docker

IMAGE = "alpine/git:latest"
SYSTEM_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
MARKER = "/tmp/marker"
GLIBC_IMAGE = "debian:bookworm-slim"
LOADER_ENV = {
    "LD_PRELOAD": "/nonexistent-r112.so",
    "LD_AUDIT": "/nonexistent-r112-audit.so",
    "LD_LIBRARY_PATH": "/tmp/lib",
}
PLANT = (
    "mkdir -p /tmp/p && for n in sh env git; do "
    f'printf "#!/bin/sh\\necho %s >> {MARKER}\\n" "$n" > "/tmp/p/$n"; '
    'chmod 755 "/tmp/p/$n"; done'
)


def _docker(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", *args], capture_output=True, text=True, check=False, timeout=60
    )


@pytest.fixture(scope="module")
def container() -> Iterator[str]:
    if shutil.which("docker") is None:
        pytest.skip("no docker CLI")
    if _docker("image", "inspect", IMAGE).returncode != 0:
        pytest.skip(f"{IMAGE} is not available locally")
    started = _docker(
        "run", "-d", "--rm", "--network", "none", "--user", "1000",
        "-e", f"PATH=/tmp/p:{SYSTEM_PATH}", "--entrypoint", "sleep", IMAGE, "300",
    )  # fmt: skip
    if started.returncode != 0:
        pytest.skip(f"cannot start {IMAGE}: {started.stderr.strip()}")
    ref = started.stdout.strip()
    try:
        planted = _docker("exec", ref, "/bin/sh", "-c", PLANT)
        assert planted.returncode == 0, planted.stderr
        yield ref
    finally:
        _docker("rm", "-f", ref)


def planted_runs(ref: str) -> list[str]:
    """Names of the planted programs that ran since the last ``reset``."""
    return _docker("exec", ref, "/bin/cat", MARKER).stdout.split()


def reset(ref: str) -> None:
    _docker("exec", ref, "/bin/rm", "-f", MARKER)


async def git_version(ref: str, env: Mapping[str, str]) -> ExecResult:
    request = ExecRequest(argv=isolated(["git", "--version"]), env=dict(env), timeout_s=30)
    return await exec_run(make_client(), ref, request)


async def test_premise_a_planted_program_runs_without_the_pinned_env(container: str) -> None:
    reset(container)

    await git_version(container, {"GIT_TERMINAL_PROMPT": "0"})

    assert planted_runs(container) != []


async def test_the_pinned_env_runs_the_images_git_and_no_planted_program(container: str) -> None:
    from sandfort.toolbox.git_credentials import PINNED_EXEC_ENV

    reset(container)

    result = await git_version(container, {"GIT_TERMINAL_PROMPT": "0", **PINNED_EXEC_ENV})

    assert result.exit_code == 0, result.stderr
    assert result.stdout.startswith(b"git version ")
    assert planted_runs(container) == []


@pytest.fixture(params=sorted(LOADER_ENV))
def loader_container(request: pytest.FixtureRequest) -> Iterator[tuple[str, str]]:
    """A glibc container whose own env sets one loader name, as an image ENV could."""
    name: str = request.param
    if shutil.which("docker") is None:
        pytest.skip("no docker CLI")
    if _docker("image", "inspect", GLIBC_IMAGE).returncode != 0:
        pytest.skip(f"{GLIBC_IMAGE} is not available locally")
    started = _docker(
        "run", "-d", "--rm", "--network", "none", "--user", "1000",
        "-e", f"{name}={LOADER_ENV[name]}", "--entrypoint", "sleep", GLIBC_IMAGE, "300",
    )  # fmt: skip
    if started.returncode != 0:
        pytest.skip(f"cannot start {GLIBC_IMAGE}: {started.stderr.strip()}")
    ref = started.stdout.strip()
    try:
        # A library directory with a bogus libc: any exec that searches it fails to start.
        cleared = ["-e", "LD_PRELOAD=", "-e", "LD_AUDIT=", "-e", "LD_LIBRARY_PATH="]
        plant = _docker(
            "exec", *cleared, ref, "/bin/sh", "-c",
            "mkdir -p /tmp/lib && echo junk > /tmp/lib/libc.so.6",
        )  # fmt: skip
        assert plant.returncode == 0, plant.stderr
        yield ref, name
    finally:
        _docker("rm", "-f", ref)


async def run_echo(ref: str, env: Mapping[str, str]) -> ExecResult:
    request = ExecRequest(argv=["echo", "ok"], env=dict(env), timeout_s=30)
    return await exec_run(make_client(), ref, request)


async def test_premise_an_image_loader_name_taints_an_exec_without_the_pinned_env(
    loader_container: tuple[str, str],
) -> None:
    ref, name = loader_container

    result = await run_echo(ref, {"GIT_TERMINAL_PROMPT": "0"})

    assert result.stdout != b"ok\n" or result.stderr != b"", name


async def test_the_pinned_env_stops_loader_injection_from_the_container_env(
    loader_container: tuple[str, str],
) -> None:
    from sandfort.toolbox.git_credentials import PINNED_EXEC_ENV

    ref, name = loader_container

    result = await run_echo(ref, {"GIT_TERMINAL_PROMPT": "0", **PINNED_EXEC_ENV})

    assert result.stderr == b"", (name, result.stderr)
    assert result.exit_code == 0, name
    assert result.stdout == b"ok\n", name

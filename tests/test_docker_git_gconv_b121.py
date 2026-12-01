"""Round 113 (B121): a ``GCONV_PATH`` in the container env does not reach a credentialed git exec.

glibc reads ``GCONV_PATH`` when a program converts character sets, and loads the shared
objects named in the ``gconv-modules`` file found there. Git does this through ``iconv`` (for
example for ``i18n.commitEncoding`` during a rebase pull), so a module planted by sandbox code
would run inside the credentialed exec, next to the askpass helper's environment. The service
now runs every credentialed exec under ``env -u GCONV_PATH`` (and ``LOCPATH``, ``NLSPATH``,
``LD_DEBUG_OUTPUT`` and ``LD_BIND_NOW``).

No local image has glibc together with git and a compiler, so this test shows the mechanism
with glibc's own ``iconv`` program in ``python:3.12-slim`` (Debian, glibc): a ``gconv-modules``
file in ``GCONV_PATH`` that only defines the charset alias ``FOOENC`` makes a conversion work,
which proves the directory is consulted. Under the service's ``isolated`` prefix the same
conversion no longer finds the alias, so no file from that directory is read.

Skipped without a docker daemon or without the image locally (it is never pulled here).
"""

import shlex
import shutil
import subprocess

import pytest

from sandfort.toolbox.git_hardening import isolated

pytestmark = pytest.mark.docker

IMAGE = "python:3.12-slim"
SETUP = """mkdir /p
printf 'alias FOOENC// ISO-8859-1//\\n' > /p/gconv-modules
"""
CONVERT = ["iconv", "-f", "FOOENC", "-t", "UTF-8"]


def run(command: str) -> subprocess.CompletedProcess[bytes]:
    script = f"{SETUP}export GCONV_PATH=/p\nprintf '\\351' | {command}"
    argv = ["docker", "run", "--rm", "--network", "none", "--entrypoint", "sh", IMAGE, "-c", script]
    return subprocess.run(argv, capture_output=True, check=False, timeout=120)


@pytest.fixture(scope="module", autouse=True)
def image_available() -> None:
    if shutil.which("docker") is None:
        pytest.skip("no docker CLI")
    probe = subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True, check=False)
    if probe.returncode != 0:
        pytest.skip(f"{IMAGE} is not available locally")


def test_premise_iconv_reads_the_gconv_modules_file_in_gconv_path() -> None:
    done = run(shlex.join(CONVERT))

    assert done.returncode == 0, done.stderr
    assert done.stdout == "é".encode()


def test_the_credentialed_prefix_drops_gconv_path_before_the_program_runs() -> None:
    done = run(shlex.join(isolated(CONVERT)))

    assert done.returncode != 0
    assert b"FOOENC" in done.stderr and b"not supported" in done.stderr
    assert done.stdout == b""

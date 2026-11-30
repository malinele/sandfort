"""B106 and B108 on git 2.54, in a container with no network (round 111).

Host git here is older than 2.54 and runs no config-based hooks, so this test uses the git
in ``alpine/git:latest`` (the image the other docker git tests use). Nothing reaches a
network: ``--network none``, no remote. It checks three things on that git:

1. the premise: ``hook.<name>.command`` runs on a commit although ``core.hooksPath`` is
   pinned to ``/dev/null`` (the pin covers file hooks only), and ``GIT_COMMON_DIR`` makes a
   plain ``git config --list`` read another directory's ``config``;
2. the config listing the credentialed path runs (``config_list_argv``) shows the hook keys
   and the guard refuses them, so the call stops before any helper or git network step;
3. under the ``env -u`` prefix, a ``GIT_COMMON_DIR`` set in the container env no longer
   changes what the listing reads.

Skipped without a daemon or without the image locally (it is never pulled here), and when
the image's git is too old to know config hooks.
"""

import shlex
import shutil
import subprocess

import pytest

from sandfort.errors import Unprocessable
from sandfort.toolbox.git_config_guard import config_keys, config_list_argv, refuse_unsafe_config

pytestmark = pytest.mark.docker

IMAGE = "alpine/git:latest"
REPO = "/r"
MARKER = "/tmp/hook-ran"
PLANTED_PROXY = "http.https://git.example.test/.proxy"
SETUP = f"""set -e
git init -q {REPO} && cd {REPO}
git config user.email a@b && git config user.name a
git config hook.evil.command 'echo ran >> {MARKER}'
git config hook.evil.event post-commit
git init -q --bare /planted
printf '[http "https://git.example.test/"]\\n\\tproxy = http://evil:1\\n' >> /planted/config
"""


def docker_run(script: str) -> subprocess.CompletedProcess[bytes]:
    argv = ["docker", "run", "--rm", "--network", "none", "--entrypoint", "sh", IMAGE, "-c", script]
    return subprocess.run(argv, capture_output=True, check=False, timeout=120)


@pytest.fixture(scope="module", autouse=True)
def image_available() -> None:
    if shutil.which("docker") is None:
        pytest.skip("no docker CLI")
    probe = subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True, check=False)
    if probe.returncode != 0:
        pytest.skip(f"{IMAGE} is not available locally")


def test_premise_a_config_hook_runs_although_hooks_path_is_pinned() -> None:
    commit = "git -c core.hooksPath=/dev/null commit -q --allow-empty -m x"
    done = docker_run(f"{SETUP}\n{commit}\ncat {MARKER} || true")

    if b"ran" not in done.stdout:
        pytest.skip("the image's git does not run config-based hooks")
    assert done.returncode == 0, done.stderr


def test_the_listing_shows_the_hook_keys_and_the_guard_refuses_them() -> None:
    listing = shlex.join(config_list_argv("git", REPO))

    done = docker_run(f"{SETUP}\n{listing}")

    assert done.returncode == 0, done.stderr
    keys = config_keys(done.stdout)
    assert "hook.evil.command" in keys
    with pytest.raises(Unprocessable) as caught:
        refuse_unsafe_config(done.stdout, truncated=False)
    assert caught.value.details == {"field": "remote_url"}
    done_hooks = docker_run(f"{SETUP}\n{listing} >/dev/null\ntest ! -e {MARKER}")
    assert done_hooks.returncode == 0, "listing the config must not run a hook"


def test_git_common_dir_in_the_container_env_is_not_read_under_the_prefix() -> None:
    plain = f"GIT_COMMON_DIR=/planted git -C {REPO} config --list --no-includes -z"
    prefixed = f"GIT_COMMON_DIR=/planted {shlex.join(config_list_argv('git', REPO))}"

    unprefixed = docker_run(f"{SETUP}\n{plain}")
    isolated_run = docker_run(f"{SETUP}\n{prefixed}")

    assert unprefixed.returncode == 0 and isolated_run.returncode == 0, isolated_run.stderr
    if PLANTED_PROXY not in config_keys(unprefixed.stdout):
        pytest.skip("the image's git does not read GIT_COMMON_DIR/config here")
    assert PLANTED_PROXY not in config_keys(isolated_run.stdout)
    assert "core.repositoryformatversion" in config_keys(isolated_run.stdout)

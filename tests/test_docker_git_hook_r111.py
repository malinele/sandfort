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
   changes what the listing reads;
4. (round 112, B118) a credentialed clone run as the service runs it, with
   ``GIT_COMMON_DIR`` pointing at a planted config that rewrites and proxies the bound url,
   sends the token only to the bound local server;
5. (round 112, B118) the guard refuses a real listing with ``fetch.bundleURI``. Without the
   guard the pinned pull sent the token to the bundle path on the bound host. Round 113 (B98)
   changed that: the helper answers only the prompt for the bound path, so the same pull
   gets no token at the bundle path.

Cases 4 and 5 use two busybox ``nc`` servers on 127.0.0.1 inside the same container.

Skipped without a daemon or without the image locally (it is never pulled here), and when
the image's git is too old to know config hooks.
"""

import base64
import shlex
import shutil
import subprocess

import pytest

from sandfort.api.schemas.toolbox_git import GitCredential
from sandfort.errors import Unprocessable
from sandfort.toolbox.git import clone_argv
from sandfort.toolbox.git_config_guard import config_keys, config_list_argv, refuse_unsafe_config
from sandfort.toolbox.git_credentials import render_askpass
from sandfort.toolbox.git_hardening import credential_overrides, isolated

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


# --- B118 (round 112): a credentialed clone and a bundle-uri pull against local servers ------
#
# Two busybox ``nc -lk`` servers inside the same ``--network none`` container stand in for the
# bound host (port 8001) and another host (port 8002). Each logs every request head and answers
# 401 with a Basic challenge, so git asks the helper and retries with the token, which is how a
# test sees where the token went. The helper is the real ``render_askpass`` script.

BOUND = "http://127.0.0.1:8001/acme/r.git"
USERNAME = "bot"
TOKEN = "tok-r112-docker-secret"
BASIC = base64.b64encode(f"{USERNAME}:{TOKEN}".encode()).decode()
CREDENTIALED_ENV = (
    "GIT_ASKPASS=/tmp/askpass GIT_TERMINAL_PROMPT=0 GIT_CONFIG_GLOBAL=/dev/null "
    "GIT_CONFIG_NOSYSTEM=1 GIT_EDITOR=: GIT_SEQUENCE_EDITOR=:"
)
SERVE = r"""#!/bin/sh
log="$1"
while IFS= read -r line; do
  printf '%s\n' "$line" >> "$log"
  [ "$line" = "$(printf '\r')" ] && break
  [ -z "$line" ] && break
done
printf 'HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm="x"\r\n'
printf 'Content-Length: 0\r\nConnection: close\r\n\r\n'
"""


def servers_and_helper() -> str:
    """Shell that starts both servers and writes the helper for ``BOUND`` to /tmp/askpass."""
    helper = render_askpass(GitCredential(username=USERNAME, token=TOKEN), BOUND).decode()
    return f"""set -e
cat > /tmp/serve.sh <<'SERVE'
{SERVE}SERVE
chmod 755 /tmp/serve.sh
touch /tmp/bound.log /tmp/other.log
nc -lk -p 8001 -e /tmp/serve.sh /tmp/bound.log &
nc -lk -p 8002 -e /tmp/serve.sh /tmp/other.log &
sleep 0.5
cat > /tmp/askpass <<'HELPER'
{helper}HELPER
chmod 700 /tmp/askpass
"""


def run_and_read_logs(setup: str, command: str) -> tuple[list[str], list[str]]:
    """Run ``command`` after ``setup``; the request heads each server logged, one per item."""
    script = (
        f"{setup}set +e\n{command}\n"
        "echo '=== BOUND'; tr -d '\\r' < /tmp/bound.log\n"
        "echo '=== OTHER'; tr -d '\\r' < /tmp/other.log"
    )
    done = docker_run(script)
    text = done.stdout.decode(errors="replace")
    assert "=== BOUND" in text, done.stderr
    bound, _, other = text.partition("=== BOUND\n")[2].partition("=== OTHER\n")
    return _heads(bound), _heads(other)


def _heads(log: str) -> list[str]:
    return [head.strip() for head in log.split("\n\n") if head.strip()]


def _with_token(heads: list[str]) -> list[str]:
    return [head for head in heads if f"Authorization: Basic {BASIC}" in head]


PLANTED_COMMON_DIR = """git init -q --bare /planted
git config -f /planted/config url.http://127.0.0.1:8002/.insteadOf http://127.0.0.1:8001/
git config -f /planted/config http.proxy http://127.0.0.1:8002
"""


def test_a_credentialed_clone_under_git_common_dir_sends_the_token_only_to_bound() -> None:
    setup = servers_and_helper() + PLANTED_COMMON_DIR
    env = f"GIT_COMMON_DIR=/planted {CREDENTIALED_ENV}"
    plain_git = f"git -c credential.helper= -c credential.username={USERNAME}"
    plain = f"{env} {plain_git} clone -- {BOUND} /c1"
    argv = clone_argv(
        BOUND, "/c2", branch=None, depth=None, overrides=credential_overrides(BOUND, USERNAME)
    )
    pinned = f"{env} {shlex.join(isolated(argv))}"

    _, plain_other = run_and_read_logs(setup, plain)
    bound, other = run_and_read_logs(setup, pinned)

    if not plain_other:
        pytest.skip("the image's git does not read GIT_COMMON_DIR/config for a clone")
    assert other == []
    assert _with_token(bound), "the credentialed request must reach the bound host"


BUNDLE_REPO = f"""git init -q -b main /r && cd /r
git config user.email a@b && git config user.name a
git commit -q --allow-empty -m x
git remote add origin {BOUND}
git config fetch.bundleURI http://127.0.0.1:8001/other/bundle
"""


def test_the_guard_refuses_a_pull_whose_repository_sets_fetch_bundle_uri() -> None:
    listing = shlex.join(config_list_argv("git", "/r"))

    done = docker_run(f"set -e\n{BUNDLE_REPO}{listing}")

    assert done.returncode == 0, done.stderr
    assert "fetch.bundleuri" in {name.lower() for name in config_keys(done.stdout)}
    with pytest.raises(Unprocessable) as caught:
        refuse_unsafe_config(done.stdout, truncated=False)
    assert caught.value.details == {"field": "remote_url"}


def test_the_path_bound_helper_keeps_the_token_off_the_bundle_path_even_without_the_guard() -> None:
    """Round 113 (B98): before ``credential.useHttpPath=true`` this pull sent the token to
    ``/other/bundle`` (premise of the round 112 guard). The helper now answers only the
    prompt for the bound path, so the guard is no longer the only thing in the way."""
    overrides = credential_overrides(BOUND, USERNAME)
    pull = ["git", "-C", "/r", *overrides, "pull", "--no-recurse-submodules", BOUND, "main"]
    command = f"{CREDENTIALED_ENV} {shlex.join(isolated(pull))}"

    bound, other = run_and_read_logs(servers_and_helper() + BUNDLE_REPO, command)

    bundle = [head for head in bound if head.startswith("GET /other/bundle ")]
    if not bundle:
        pytest.skip("the image's git does not fetch fetch.bundleURI before a pull")
    assert other == []
    assert _with_token(bundle) == [], "the helper must not answer for another path"

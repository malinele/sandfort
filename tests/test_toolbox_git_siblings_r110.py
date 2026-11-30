"""Round 110 siblings: other ways git 2.39 runs a planted program during a credentialed call.

Found by walking the keys in ``git help --config`` that name a command, a program, an
editor, a strategy or a path git executes from, plus the git env names an image or create
request can set. Each case plants a program that asks the askpass helper for the bound
password (``World.spy_script``) and checks that it never ran:

- an editor for ``pull.rebase=interactive`` (``sequence.editor``, ``core.editor`` or the
  ``GIT_SEQUENCE_EDITOR`` env name): pinned with ``GIT_EDITOR=:`` and
  ``GIT_SEQUENCE_EDITOR=:`` on the exec;
- a merge strategy or merge options that name a ``git-merge-<x>`` program on ``PATH``:
  ``pull.twohead``, ``pull.octopus`` and ``branch.<x>.mergeOptions`` are refused;
- ``remote.<x>.vcs``: refused;
- the hooks pin: ``/nonexistent/...`` can be created by a root sandbox, so it is now
  ``/dev/null``, under which no hook can exist;
- a signed tag merge, which verifies the tag with ``gpg`` from ``PATH``: the gpg programs are
  pinned to ``/dev/null``;
- automatic maintenance after fetch and merge: pinned off (``gc.auto=0``,
  ``maintenance.auto=false``);
- ``GIT_EXEC_PATH`` and ``GIT_CONFIG_COUNT`` in the container env: unset by the ``env -u``
  prefix of every credentialed exec.

Controls that git does not run in these calls (stdout is not a terminal, no diff runs with a
driver, the server does not take signed pushes) are kept as tests so a git upgrade that
changes this fails here.
"""

import httpx
import pytest
from fastapi import FastAPI

import git_redteam_support as support
from git_redteam_support import (
    CRED,
    World,
    call_git,
    git,
    needs_git,
    sync_payload,
)
from sandfort.drivers.base import ExecResult
from sandfort.errors import Unprocessable
from sandfort.toolbox.git import is_git_missing
from sandfort.toolbox.git_config_guard import refuse_unsafe_config
from sandfort.toolbox.git_hardening import CLEARED_ENV, isolated

pytestmark = needs_git
# Fixtures from the support module.
app, client, key, world = support.app, support.client, support.key, support.world


async def _pull(app: FastAPI, client: httpx.AsyncClient, key: str, world: World, **env: str) -> int:
    response, _ = await call_git(app, client, key, world, "pull", sync_payload(world), env or None)
    return response.status_code


# --- editors ----------------------------------------------------------------------------


@pytest.mark.parametrize("source", ["sequence.editor", "core.editor", "GIT_SEQUENCE_EDITOR"])
async def test_interactive_rebase_pull_runs_no_planted_editor(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World, source: str
) -> None:
    git("config", "pull.rebase", "interactive", cwd=world.app)
    spy = world.spy_script()
    env = {"GIT_SEQUENCE_EDITOR": spy} if source.isupper() else {}
    if not env:
        git("config", source, spy, cwd=world.app)
    world.local_commit()
    world.server_commit()

    status = await _pull(app, client, key, world, **env)

    assert status == 200
    assert not world.token_reached_code()


# --- merge strategies, merge options, remote helpers -------------------------------------


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("pull.twohead", "spy"),
        ("pull.octopus", "spy"),
        ("branch.main.mergeOptions", "-s spy"),
        ("remote.origin.vcs", "spy"),
    ],
)
async def test_keys_that_name_a_program_on_path_are_refused(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World, name: str, value: str
) -> None:
    world.spy_script("git-merge-spy")
    world.spy_script("git-remote-spy")
    git("config", "pull.rebase", "false", cwd=world.app)
    git("config", name, value, cwd=world.app)
    world.local_commit()
    world.server_commit()

    response, handler = await call_git(
        app, client, key, world, "pull", sync_payload(world), container_env=world.path_env()
    )

    assert response.status_code == 422, response.text
    assert not handler.helper_written()
    assert not world.token_reached_code()


# --- hooks pin ------------------------------------------------------------------------------


@pytest.mark.parametrize("hook", ["post-merge", "reference-transaction"])
async def test_the_hooks_pin_names_a_path_no_hook_can_live_under(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World, hook: str
) -> None:
    """A root sandbox can create ``/nonexistent/...``; the harness maps it into tmp."""
    hooks = world.root / "nonexistent" / "sandfort-no-hooks"
    hooks.mkdir(parents=True)
    (hooks / hook).symlink_to(world.spy_script())
    world.server_commit()

    status = await _pull(app, client, key, world)

    assert status == 200
    assert not world.token_reached_code()


# --- signed tag merge ---------------------------------------------------------------------

_FAKE_SIGNATURE = (
    "-----BEGIN PGP SIGNATURE-----\n\niQEzBAABCAAdFiEE\n=abcd\n-----END PGP SIGNATURE-----\n"
)


def _push_signed_tag(world: World) -> None:
    world.server_commit("tagged.txt")
    seedwork = world.root / "seedwork"
    head = git("rev-parse", "HEAD", cwd=seedwork).strip()
    body = (
        f"object {head}\ntype commit\ntag v1\ntagger a <a@x> 1700000000 +0000\n\nv1\n"
        + _FAKE_SIGNATURE
    )
    (world.root / "tag.txt").write_text(body)
    tag = git("mktag", "--strict", cwd=seedwork, stdin_file=world.root / "tag.txt").strip()
    git("push", "-q", str(world.bare), f"{tag}:refs/tags/v1", cwd=seedwork)


async def test_a_credentialed_pull_of_a_signed_tag_name_fetches_no_tag_and_runs_no_gpg(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World
) -> None:
    git("config", "pull.rebase", "false", cwd=world.app)
    world.spy_script("gpg")
    world.local_commit()
    _push_signed_tag(world)
    payload = {**sync_payload(world), "branch": "v1"}

    response, _ = await call_git(
        app, client, key, world, "pull", payload, container_env=world.path_env()
    )

    # Round 112 (B109): with remote_url, branch names a branch, so the tag is not fetched.
    assert response.status_code == 409, response.text
    assert "refs/heads/v1" in response.json()["error"]["message"]
    assert not world.token_reached_code()


# --- automatic maintenance -----------------------------------------------------------------


async def test_no_automatic_maintenance_runs_in_a_credentialed_pull(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World
) -> None:
    git("config", "pull.rebase", "false", cwd=world.app)
    git("config", "gc.auto", "1", cwd=world.app)
    git("config", "gc.autoDetach", "false", cwd=world.app)
    git("config", "maintenance.auto", "true", cwd=world.app)
    world.local_commit()
    world.server_commit()
    trace = world.root / "trace.txt"

    status = await _pull(app, client, key, world, GIT_TRACE=str(trace))

    assert status == 200
    text = trace.read_text()
    assert "maintenance run --auto" not in text and "gc --auto" not in text


# --- container env -------------------------------------------------------------------------


async def test_git_exec_path_in_the_container_env_cannot_replace_the_http_helper(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World
) -> None:
    exec_path = world.root / "exec-path"
    exec_path.mkdir()
    (exec_path / "git-remote-http").symlink_to(world.spy_script())
    payload = {"url": world.url, "path": "/work/new", "credential": CRED}

    response, _ = await call_git(
        app, client, key, world, "clone", payload, container_env={"GIT_EXEC_PATH": str(exec_path)}
    )

    assert response.status_code == 200, response.text
    assert not world.token_reached_code()


async def test_env_config_in_the_container_env_cannot_proxy_a_credentialed_clone(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World
) -> None:
    env = {
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": f"http.{world.servers.bound}/.proxy",
        "GIT_CONFIG_VALUE_0": world.servers.evil,
    }
    payload = {"url": world.url, "path": "/work/new", "credential": CRED}

    response, _ = await call_git(app, client, key, world, "clone", payload, container_env=env)

    assert response.status_code == 200, response.text
    assert world.servers.evil_log == []


# --- controls: planted programs git does not run in these calls ------------------------------


@pytest.mark.parametrize(
    "case", ["core.pager", "diff.external", "textconv", "rebase", "push.gpgSign"]
)
async def test_planted_program_git_does_not_run_here(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World, case: str
) -> None:
    """The pull cases really merge or rebase (200); the push case fails at the server."""
    spy = world.spy_script()
    action = "push" if case == "push.gpgSign" else "pull"
    git("config", "pull.rebase", "true" if case == "rebase" else "false", cwd=world.app)
    git("config", "merge.stat", "true", cwd=world.app)
    if case == "textconv":
        (world.app / ".git" / "info").mkdir(exist_ok=True)
        (world.app / ".git" / "info" / "attributes").write_text("* diff=spy\n")
        git("config", "diff.spy.textconv", spy, cwd=world.app)
    elif case == "rebase":  # autostash, diffstat and update-refs, with every viewer planted
        for name, value in [("rebase.autoStash", "true"), ("rebase.stat", "true")]:
            git("config", name, value, cwd=world.app)
        git("config", "rebase.updateRefs", "true", cwd=world.app)
        for name in ("diff.external", "core.pager"):
            git("config", name, spy, cwd=world.app)
    elif case == "push.gpgSign":
        world.spy_script("gpg")
        git("config", "push.gpgSign", "true", cwd=world.app)
    else:
        git("config", case, spy, cwd=world.app)
    world.local_commit()
    if action == "pull":
        world.server_commit()
        (world.app / "a.txt").write_text("dirty\n")  # rebase autostash has work to do

    response, _ = await call_git(
        app, client, key, world, action, sync_payload(world), world.path_env()
    )

    assert not world.token_reached_code()
    if action == "pull":
        assert response.status_code == 200, response.text


# --- units: the refusal list and the env prefix's not-found text ----------------------------


@pytest.mark.parametrize(
    "key_name",
    [
        "core.alternateRefsCommand",
        "gpg.program",
        "gpg.ssh.defaultKeyCommand",
        "gpg.x509.program",
        "pull.twohead",
        "pull.octopus",
        "branch.main.mergeOptions",
        "remote.origin.vcs",
    ],
)
def test_round_110_keys_are_refused(key_name: str) -> None:
    listing = f"{key_name.lower()}\nvalue\x00".encode()

    with pytest.raises(Unprocessable):
        refuse_unsafe_config(listing, truncated=False)


@pytest.mark.parametrize(
    "key_name",
    [
        "filter.lfs.process",
        "filter.lfs.smudge",
        "core.editor",
        "sequence.editor",
        "core.pager",
        "pull.rebase",
        "pull.ff",
        "branch.main.remote",
        "branch.main.merge",
        "branch.main.rebase",
        "commit.gpgsign",
        "user.signingkey",
        "gc.auto",
    ],
)
def test_keys_the_pins_cover_or_that_run_nothing_stay_allowed(key_name: str) -> None:
    refuse_unsafe_config(f"{key_name}\nvalue\x00".encode(), truncated=False)


@pytest.mark.parametrize(
    "stderr",
    [
        "env: 'git': No such file or directory\n",
        "env: can't execute 'git': No such file or directory\n",
        "env: git: No such file or directory\n",
    ],
)
def test_git_missing_behind_the_env_prefix_is_still_git_missing(stderr: str) -> None:
    result = ExecResult(exit_code=127, stderr=stderr.encode())

    assert is_git_missing(result)


def test_every_credentialed_exec_argv_starts_with_the_isolating_prefix() -> None:
    argv = isolated(["git", "push"])

    assert argv[0] == "env" and argv[-2:] == ["git", "push"]
    assert [argv[i + 1] for i, arg in enumerate(argv) if arg == "-u"] == list(CLEARED_ENV)
    assert {"GIT_CONFIG", "GIT_EXEC_PATH", "GIT_TEMPLATE_DIR"} <= set(CLEARED_ENV)

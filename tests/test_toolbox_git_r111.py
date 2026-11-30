"""Round 111: the three gaps the round 110 review found in the git credential binding.

B106  config-based hooks (``hook.<name>.command`` plus ``hook.<name>.event``, git 2.54) run a
      command during a credentialed pull with the askpass helper in reach. ``core.hooksPath``
      covers only file hooks, so the ``hook`` section is refused.
B107  ``fetch.bundleURI`` makes git fetch a bundle from another path on the bound host, with
      the token, before the pull. The key and the ``bundle`` section are refused, and
      ``transfer.bundleURI=false`` is pinned (it stops a bundle uri the server advertises).
B108  ``GIT_COMMON_DIR`` in the container env made a credentialed exec read ``<common>/config``
      of a repository the sandbox picked. Every repo-locating env name is now unset.

Unit tests on the guard and the pins, plus real git on this host through the round 110
harness (127.0.0.1 only). Host git 2.39 runs no config hooks and has no bundle uri, so those
two are covered at the unit level here and by ``tests/test_docker_git_hook_r111.py`` on git 2.54.
"""

import shlex
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI

import git_redteam_support as support
from git_redteam_support import CRED, World, call_git, git, needs_git, sync_payload
from sandfort.errors import Unprocessable
from sandfort.toolbox import git_config_guard
from sandfort.toolbox.git_config_guard import (
    UNSAFE_CONFIG_MESSAGE,
    config_keys,
    refuse_unsafe_config,
)
from sandfort.toolbox.git_hardening import (
    CLEARED_ENV,
    HARDENING_OVERRIDES,
    ISOLATING_ENV_PREFIX,
    credential_overrides,
    isolated,
)

app, client, key, world = support.app, support.client, support.key, support.world
URL = "https://git.example.test/acme/r.git"
REPO_LOCATING_ENV = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_INDEX_FILE",
    "GIT_NAMESPACE",
    "GIT_CEILING_DIRECTORIES",
    "GIT_DISCOVERY_ACROSS_FILESYSTEM",
)
ROUND_110_ENV = (
    "GIT_CONFIG",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_ALLOW_PROTOCOL",
    "GIT_SSL_NO_VERIFY",
    "GIT_TRACE_REDACT",
)
# ``git config --list -z`` prints ``key\nvalue\0``; a key without a value is ``key\0``.
HOOK_KEYS = [
    "hook.evil.command",
    "hook.evil.event",
    "hook.evil.enabled",
    "hook.post-merge.command",
    "HOOK.Evil.Command",
    "hook.a.b.command",
]
BUNDLE_KEYS = [
    "fetch.bundleuri",
    "fetch.bundleURI",
    "bundle.version",
    "bundle.mode",
    "bundle.x.uri",
]


def listing(name: str, value: str = "v") -> bytes:
    return f"core.bare\nfalse\x00{name}\n{value}\x00".encode()


# --- B106: the hook section ----------------------------------------------------------------


@pytest.mark.parametrize("name", HOOK_KEYS)
def test_hook_keys_are_refused(name: str) -> None:
    with pytest.raises(Unprocessable) as caught:
        refuse_unsafe_config(listing(name, "touch /tmp/x"), truncated=False)

    assert caught.value.details == {"field": "remote_url"}
    assert name.lower() not in str(caught.value).lower()
    assert "touch" not in str(caught.value)


def test_a_valueless_hook_key_is_refused() -> None:
    with pytest.raises(Unprocessable):
        refuse_unsafe_config(b"hook.evil.command\x00", truncated=False)


def test_the_hook_section_is_in_the_refused_sections() -> None:
    assert "hook" in git_config_guard.REFUSED_SECTIONS
    assert config_keys(listing("Hook.Evil.Event")) == ["core.bare", "hook.evil.event"]


@pytest.mark.parametrize("name", ["core.hookspath", "core.hooksPath", "hooks.foo", "user.hook"])
def test_keys_that_only_look_like_hooks_still_pass(name: str) -> None:
    refuse_unsafe_config(listing(name), truncated=False)


# --- B107: bundle uris ---------------------------------------------------------------------


@pytest.mark.parametrize("name", BUNDLE_KEYS)
def test_bundle_keys_are_refused(name: str) -> None:
    with pytest.raises(Unprocessable) as caught:
        refuse_unsafe_config(listing(name, "https://h.test/other.bundle"), truncated=False)

    assert caught.value.details == {"field": "remote_url"}
    assert "other.bundle" not in str(caught.value)


@pytest.mark.parametrize("name", ["fetch.prune", "fetch.recursesubmodules", "fetch.fsckobjects"])
def test_other_fetch_keys_pass(name: str) -> None:
    refuse_unsafe_config(listing(name), truncated=False)


def test_the_message_names_hook_and_bundle_settings() -> None:
    assert "hook" in UNSAFE_CONFIG_MESSAGE
    assert "bundle" in UNSAFE_CONFIG_MESSAGE


def test_the_bundle_uri_pin_is_in_every_credentialed_override_list() -> None:
    pin = "transfer.bundleURI=false"
    pairs = list(zip(HARDENING_OVERRIDES, HARDENING_OVERRIDES[1:], strict=False))
    overrides = credential_overrides(URL, "u")

    assert ("-c", pin) in pairs
    assert pin in overrides
    assert overrides[overrides.index(pin) - 1] == "-c"


# --- B108: repo-locating env names ---------------------------------------------------------


@pytest.mark.parametrize("name", REPO_LOCATING_ENV)
def test_every_repo_locating_name_is_cleared(name: str) -> None:
    assert name in CLEARED_ENV
    assert ISOLATING_ENV_PREFIX[ISOLATING_ENV_PREFIX.index(name) - 1] == "-u"
    assert f"-u {name}" in shlex.join(isolated(["git", "pull"]))


def test_the_round_110_names_are_still_cleared() -> None:
    assert set(ROUND_110_ENV) <= set(CLEARED_ENV)
    assert len(CLEARED_ENV) == len(set(CLEARED_ENV))


def test_the_service_sets_none_of_the_cleared_names_itself() -> None:
    from sandfort.toolbox.git import EDITOR_ENV, ISOLATED_CONFIG_ENV, REMOTE_ENV
    from sandfort.toolbox.git_credentials import ASKPASS_ENV

    set_by_the_service = {*EDITOR_ENV, *ISOLATED_CONFIG_ENV, *REMOTE_ENV, ASKPASS_ENV}

    assert not set_by_the_service & set(CLEARED_ENV)


# --- B108 with real git: GIT_COMMON_DIR in the container env -------------------------------


def _plant_common_dir(world: World) -> Path:
    """A directory whose ``config`` sends the bound host through the evil proxy."""
    common = world.root / "common"
    git("init", "-q", "--bare", str(common))
    proxy = f'[http "{world.servers.bound}/"]\n\tproxy = {world.servers.evil}\n'
    with (common / "config").open("a") as config:
        config.write(proxy)
    return common


@needs_git
async def test_a_credentialed_pull_ignores_git_common_dir(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World
) -> None:
    world.server_commit()
    common = _plant_common_dir(world)

    response, _ = await call_git(
        app, client, key, world, "pull", sync_payload(world), {"GIT_COMMON_DIR": str(common)}
    )

    assert response.status_code == 200, response.text
    assert (world.app / "server.txt").exists()
    assert world.servers.evil_log == []
    assert not world.token_reached_evil()


@needs_git
async def test_a_credentialed_clone_ignores_git_common_dir(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World
) -> None:
    common = _plant_common_dir(world)
    payload = {"url": world.url, "path": "/work/new", "credential": CRED}

    response, _ = await call_git(
        app, client, key, world, "clone", payload, {"GIT_COMMON_DIR": str(common)}
    )

    assert response.status_code == 200, response.text
    assert (world.root / "work" / "new" / "a.txt").exists()
    assert world.servers.evil_log == []


@needs_git
@pytest.mark.parametrize("name", ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"])
async def test_a_credentialed_pull_ignores_the_other_repo_locating_names(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World, name: str
) -> None:
    world.server_commit()
    elsewhere = world.root / "elsewhere"
    elsewhere.mkdir()

    response, _ = await call_git(
        app, client, key, world, "pull", sync_payload(world), {name: str(elsewhere)}
    )

    assert response.status_code == 200, response.text
    assert (world.app / "server.txt").exists()

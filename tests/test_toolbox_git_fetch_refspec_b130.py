"""B130: a fetch refspec in the repository config must map into its own remote's tracking refs.

On git 2.56 and newer a push to a url that matches exactly one configured remote updates that
remote's tracking ref through its fetch refspec. A planted
``remote.origin.fetch=+refs/heads/main:refs/heads/victim`` made a plain push move ``victim``.
A credentialed push or pull now refuses (422, field ``remote_url``) when a ``remote.<x>.fetch``
is anything but the identity mapping ``refs/heads/<n>:refs/remotes/<x>/<n>``: the service
deletes only that ref before a push, so a symref planted at any other destination under
``refs/remotes/`` would still be followed (review of the first cut). An empty destination, a
refspec without a colon and a negative refspec (``^``) are allowed. The answer never echoes
the value. Units, two real host git probes (skip without git), and service level with a
scripted exec.
"""

import os
import shutil
import subprocess
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI

from sandfort.api.app import create_app
from sandfort.config import Settings
from sandfort.drivers.fake import FakeDriver
from sandfort.errors import Unprocessable
from sandfort.toolbox.git import ISOLATED_CONFIG_ENV
from sandfort.toolbox.git_config_guard import (
    UNSAFE_CONFIG_MESSAGE,
    config_entries,
    config_keys,
    config_list_argv,
    refuse_unsafe_config,
)
from test_toolbox_git import (
    CREDENTIAL,
    FULL_ACCESS,
    PEPPER,
    REPO,
    URL,
    add_key,
    add_org,
    create_sandbox,
    out,
    post_git,
    script,
    subcommand,
)

ROOT = Path(__file__).resolve().parents[1]
PLANTED = "+refs/heads/main:refs/heads/victim"
PLANTED_KEY = "remote.origin.fetch"


def listing(*entries: tuple[str, str | None]) -> bytes:
    parts = [key if value is None else f"{key}\n{value}" for key, value in entries]
    return ("\x00".join(parts) + "\x00").encode()


def fetch_listing(value: str, key: str = PLANTED_KEY) -> bytes:
    return listing(("core.bare", "false"), (key, value))


# --- config_entries -----------------------------------------------------------------------


def test_config_entries_split_key_and_value() -> None:
    raw = b"core.bare\nfalse\x00Remote.Origin.Fetch\n+a:b\x00http.sslverify\x00a.b\nl1\nl2\x00"

    assert config_entries(raw) == [
        ("core.bare", "false"),
        ("remote.origin.fetch", "+a:b"),
        ("http.sslverify", None),
        ("a.b", "l1\nl2"),
    ]


def test_config_keys_is_unchanged_on_top_of_entries() -> None:
    raw = b"core.bare\nfalse\x00Hook.Evil.Event\x00\x00a.b\nx\ny\x00"

    assert config_keys(raw) == ["core.bare", "hook.evil.event", "a.b"]


def test_a_truncated_listing_is_still_refused() -> None:
    with pytest.raises(Unprocessable):
        refuse_unsafe_config(b"core.bare\nfalse\x00", truncated=True)


# --- refused and allowed refspecs ---------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        PLANTED,
        "refs/heads/main:refs/heads/victim",
        "+refs/heads/*:refs/heads/*",
        "+refs/heads/main:refs/tags/v1",
        "refs/heads/main:refs/notes/commits",
        "+refs/heads/main:HEAD",
        "+refs/heads/main:victim",
        "+refs/heads/main:refs/remotesx/victim",
        "+refs/heads/main:refs/remotes",
        "+refs/heads/main:refs/remotes/../heads/victim",
        "+refs/heads/main:refs/remotes/./victim",
        "+refs/heads/main:refs/remotes/origin/./main",
        "+refs/heads/main:refs/remotes/origin/x",  # a symref planted at x is not deleted
        "+refs/heads/main:refs/remotes/origin/",
        "+refs/heads/main:refs/remotes/origin/main/x",
        "+refs/heads/*:refs/remotes/other/*",  # not the key's own remote
        "+refs/heads/*:refs/remotes/origin/pre-*",
        "+refs/tags/*:refs/remotes/origin/*",
        "+main:refs/remotes/origin/main",
        "+refs/heads/main:refs/other/victim",
        "+:refs/heads/victim",
    ],
)
def test_destination_outside_refs_remotes_is_refused(value: str) -> None:
    with pytest.raises(Unprocessable) as caught:
        refuse_unsafe_config(fetch_listing(value), truncated=False)

    assert caught.value.details == {"field": "remote_url"}
    assert str(caught.value).startswith(UNSAFE_CONFIG_MESSAGE)
    assert "refs/remotes/" in str(caught.value)
    assert "victim" not in str(caught.value)
    assert value not in str(caught.value)


def test_one_bad_value_of_a_multi_valued_key_is_refused() -> None:
    raw = listing(
        (PLANTED_KEY, "+refs/heads/*:refs/remotes/origin/*"),
        (PLANTED_KEY, PLANTED),
    )

    with pytest.raises(Unprocessable):
        refuse_unsafe_config(raw, truncated=False)


@pytest.mark.parametrize("key", ["remote.origin.fetch", "remote.team.fork.fetch"])
def test_a_fetch_key_with_no_value_is_refused(key: str) -> None:
    with pytest.raises(Unprocessable):
        refuse_unsafe_config(listing((key, None)), truncated=False)


@pytest.mark.parametrize(
    "value",
    [
        "+refs/heads/*:refs/remotes/origin/*",
        "refs/heads/*:refs/remotes/origin/*",
        "+refs/heads/main:refs/remotes/origin/main",
        "+refs/heads/feature/*:refs/remotes/origin/feature/*",
        "refs/heads/main",
        "+refs/heads/main",
        "refs/heads/main:",
        "+refs/heads/main:",
        "^refs/heads/secret",
        "^refs/heads/secret:refs/heads/x",
        "",
    ],
)
def test_safe_refspecs_pass(value: str) -> None:
    refuse_unsafe_config(fetch_listing(value), truncated=False)


def test_the_key_is_matched_case_insensitively_and_the_remote_name_case_sensitively() -> None:
    with pytest.raises(Unprocessable):
        refuse_unsafe_config(fetch_listing(PLANTED, key="REMOTE.Origin.FETCH"), truncated=False)
    refuse_unsafe_config(
        fetch_listing("+refs/heads/*:refs/remotes/Origin/*", key="REMOTE.Origin.FETCH"),
        truncated=False,
    )
    with pytest.raises(Unprocessable):  # remote ``origin`` is not remote ``Origin``
        refuse_unsafe_config(
            fetch_listing("+refs/heads/*:refs/remotes/Origin/*", key="remote.origin.fetch"),
            truncated=False,
        )


def test_a_remote_name_with_a_dot_is_its_own_directory() -> None:
    key = "remote.team.fork.fetch"
    refuse_unsafe_config(
        fetch_listing("+refs/heads/*:refs/remotes/team.fork/*", key), truncated=False
    )
    with pytest.raises(Unprocessable):
        refuse_unsafe_config(
            fetch_listing("+refs/heads/*:refs/remotes/team/*", key), truncated=False
        )


@pytest.mark.parametrize(
    "value", ["+refs/heads/:refs/remotes/origin/", "refs/heads/:refs/remotes/origin/"]
)
def test_an_empty_branch_tail_is_refused_even_when_it_mirrors_the_destination(value: str) -> None:
    with pytest.raises(Unprocessable):
        refuse_unsafe_config(fetch_listing(value), truncated=False)


@pytest.mark.parametrize("remote", [".", ".."])
def test_a_remote_named_by_a_dot_component_is_refused_even_for_the_identity_mapping(
    remote: str,
) -> None:
    value = f"+refs/heads/*:refs/remotes/{remote}/*"
    key = f"remote.{remote}.fetch"
    with pytest.raises(Unprocessable):
        refuse_unsafe_config(fetch_listing(value, key), truncated=False)
    value = f"+refs/heads/main:refs/remotes/{remote}/main"
    with pytest.raises(Unprocessable):
        refuse_unsafe_config(fetch_listing(value, key), truncated=False)


@pytest.mark.parametrize("key", ["remote.fetch", "fetch"])
def test_a_fetch_key_without_a_remote_name_is_not_read_as_a_refspec(key: str) -> None:
    refuse_unsafe_config(listing((key, PLANTED)), truncated=False)


@pytest.mark.parametrize("key", ["remote.origin.url", "remote.origin.pushurl", "fetch.prune"])
def test_other_keys_are_not_read_as_refspecs(key: str) -> None:
    refuse_unsafe_config(listing((key, PLANTED)), truncated=False)


# --- real host git ------------------------------------------------------------------------


def real_git_env(tmp_path: Path) -> dict[str, str]:
    if shutil.which("git") is None:
        pytest.skip("no git on this host")
    return {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path),
        **ISOLATED_CONFIG_ENV,
        "GIT_TERMINAL_PROMPT": "0",
    }


def run_git(env: dict[str, str], *args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(["git", *args], env=env, capture_output=True, check=True)


def test_real_git_refuses_the_planted_victim_refspec(tmp_path: Path) -> None:
    env = real_git_env(tmp_path)
    repo = str(tmp_path / "r")
    run_git(env, "init", "-q", repo)
    run_git(env, "-C", repo, "remote", "add", "origin", URL)
    argv = config_list_argv("git", repo)

    fresh = subprocess.run(argv, env=env, capture_output=True, check=True)
    refuse_unsafe_config(fresh.stdout, truncated=False)  # the default refspec passes
    run_git(env, "-C", repo, "config", "remote.origin.fetch", PLANTED)
    planted = subprocess.run(argv, env=env, capture_output=True, check=True)

    with pytest.raises(Unprocessable) as caught:
        refuse_unsafe_config(planted.stdout, truncated=False)
    assert caught.value.details == {"field": "remote_url"}
    assert "victim" not in str(caught.value)


def test_real_git_allows_negative_and_destinationless_extra_fetch_values(tmp_path: Path) -> None:
    env = real_git_env(tmp_path)
    repo = str(tmp_path / "r")
    run_git(env, "init", "-q", repo)
    run_git(env, "-C", repo, "remote", "add", "origin", URL)
    run_git(env, "-C", repo, "config", "--add", "remote.origin.fetch", "^refs/heads/hidden")
    run_git(env, "-C", repo, "config", "--add", "remote.origin.fetch", "refs/tags/v1")
    argv = config_list_argv("git", repo)

    done = subprocess.run(argv, env=env, capture_output=True, check=True)

    refuse_unsafe_config(done.stdout, truncated=False)


# --- service level ------------------------------------------------------------------------


@pytest.fixture
async def app(tmp_path: Path) -> AsyncIterator[FastAPI]:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'git.db'}"
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    application = create_app(Settings(driver="fake", database_url=url, api_key_pepper=PEPPER))
    try:
        yield application
    finally:
        await application.state.engine.dispose()


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
        yield http


@pytest.fixture
def driver(app: FastAPI) -> FakeDriver:
    fake = app.state.driver
    assert isinstance(fake, FakeDriver)
    return fake


@pytest.fixture
async def key(app: FastAPI) -> str:
    return await add_key(app, await add_org(app, "acme"), FULL_ACCESS)


def bound(**extra: Any) -> dict[str, Any]:
    return {"path": REPO, "credential": CREDENTIAL, "remote_url": URL, "branch": "main", **extra}


@pytest.mark.parametrize("action", ["push", "pull"])
async def test_a_credentialed_call_with_a_planted_refspec_is_refused(
    client: httpx.AsyncClient, key: str, driver: FakeDriver, action: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(driver, git={"config": out(fetch_listing(PLANTED).decode())})

    response = await post_git(client, key, sandbox_id, action, bound(), status=422)

    assert response.json()["error"]["details"] == {"field": "remote_url"}
    assert "victim" not in response.text
    assert [subcommand(argv) for argv in handler.argvs()] == ["remote", "config"]


@pytest.mark.parametrize("action", ["push", "pull"])
async def test_a_credentialed_call_with_the_default_refspec_runs(
    client: httpx.AsyncClient, key: str, driver: FakeDriver, action: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    default = fetch_listing("+refs/heads/*:refs/remotes/origin/*").decode()
    handler = script(driver, git={"config": out(default)})

    await post_git(client, key, sandbox_id, action, bound())

    # a credentialed pull runs as ``git pull`` or, once B97b splits it, as ``git fetch``
    ran = {action, "fetch"} if action == "pull" else {action}
    assert ran & {subcommand(argv) for argv in handler.argvs()}

"""B69: repository config cannot redirect a credentialed push or pull.

Command-line ``-c http.proxy=`` and ``-c http.sslVerify=true`` do not beat url-scoped keys
such as ``http.https://host/.proxy`` in the repository's own config, and a local
``protocol.ext.allow=always`` was honored. A credentialed push or pull now lists the
repository config first (``git config --list --no-includes -z`` under the null global and
system config) and refuses with 422 when it sets url, http, protocol, credential or include
keys, before any helper exists. Every credentialed exec, clone included, also pins the
allowed transports on the command line. FakeDriver, temp SQLite, httpx over ASGI, plus two
real-git probes that skip without git.
"""

import importlib
import os
import shutil
import subprocess
from collections.abc import AsyncIterator
from pathlib import Path
from types import ModuleType
from typing import Any

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI

from sandfort.api.app import create_app
from sandfort.config import Settings
from sandfort.drivers.base import ExecResult
from sandfort.drivers.fake import FakeDriver
from sandfort.errors import Unprocessable
from sandfort.toolbox.git import ISOLATED_CONFIG_ENV, credential_overrides
from test_toolbox_git import (
    CREDENTIAL,
    FULL_ACCESS,
    ISOLATE,
    NO_PROMPT,
    NULL_CONFIG,
    PEPPER,
    PINNED_EXEC,
    REPO,
    TOKEN,
    URL,
    USERNAME,
    add_key,
    add_org,
    assert_token_absent,
    audit_events,
    create_sandbox,
    failed,
    out,
    post_git,
    script,
    subcommand,
)

ROOT = Path(__file__).resolve().parents[1]
ACTIONS = ["push", "pull"]
PROXY_CONFIG = "core.bare\nfalse\x00http.https://git.example.test/.proxy\nhttp://a:8080\x00"
CLEAN_CONFIG = (
    "core.repositoryformatversion\n0\x00core.bare\nfalse\x00"
    f"remote.origin.url\n{URL}\x00remote.origin.fetch\n+refs/heads/*:refs/remotes/origin/*\x00"
    "branch.main.remote\norigin\x00branch.main.merge\nrefs/heads/main\x00"
)
HELPER_PROGRAMS = {"mkdir", "sh", "rm"}


def guard() -> ModuleType:
    """The guard module, imported late so its absence fails only the tests that need it."""
    return importlib.import_module("sandfort.toolbox.git_config_guard")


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
async def org_id(app: FastAPI) -> str:
    return await add_org(app, "acme")


@pytest.fixture
async def key(app: FastAPI, org_id: str) -> str:
    return await add_key(app, org_id, FULL_ACCESS)


def bound(**extra: Any) -> dict[str, Any]:
    return {"path": REPO, "credential": CREDENTIAL, "remote_url": URL, "branch": "main", **extra}


def programs(handler: Any) -> list[str]:
    return [argv[0] for argv in handler.argvs()]


# --- refused before any helper ------------------------------------------------------------


@pytest.mark.parametrize("action", ACTIONS)
async def test_url_scoped_http_proxy_is_refused_before_any_helper(
    client: httpx.AsyncClient, key: str, driver: FakeDriver, action: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(driver, git={"config": out(PROXY_CONFIG)})

    response = await post_git(client, key, sandbox_id, action, bound(), status=422)

    error = response.json()["error"]
    assert error["code"] == "UNPROCESSABLE"
    assert error["details"] == {"field": "remote_url"}
    assert "a:8080" not in response.text
    assert "http.https" not in response.text
    assert [subcommand(argv) for argv in handler.argvs()] == ["remote", "config"]
    assert not HELPER_PROGRAMS & set(programs(handler))
    assert all("GIT_ASKPASS" not in request.env for request in handler.seen)
    assert_token_absent(handler.seen)


async def test_planted_insteadof_is_refused(
    client: httpx.AsyncClient, key: str, driver: FakeDriver
) -> None:
    sandbox_id = await create_sandbox(client, key)
    planted = "url.https://evil.example/.insteadof\nhttps://git.example.test/\x00"
    script(driver, git={"config": out(planted)})

    response = await post_git(client, key, sandbox_id, "push", bound(), status=422)

    assert "evil" not in response.text


async def test_truncated_listing_is_refused(
    client: httpx.AsyncClient, key: str, driver: FakeDriver
) -> None:
    sandbox_id = await create_sandbox(client, key)
    listing = ExecResult(exit_code=0, stdout=b"core.bare\nfalse\x00", truncated=True)
    handler = script(driver, git={"config": listing})

    await post_git(client, key, sandbox_id, "pull", bound(), status=422)

    assert "mkdir" not in programs(handler)


async def test_failed_listing_runs_no_helper(
    client: httpx.AsyncClient, key: str, driver: FakeDriver
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(driver, git={"config": failed("error: unknown option", 129)})

    await post_git(client, key, sandbox_id, "push", bound(), status=409)

    assert "mkdir" not in programs(handler)


# --- clean repository passes --------------------------------------------------------------


async def test_clean_repo_pushes_with_the_preflight_first(
    client: httpx.AsyncClient, key: str, driver: FakeDriver
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(driver, git={"config": out(CLEAN_CONFIG)})

    await post_git(client, key, sandbox_id, "push", bound(branch="main"))

    lookup, check, swept, dropped, mkdir, write, run, remove, update = handler.seen
    assert subcommand(swept.argv) == "for-each-ref"  # B132: the sweep lists symrefs
    assert subcommand(dropped.argv) == "update-ref"  # B109: tracking ref deleted first
    assert subcommand(lookup.argv) == "remote"
    listing = ["git", "-C", REPO, "config", "--list", "--no-includes", "-z"]
    assert list(check.argv) == [*ISOLATE, *listing]
    assert check.env == {**NO_PROMPT, **NULL_CONFIG, **PINNED_EXEC}
    assert [mkdir.argv[0], write.argv[0], remove.argv[0]] == ["mkdir", "sh", "rm"]
    assert subcommand(run.argv) == "push"
    assert subcommand(update.argv) == "update-ref"
    assert "GIT_ASKPASS" in run.env
    assert_token_absent(handler.seen)


async def test_uncredentialed_push_and_clone_run_no_preflight(
    client: httpx.AsyncClient, key: str, driver: FakeDriver
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(driver, git={"config": out(PROXY_CONFIG)})

    await post_git(client, key, sandbox_id, "push", {"path": REPO})
    clone = {"url": URL, "path": "/work/copy", "credential": CREDENTIAL}
    await post_git(client, key, sandbox_id, "clone", clone)

    assert "config" not in [subcommand(request.argv) for request in handler.git_requests()]
    assert any("GIT_ASKPASS" in request.env for request in handler.git_requests())


# --- audit --------------------------------------------------------------------------------


async def test_refusal_leaves_the_intent_row_and_a_denied_row_without_the_value(
    app: FastAPI, client: httpx.AsyncClient, key: str, driver: FakeDriver, org_id: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    script(driver, git={"config": out(PROXY_CONFIG)})

    await post_git(client, key, sandbox_id, "push", bound(), status=422)

    events = await audit_events(app, org_id)
    (intent,) = [event for event in events if event.action == "toolbox.git.push"]
    (denied,) = [event for event in events if event.action == "request.denied"]
    assert intent.details["authenticated"] is True
    assert denied.details["status"] == 422
    assert denied.details["error_code"] == "UNPROCESSABLE"
    assert all("a:8080" not in event.model_dump_json() for event in events)


# --- units --------------------------------------------------------------------------------

REFUSED = [
    "url.x.insteadof",
    "url.x.pushinsteadof",
    "URL.X.insteadOf",
    "http.proxy",
    "http.sslverify",
    "http.https://h/.sslcainfo",
    "http.https://h/.curloptresolve",
    "http.postbuffer",
    "protocol.allow",
    "protocol.ext.allow",
    "credential.helper",
    "credential.https://h.username",
    "credential.usehttppath",
    "include.path",
    "includeif.gitdir:/w/.path",
    "core.askpass",
    "core.gitproxy",
    "core.sshcommand",
    "core.worktree",
    "merge.evil.driver",
    "remote.origin.proxy",
    "remote.origin.receivepack",
    "remote.origin.uploadpack",
    "remote.https://h/x.git.url",
    "remote.https://h/x.git.pushurl",
]


@pytest.mark.parametrize(
    "listing", [f"{name}\nv\x00".encode() for name in REFUSED] + [b"http.sslverify\x00"]
)
def test_refused_keys(listing: bytes) -> None:
    with pytest.raises(Unprocessable) as caught:
        guard().refuse_unsafe_config(listing, truncated=False)

    assert caught.value.details == {"field": "remote_url"}
    key = listing.split(b"\n")[0].rstrip(b"\x00").decode()
    assert key.lower() not in str(caught.value).lower()


@pytest.mark.parametrize(
    "name",
    [
        "core.repositoryformatversion",
        "core.filemode",
        "core.bare",
        "core.logallrefupdates",
        "core.ignorecase",
        "core.precomposeunicode",
        "core.hookspath",
        "core.fsmonitor",
        "remote.origin.url",
        "remote.origin.pushurl",
        "remote.origin.fetch",
        "remote.team/fork.url",
        "branch.main.remote",
        "branch.main.merge",
        "filter.lfs.process",
        "lfs.repositoryformatversion",
        "user.name",
        "merge.ff",
    ],
)
def test_ordinary_repo_keys_pass(name: str) -> None:
    guard().refuse_unsafe_config(f"{name}\nv\x00".encode(), truncated=False)


def test_credential_overrides_pin_the_transports() -> None:
    https = credential_overrides(URL, USERNAME)
    http = credential_overrides("http://git.example.test/a.git", USERNAME)

    assert "protocol.allow=never" in https
    assert "protocol.https.allow=always" in https
    assert "protocol.ext.allow=never" in https
    assert "protocol.http.allow=always" not in https
    assert "protocol.http.allow=always" in http
    assert TOKEN not in " ".join(https)


# --- real git -----------------------------------------------------------------------------


def real_git_env(tmp_path: Path) -> dict[str, str]:
    if shutil.which("git") is None or shutil.which("sh") is None:
        pytest.skip("no git or sh on this host")
    return {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path),
        **ISOLATED_CONFIG_ENV,
        "GIT_TERMINAL_PROMPT": "0",
    }


def run_git(env: dict[str, str], *args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(["git", *args], env=env, capture_output=True, check=False)


def test_real_git_pins_beat_a_local_allow(tmp_path: Path) -> None:
    env = real_git_env(tmp_path)
    repo = str(tmp_path / "r")
    run_git(env, "init", "-q", repo)
    run_git(env, "-C", repo, "config", "protocol.ext.allow", "always")
    overrides = credential_overrides(URL, "u")

    ext = run_git(env, "-C", repo, *overrides, "config", "--get", "protocol.ext.allow")
    default = run_git(env, "-C", repo, *overrides, "config", "--get", "protocol.allow")

    assert ext.stdout.decode().strip() == "never"
    assert default.stdout.decode().strip() == "never"


def test_real_git_listing_refuses_a_planted_proxy_and_passes_a_fresh_repo(
    tmp_path: Path,
) -> None:
    env = real_git_env(tmp_path)
    repo = str(tmp_path / "r")
    run_git(env, "init", "-q", repo)
    run_git(env, "-C", repo, "remote", "add", "origin", URL)
    module = guard()
    argv = module.config_list_argv("git", repo)

    fresh = subprocess.run(argv, env=env, capture_output=True, check=True)
    module.refuse_unsafe_config(fresh.stdout, truncated=False)
    run_git(env, "-C", repo, "config", "http.https://git.example.test/.proxy", "http://a:8080")
    planted = subprocess.run(argv, env=env, capture_output=True, check=True)

    with pytest.raises(Unprocessable):
        module.refuse_unsafe_config(planted.stdout, truncated=False)

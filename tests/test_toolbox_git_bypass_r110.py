"""Round 110 review: two ways around the B68 and B69 binding are closed.

A remote named after the bound url. Git looks a url argument up as a configured remote name
first, so ``remote.<remote_url>.url`` in the repository config sends a credentialed push or
pull to another path on the same host while the remote check passes. Git refuses such names
itself (a remote name cannot contain ``:``), so the config check refuses every
``remote.<x>.*`` key whose ``<x>`` holds a ``:``.

Submodules. With recursion turned on in the superproject, a credentialed pull or push runs
fetch or push inside each submodule with the submodule's own config, which the check never
lists, while the helper still answers. Credentialed push and pull now pass
``--no-recurse-submodules``. FakeDriver over ASGI, plus real-git probes against local http
servers that skip without git.
"""

import base64
import functools
import http.server
import os
import shutil
import subprocess
import threading
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI

from sandfort.api.app import create_app
from sandfort.api.schemas.toolbox_git import GitCredential
from sandfort.config import Settings
from sandfort.drivers.base import ExecRequest
from sandfort.drivers.fake import FakeDriver
from sandfort.errors import Unprocessable
from sandfort.toolbox.git import ISOLATED_CONFIG_ENV
from sandfort.toolbox.git_config_guard import config_list_argv, refuse_unsafe_config
from sandfort.toolbox.git_credentials import render_askpass
from test_toolbox_git import (
    CREDENTIAL,
    FULL_ACCESS,
    PEPPER,
    REPO,
    TOKEN,
    URL,
    USERNAME,
    add_key,
    add_org,
    assert_token_absent,
    create_sandbox,
    git_argv,
    out,
    post_git,
    script,
    subcommand,
)

ROOT = Path(__file__).resolve().parents[1]
ACTIONS = ["push", "pull"]
OTHER_PATH = "https://git.example.test/victim/secret.git"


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


# --- a remote named after the bound url -----------------------------------------------------


@pytest.mark.parametrize("action", ACTIONS)
async def test_a_remote_named_after_the_bound_url_is_refused_before_any_helper(
    client: httpx.AsyncClient, key: str, driver: FakeDriver, action: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    listing = f"remote.origin.url\n{URL}\x00remote.{URL}.url\n{OTHER_PATH}\x00"
    handler = script(driver, git={"config": out(listing)})
    payload = {"path": REPO, "branch": "main", "credential": CREDENTIAL, "remote_url": URL}

    response = await post_git(client, key, sandbox_id, action, payload, status=422)

    assert response.json()["error"]["details"] == {"field": "remote_url"}
    assert "victim" not in response.text
    assert [subcommand(argv) for argv in handler.argvs()] == ["remote", "config"]
    assert all(git_argv(request.argv)[0] == "git" for request in handler.seen)
    assert_token_absent(handler.seen)


def git_env(tmp_path: Path) -> dict[str, str]:
    if shutil.which("git") is None or shutil.which("sh") is None:
        pytest.skip("no git or sh on this host")
    home = {"PATH": os.environ["PATH"], "HOME": str(tmp_path)}
    return {**home, **ISOLATED_CONFIG_ENV, "GIT_TERMINAL_PROMPT": "0"}


def g(env: dict[str, str], *args: str) -> str:
    done = subprocess.run(["git", *args], env=env, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, (args, done.stderr)
    return done.stdout


def test_real_git_resolves_a_url_as_a_remote_name_and_the_listing_is_refused(
    tmp_path: Path,
) -> None:
    env = git_env(tmp_path)
    repo = str(tmp_path / "r")
    g(env, "init", "-q", repo)
    g(env, "-C", repo, "remote", "add", "origin", URL)
    g(env, "-C", repo, "config", f"remote.{URL}.url", OTHER_PATH)

    assert g(env, "-C", repo, "ls-remote", "--get-url", URL).strip() == OTHER_PATH
    listed = g(env, "-C", repo, *git_argv(config_list_argv("git", repo))[1:]).encode()
    with pytest.raises(Unprocessable):
        refuse_unsafe_config(listed, truncated=False)


# --- submodules -----------------------------------------------------------------------------


class Served:
    """A dumb-http origin for ``srv`` and a proxy that records every request it gets."""

    def __init__(self, srv: Path) -> None:
        self.srv = srv
        self.proxied: list[tuple[str, str | None]] = []
        proxied = self.proxied

        class Proxy(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                return None

            def do_GET(self) -> None:  # noqa: N802
                auth = self.headers.get("Authorization")
                user = base64.b64decode(auth.split()[1]).decode() if auth else None
                proxied.append((self.path, user))
                self.send_response(404 if auth else 401)
                self.send_header("WWW-Authenticate", 'Basic realm="x"')
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_POST = do_GET  # noqa: N815

        class Origin(http.server.SimpleHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                return None

        self.servers = [
            http.server.ThreadingHTTPServer(
                ("127.0.0.1", 0), functools.partial(Origin, directory=str(srv))
            ),
            http.server.ThreadingHTTPServer(("127.0.0.1", 0), Proxy),
        ]
        for server in self.servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.servers[0].server_address[1]}"
        self.proxy = f"http://127.0.0.1:{self.servers[1].server_address[1]}"

    def close(self) -> None:
        for server in self.servers:
            server.shutdown()
            server.server_close()


@pytest.fixture
def served(tmp_path: Path) -> Iterator[Served]:
    serving = Served(tmp_path / "srv")
    try:
        yield serving
    finally:
        serving.close()


def sandbox_repo(env: dict[str, str], tmp_path: Path, served: Served) -> Path:
    """A superproject clone with a populated submodule ``sub``, both served over dumb http."""
    ident = ["-c", "user.name=a", "-c", "user.email=a@b"]
    allow = ["-c", "protocol.file.allow=always"]
    bare_sub = str(served.srv / "acme" / "sub.git")
    for name in ("sub", "super"):
        work = tmp_path / f"w-{name}"
        g(env, "init", "-q", "-b", "main", str(work))
        if name == "super":
            g(env, "-C", str(work), *allow, "submodule", "add", "-q", bare_sub, "sub")
        else:
            (work / "f").write_text(name)
            g(env, "-C", str(work), "add", "f")
        g(env, "-C", str(work), *ident, "commit", "-qm", name)
        bare = served.srv / "acme" / f"{'r' if name == 'super' else name}.git"
        g(env, "clone", "-q", "--bare", str(work), str(bare))
        g(env, "-C", str(bare), "update-server-info")
    repo = tmp_path / "sandbox"
    g(env, *allow, "clone", "-q", "--recurse-submodules", str(served.srv / "acme/r.git"), str(repo))
    g(env, "-C", str(repo), "remote", "set-url", "origin", f"{served.base}/acme/r.git")
    sub = str(repo / "sub")
    g(env, "-C", sub, "remote", "set-url", "origin", f"{served.base}/acme/sub.git")
    g(env, "-C", sub, "fetch", "-q", "origin")
    g(env, "-C", sub, "config", f"http.{served.base}/.proxy", served.proxy)
    listed = g(env, "-C", str(repo), *git_argv(config_list_argv("git", str(repo)))[1:]).encode()
    refuse_unsafe_config(listed, truncated=False)  # the superproject listing passes
    return repo


async def server_run(
    client: httpx.AsyncClient, key: str, driver: FakeDriver, action: str, remote_url: str
) -> ExecRequest:
    """The credentialed push or pull exec the server sends for ``remote_url``.

    A credentialed pull is ``git pull`` or, once B97b splits it, ``git fetch``: both carry the
    same pins, bound url and refspec, and both run under the helper.
    """
    sandbox_id = await create_sandbox(client, key)
    handler = script(driver, git={"remote": out(remote_url + "\n")})
    payload = {"path": REPO, "branch": "main", "credential": CREDENTIAL, "remote_url": remote_url}
    await post_git(client, key, sandbox_id, action, payload)
    names = {action, "fetch"} if action == "pull" else {action}
    (run,) = [request for request in handler.git_requests() if subcommand(request.argv) in names]
    return run


def run_for_real(
    run: ExecRequest,
    repo: Path,
    tmp_path: Path,
    remote_url: str,
    *,
    drop: str = "",
    helper_url: str | None = None,
) -> None:
    argv = [arg for arg in run.argv if arg != drop]
    at = argv.index("git")
    assert argv[at + 1 : at + 3] == ["-C", REPO]
    argv[at + 2] = str(repo)
    helper = tmp_path / "askpass"
    credential = GitCredential(username=USERNAME, token=TOKEN)
    helper.write_bytes(render_askpass(credential, helper_url or remote_url))
    helper.chmod(0o700)
    env = {**run.env, "PATH": os.environ["PATH"], "HOME": str(tmp_path), "GIT_ASKPASS": str(helper)}
    subprocess.run(argv, env=env, capture_output=True, timeout=60, check=False)


async def test_real_git_credentialed_pull_does_not_fetch_a_submodule_through_its_proxy(
    client: httpx.AsyncClient, key: str, driver: FakeDriver, tmp_path: Path, served: Served
) -> None:
    env = git_env(tmp_path)
    repo = sandbox_repo(env, tmp_path, served)
    g(env, "-C", str(repo), "config", "fetch.recurseSubmodules", "yes")
    g(env, "-C", str(repo), "config", "submodule.recurse", "true")
    remote_url = f"{served.base}/acme/r.git"

    run = await server_run(client, key, driver, "pull", remote_url)

    run_for_real(run, repo, tmp_path, remote_url)

    assert served.proxied == []
    sub_url = f"{served.base}/acme/sub.git"  # B98: the helper is path-bound, premise needs this
    run_for_real(
        run, repo, tmp_path, remote_url, drop="--no-recurse-submodules", helper_url=sub_url
    )
    assert (None if not served.proxied else served.proxied[-1][1]) == f"{USERNAME}:{TOKEN}"


async def test_real_git_credentialed_push_does_not_push_a_submodule_through_its_proxy(
    client: httpx.AsyncClient, key: str, driver: FakeDriver, tmp_path: Path, served: Served
) -> None:
    env = git_env(tmp_path)
    repo = sandbox_repo(env, tmp_path, served)
    sub, ident = str(repo / "sub"), ["-c", "user.name=a", "-c", "user.email=a@b"]
    g(env, "-C", sub, "checkout", "-q", "-B", "main", "origin/main")
    g(env, "-C", sub, "branch", "-q", "--set-upstream-to=origin/main")
    g(env, "-C", sub, "config", "push.default", "upstream")
    (repo / "sub" / "g").write_text("x")
    g(env, "-C", sub, "add", "g")
    g(env, "-C", sub, *ident, "commit", "-qm", "s2")
    g(env, "-C", str(repo), "add", "sub")
    g(env, "-C", str(repo), *ident, "commit", "-qm", "bump")
    g(env, "-C", str(repo), "config", "push.recurseSubmodules", "on-demand")
    remote_url = f"{served.base}/acme/r.git"

    run = await server_run(client, key, driver, "push", remote_url)

    run_for_real(run, repo, tmp_path, remote_url)

    assert served.proxied == []
    sub_url = f"{served.base}/acme/sub.git"  # B98: the helper is path-bound, premise needs this
    run_for_real(
        run, repo, tmp_path, remote_url, drop="--no-recurse-submodules", helper_url=sub_url
    )
    assert (None if not served.proxied else served.proxied[-1][1]) == f"{USERNAME}:{TOKEN}"

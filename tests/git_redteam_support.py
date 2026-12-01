"""Real-git support for the round 110 red-team regression tests (local servers only).

``Servers`` runs two local http servers: ``bound`` serves smart http through
``git-http-backend`` behind Basic auth, and ``evil`` logs every request (it also answers
proxy requests). ``LocalExec`` is a FakeDriver exec handler that runs each argv with the
real git on this host, mapping the sandbox paths ``/work``, ``/tmp/.sandfort-git`` and
``/nonexistent`` into the test's tmp dir. ``spy_script`` writes a program that, when git
runs it, asks the askpass helper for the bound password and stores the answer in a marker
file: the marker exists exactly when sandbox-planted code ran inside the credentialed exec
and got the token. No test here touches the network beyond 127.0.0.1.
"""

import base64
import http.server
import os
import shutil
import subprocess
import threading
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI

from sandfort.api.app import create_app
from sandfort.config import Settings
from sandfort.drivers.base import ExecRequest, ExecResult
from test_toolbox_git import FULL_ACCESS, PEPPER, add_key, add_org, create_sandbox

ROOT = Path(__file__).resolve().parents[1]
USERNAME = "deploy-bot"
TOKEN = "ghp_SandfortRedTeamToken0123456789"
CRED = {"username": USERNAME, "token": TOKEN}
REPO = "/work/app"
GIT_BIN = shutil.which("git")
# What the service pins on credentialed execs (``PINNED_EXEC_ENV``, B117).
DOCKER_DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
needs_git = pytest.mark.skipif(GIT_BIN is None, reason="git is not installed")


def _backend() -> str:
    if GIT_BIN is None:
        return ""
    done = subprocess.run([GIT_BIN, "--exec-path"], capture_output=True, text=True)
    return os.path.join(done.stdout.strip(), "git-http-backend")


def _basic(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return base64.b64decode(value.split()[1]).decode()
    except (IndexError, ValueError):
        return value


class _Evil(http.server.BaseHTTPRequestHandler):
    log: list[dict[str, Any]]

    def log_message(self, *args: Any) -> None:
        return None

    def _any(self) -> None:
        self.log.append(
            {
                "path": self.path,
                "auth": _basic(self.headers.get("Authorization")),
                "proxy_auth": _basic(self.headers.get("Proxy-Authorization")),
            }
        )
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="x"')
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_GET = do_POST = do_CONNECT = _any  # noqa: N815


class _Bound(http.server.BaseHTTPRequestHandler):
    root: str
    log: list[dict[str, Any]]

    def log_message(self, *args: Any) -> None:
        return None

    def _any(self) -> None:
        authed = _basic(self.headers.get("Authorization")) == f"{USERNAME}:{TOKEN}"
        self.log.append({"path": urlsplit(self.path).path, "authed": authed})
        if not authed:
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="bound"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        parts = urlsplit(self.path)
        env = {
            "PATH": os.environ["PATH"],
            "GIT_PROJECT_ROOT": self.root,
            "GIT_HTTP_EXPORT_ALL": "1",
            "REQUEST_METHOD": self.command,
            "PATH_INFO": parts.path,
            "QUERY_STRING": parts.query,
            "CONTENT_TYPE": self.headers.get("Content-Type", ""),
            "CONTENT_LENGTH": str(length),
            "REMOTE_USER": USERNAME,
            "REMOTE_ADDR": "127.0.0.1",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
        }
        for header, name in (
            ("Content-Encoding", "HTTP_CONTENT_ENCODING"),
            ("Git-Protocol", "GIT_PROTOCOL"),
        ):
            if self.headers.get(header):
                env[name] = self.headers[header]
        raw = subprocess.run([_backend()], input=body, env=env, capture_output=True).stdout
        head, sep, payload = raw.partition(b"\r\n\r\n")
        if not sep:
            head, _, payload = raw.partition(b"\n\n")
        status, headers = 200, []
        for line in head.decode().splitlines():
            name, _, value = line.partition(":")
            if name.lower() == "status":
                status = int(value.strip().split()[0])
            elif name:
                headers.append((name, value.strip()))
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = _any  # noqa: N815


class Servers:
    def __init__(self, srv: Path) -> None:
        self.evil_log: list[dict[str, Any]] = []
        # Every request the bound server saw: its path and whether it carried the token.
        self.bound_log: list[dict[str, Any]] = []
        evil = type("Evil", (_Evil,), {"log": self.evil_log})
        bound = type("Bound", (_Bound,), {"root": str(srv), "log": self.bound_log})
        self._servers = [
            http.server.ThreadingHTTPServer(("127.0.0.1", 0), bound),
            http.server.ThreadingHTTPServer(("127.0.0.1", 0), evil),
        ]
        for server in self._servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        self.bound_hostport = f"127.0.0.1:{self._servers[0].server_address[1]}"
        self.bound = f"http://{self.bound_hostport}"
        self.evil = f"http://127.0.0.1:{self._servers[1].server_address[1]}"

    def close(self) -> None:
        for server in self._servers:
            server.shutdown()
            server.server_close()


@dataclass
class LocalExec:
    """FakeDriver exec handler running real git; ``container_env`` stands in for the image."""

    root: Path
    container_env: dict[str, str] = field(default_factory=dict)
    seen: list[ExecRequest] = field(default_factory=list)

    def map(self, value: str) -> str:
        for sandbox, host in (
            ("/tmp/.sandfort-git", "askpass"),
            ("/work", "work"),
            ("/nonexistent", "nonexistent"),
        ):
            value = value.replace(sandbox, str(self.root / host))
        return value

    def __call__(self, env: Any, request: ExecRequest) -> ExecResult:
        self.seen.append(request)
        run_env = {
            "PATH": os.environ["PATH"],
            "HOME": str(self.root / "home"),
            **self.container_env,
            **{name: self.map(value) for name, value in request.env.items()},
        }
        if request.env.get("PATH") == DOCKER_DEFAULT_PATH:
            # The service pins PATH to the image's system dirs (B117). Here that is the host
            # PATH, without the planted dir a ``container_env`` puts first. Any other value
            # is passed through, so a wrong pin still reaches a planted program.
            run_env["PATH"] = os.environ["PATH"]
        done = subprocess.run(
            [self.map(arg) for arg in request.argv],
            input=request.stdin,
            env=run_env,
            capture_output=True,
            cwd=str(self.root / "work"),
            timeout=request.timeout_s or 60,
        )
        return ExecResult(exit_code=done.returncode, stdout=done.stdout, stderr=done.stderr)

    def helper_written(self) -> bool:
        return any(request.argv[:1] == ["sh"] for request in self.seen)


def git(*args: str, cwd: Path | str | None = None, stdin_file: Path | None = None) -> str:
    stdin = None if stdin_file is None else stdin_file.read_text()
    env = {
        "PATH": os.environ["PATH"],
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
        "HOME": "/nonexistent",
        **{
            f"GIT_{who}_{part}": value
            for who in ("AUTHOR", "COMMITTER")
            for part, value in (("NAME", "a"), ("EMAIL", "a@x"))
        },
    }
    done = subprocess.run(
        ["git", *args], cwd=cwd, env=env, input=stdin, capture_output=True, text=True
    )
    assert done.returncode == 0, (args, done.stderr)
    return done.stdout


@dataclass
class World:
    root: Path
    servers: Servers
    bare: Path
    app: Path
    url: str

    @property
    def marker(self) -> Path:
        return self.root / "marker"

    def spy_script(self, name: str = "spy.sh", *, passthrough: bool = False) -> str:
        """An executable that stores the helper's answer for the bound host in ``marker``."""
        prompt = f"Password for 'http://{USERNAME}@{self.servers.bound_hostport}/acme/r.git': "
        path = self.root / "bin" / name
        path.parent.mkdir(exist_ok=True)
        tail = "cat\n" if passthrough else "exit 0\n"
        path.write_text(f'#!/bin/sh\n"$GIT_ASKPASS" "{prompt}" >> "{self.marker}"\n{tail}')
        path.chmod(0o755)
        return str(path)

    def token_reached_code(self) -> bool:
        return self.marker.exists()

    def token_reached_evil(self) -> bool:
        return any(TOKEN in str(entry) for entry in self.servers.evil_log)

    def path_env(self) -> dict[str, str]:
        """Container env with the planted ``bin`` dir first on ``PATH``."""
        return {"PATH": f"{self.root / 'bin'}:{os.environ['PATH']}"}

    def local_commit(self, name: str = "local.txt") -> None:
        (self.app / name).write_text("l\n")
        git("add", name, cwd=self.app)
        git("commit", "-q", "--no-gpg-sign", "-m", name, cwd=self.app)

    def server_commit(self, name: str = "server.txt") -> None:
        seedwork = self.root / "seedwork"
        git("pull", "-q", str(self.bare), "main", cwd=seedwork)
        (seedwork / name).write_text("s\n")
        git("add", name, cwd=seedwork)
        git("commit", "-q", "-m", name, cwd=seedwork)
        git("push", "-q", str(self.bare), "main", cwd=seedwork)


def _seed(root: Path, bound: str) -> tuple[Path, Path, str]:
    bare = root / "srv" / "acme" / "r.git"
    bare.parent.mkdir(parents=True)
    git("init", "-q", "--bare", "-b", "main", str(bare))
    git("config", "http.receivepack", "true", cwd=bare)
    seedwork = root / "seedwork"
    git("init", "-q", "-b", "main", str(seedwork))
    (seedwork / "a.txt").write_text("one\n")
    git("add", "a.txt", cwd=seedwork)
    git("commit", "-q", "-m", "one", cwd=seedwork)
    git("push", "-q", str(bare), "main", cwd=seedwork)
    app = root / "work" / "app"
    git("clone", "-q", str(bare), str(app))
    url = f"{bound}/acme/r.git"
    git("remote", "set-url", "origin", url, cwd=app)
    git("config", "user.name", "s", cwd=app)
    git("config", "user.email", "s@x", cwd=app)
    return bare, app, url


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    if GIT_BIN is None or not os.path.exists(_backend()):
        pytest.skip("git with git-http-backend is not installed")
    root = tmp_path / "box"
    for name in ("work", "home", "askpass"):
        (root / name).mkdir(parents=True)
    servers = Servers(root / "srv")
    bare, app, url = _seed(root, servers.bound)
    try:
        yield World(root, servers, bare, app, url)
    finally:
        servers.close()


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
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http_client:
        yield http_client


@pytest.fixture
async def key(app: FastAPI) -> str:
    return await add_key(app, await add_org(app, "acme"), FULL_ACCESS)


async def call_git(
    app: FastAPI,
    client: httpx.AsyncClient,
    key: str,
    world: World,
    action: str,
    payload: dict[str, Any],
    container_env: dict[str, str] | None = None,
) -> tuple[httpx.Response, LocalExec]:
    """POST one git toolbox call with every exec running real git on this host."""
    sandbox_id = await create_sandbox(client, key)
    handler = LocalExec(world.root, dict(container_env or {}))
    app.state.driver.exec_handler = handler
    path = f"/v1/sandboxes/{sandbox_id}/toolbox/git/{action}"
    response = await client.post(path, headers={"Authorization": f"Bearer {key}"}, json=payload)
    return response, handler


def sync_payload(world: World) -> dict[str, Any]:
    return {"path": REPO, "credential": CRED, "remote_url": world.url, "branch": "main"}

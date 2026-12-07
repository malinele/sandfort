"""Shared fixtures and helpers of the git toolbox tests: FakeDriver, temp SQLite, httpx ASGI.

Daemon-free. Every git operation and every askpass helper step is an exec, so the FakeDriver
exec handler is scripted per test and records each request. Not a test module (no ``test_``
prefix): ``test_toolbox_git`` re-exports every name here, so the importers keep working.
Round 115 (B123b) moved this out of ``test_toolbox_git.py`` unchanged.
"""

import shutil
import subprocess
from collections.abc import AsyncIterator, Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI

from sandfort.api.app import create_app
from sandfort.api.schemas.toolbox_git import GitCredential
from sandfort.auth.api_keys import generate_api_key
from sandfort.config import Settings
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.org import ApiKey, Org, Scope
from sandfort.drivers.base import ExecRequest, ExecResult
from sandfort.drivers.fake import FakeDriver
from sandfort.ids import new_api_key_id, new_org_id
from sandfort.toolbox.git_credentials import (
    render_askpass,
)

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 10, 30, 12, 0, tzinfo=UTC)
PEPPER = "test-pepper"
BASE = "/v1/sandboxes"
FULL_ACCESS = frozenset({Scope.SANDBOXES_READ, Scope.SANDBOXES_WRITE, Scope.TOOLBOX})
USERNAME = "deploy-bot"
TOKEN = "ghp_SandfortUnitTestToken0123456789"
CREDENTIAL = {"username": USERNAME, "token": TOKEN}
URL = "https://git.example.test/acme/app.git"
REPO = "/work/app"
SHA = "0123456789abcdef0123456789abcdef01234567"
NO_PROMPT = {"GIT_TERMINAL_PROMPT": "0"}
NULL_CONFIG = {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}
NO_EDITOR = {"GIT_EDITOR": ":", "GIT_SEQUENCE_EDITOR": ":"}
# Every exec of a credentialed call (round 112, B117): system PATH, no loader injection.
PINNED_EXEC = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "LD_PRELOAD": "",
    "LD_LIBRARY_PATH": "",
    "LD_AUDIT": "",
}
BASE_URL = "https://git.example.test/"
# ``env -u`` for each git env name a credentialed exec must not inherit (rounds 110, 111).
ISOLATE = [
    "env",
    *(
        arg
        for name in (
            "GIT_CONFIG",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_PARAMETERS",
            "GIT_EXEC_PATH",
            "GIT_TEMPLATE_DIR",
            "GIT_ALLOW_PROTOCOL",
            "GIT_SSL_NO_VERIFY",
            "GIT_TRACE_REDACT",
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_COMMON_DIR",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            "GIT_INDEX_FILE",
            "GIT_NAMESPACE",
            "GIT_CEILING_DIRECTORIES",
            "GIT_DISCOVERY_ACROSS_FILESYSTEM",
            "GCONV_PATH",
            "LOCPATH",
            "NLSPATH",
            "LD_DEBUG_OUTPUT",
            "LD_BIND_NOW",
        )
        for arg in ("-u", name)
    ),
]
HARDENING = [
    "-c",
    "credential.helper=",
    *(
        arg
        for pin in (
            "core.hooksPath=/dev/null",
            "core.fsmonitor=false",
            "http.sslVerify=true",
            "http.proxy=",
            "core.alternateRefsCommand=",
            "commit.gpgSign=false",
            "tag.gpgSign=false",
            "push.gpgSign=false",
            "push.followTags=false",
            "push.pushOption=",
            "merge.verifySignatures=false",
            "gpg.program=/dev/null",
            "gpg.openpgp.program=/dev/null",
            "gpg.x509.program=/dev/null",
            "gpg.ssh.program=/dev/null",
            "gc.auto=0",
            "maintenance.auto=false",
            "transfer.bundleURI=false",
        )
        for arg in ("-c", pin)
    ),
]
TARGET_PINS = [
    "-c",
    f"credential.username={USERNAME}",
    "-c",
    "credential.useHttpPath=true",
    "-c",
    f"url.{BASE_URL}.insteadOf={BASE_URL}",
    "-c",
    "protocol.allow=never",
    "-c",
    "protocol.https.allow=always",
    "-c",
    "protocol.ext.allow=never",
    "-c",
    "protocol.file.allow=never",
    "-c",
    "protocol.ssh.allow=never",
    "-c",
    "protocol.git.allow=never",
]
# With ``remote_url`` git gets explicit refspecs for ``branch`` (round 112, B109).
BOUND_REFSPECS = {
    "push": "refs/heads/main:refs/heads/main",
    "pull": "+refs/heads/main:refs/remotes/origin/main",
}

type Outcome = ExecResult | Exception | Callable[[ExecRequest], ExecResult]


@pytest.fixture
async def app(tmp_path: Path) -> AsyncIterator[FastAPI]:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'git.db'}"
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    settings = Settings(driver="fake", database_url=url, api_key_pepper=PEPPER)
    application = create_app(settings)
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


async def add_org(app: FastAPI, slug: str) -> str:
    org = Org(id=new_org_id(), name=slug.title(), slug=slug, created_at=NOW)
    async with UnitOfWork(app.state.session_factory) as uow:
        await uow.orgs.add(org)
        await uow.commit()
    return org.id


async def add_key(app: FastAPI, org_id: str, scopes: frozenset[Scope]) -> str:
    generated = generate_api_key(PEPPER)
    stored = ApiKey(
        id=new_api_key_id(),
        org_id=org_id,
        name="ci",
        prefix=generated.prefix,
        secret_hash=generated.secret_hash,
        scopes=scopes,
        created_at=NOW,
    )
    async with UnitOfWork(app.state.session_factory) as uow:
        await uow.api_keys.add(stored)
        await uow.commit()
    return generated.key


@pytest.fixture
async def org_id(app: FastAPI) -> str:
    return await add_org(app, "acme")


@pytest.fixture
async def key(app: FastAPI, org_id: str) -> str:
    return await add_key(app, org_id, FULL_ACCESS)


def auth(key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}"}


async def call(
    client: httpx.AsyncClient, method: str, path: str, key: str, *, status: int, **kwargs: Any
) -> httpx.Response:
    response = await client.request(method, path, headers=auth(key), **kwargs)
    assert response.status_code == status, response.text
    assert response.json()["success"] is (status < 400)
    return response


def git_path(sandbox_id: str, action: str) -> str:
    return f"{BASE}/{sandbox_id}/toolbox/git/{action}"


async def post_git(
    client: httpx.AsyncClient,
    key: str,
    sandbox_id: str,
    action: str,
    payload: dict[str, Any],
    *,
    status: int = 200,
) -> httpx.Response:
    path = git_path(sandbox_id, action)
    return await call(client, "POST", path, key, status=status, json=payload)


async def create_sandbox(client: httpx.AsyncClient, key: str) -> str:
    response = await call(client, "POST", BASE, key, status=201, json={})
    sandbox_id: str = response.json()["data"]["id"]
    return sandbox_id


def out(text: str) -> ExecResult:
    return ExecResult(exit_code=0, stdout=text.encode())


def failed(stderr: str, exit_code: int = 128) -> ExecResult:
    return ExecResult(exit_code=exit_code, stderr=stderr.encode())


def git_argv(argv: Sequence[str]) -> list[str]:
    """``argv`` without a leading ``env -u <name>...`` prefix."""
    args = list(argv)
    if args[:1] == ["env"]:
        args = args[1:]
        while args[:1] == ["-u"]:
            args = args[2:]
    return args


def subcommand(argv: Sequence[str]) -> str:
    """The git subcommand after ``env -u`` and global ``-C <dir>`` / ``-c`` options."""
    args = git_argv(argv)[1:]
    while args[:1] in (["-C"], ["-c"]):
        args = args[2:]
    return args[0] if args else ""


class ScriptedExec:
    """FakeDriver exec handler: git outcomes by subcommand, helper outcomes by program name."""

    def __init__(
        self,
        git: Mapping[str, Outcome] | None = None,
        helpers: Mapping[str, Outcome] | None = None,
    ) -> None:
        # A credentialed push/pull first asks the repo which url its remote points at.
        self.git: dict[str, Outcome] = {"remote": out(URL), **(git or {})}
        self.helpers = dict(helpers or {})
        self.seen: list[ExecRequest] = []

    def __call__(self, env: Mapping[str, str], request: ExecRequest) -> ExecResult:
        self.seen.append(request)
        if git_argv(request.argv)[:1] == ["git"]:
            outcome = self.git.get(subcommand(request.argv), ExecResult(exit_code=0))
        else:
            outcome = self.helpers.get(request.argv[0], ExecResult(exit_code=0))
        if isinstance(outcome, Exception):
            raise outcome
        return outcome if isinstance(outcome, ExecResult) else outcome(request)

    def argvs(self) -> list[list[str]]:
        return [list(request.argv) for request in self.seen]

    def git_requests(self) -> list[ExecRequest]:
        return [request for request in self.seen if git_argv(request.argv)[:1] == ["git"]]


def script(
    driver: FakeDriver,
    git: Mapping[str, Outcome] | None = None,
    helpers: Mapping[str, Outcome] | None = None,
) -> ScriptedExec:
    handler = ScriptedExec(git, helpers)
    driver.exec_handler = handler
    return handler


# The git subcommands that carry a sync action's credentialed exec. A credentialed pull is one
# ``git pull`` today and a credentialed ``git fetch`` once the merge step runs without the helper
# (B97b), so the selection accepts both for ``pull``. ``push`` stays exactly ``push``.
SYNC_VERBS: dict[str, tuple[str, ...]] = {"push": ("push",), "pull": ("pull", "fetch")}


def sync_requests(handler: ScriptedExec, action: str) -> list[ExecRequest]:
    """The git execs of ``action`` that are the sync itself (not lookups, deletes or merges)."""
    verbs = SYNC_VERBS[action]
    return [request for request in handler.git_requests() if subcommand(request.argv) in verbs]


def leaking(request: ExecRequest) -> ExecResult:
    """A remote that echoes the token and helper path back on both streams."""
    helper = request.env.get("GIT_ASKPASS", "")
    text = f"remote: https://{USERNAME}:{TOKEN}@git.example.test {TOKEN} {helper}\n"
    return ExecResult(exit_code=0, stdout=text.encode(), stderr=text.encode())


def assert_token_absent(requests: Sequence[ExecRequest]) -> None:
    for request in requests:
        assert all(TOKEN not in part for part in request.argv)
        assert all(TOKEN not in value for value in request.env.values())


async def audit_events(app: FastAPI, org_id: str) -> list[Any]:
    async with UnitOfWork(app.state.session_factory) as uow:
        return list(await uow.audit.list(org_id, limit=200))


def stored_log_bytes(app: FastAPI) -> bytes:
    """Everything held by the in-process command log store (empty when never created)."""
    runtime = getattr(app.state, "session_runtime", None)
    if runtime is None:
        return b""
    logs = [log for bucket in runtime.logs._orgs.values() for log in bucket.logs.values()]
    return b"".join(chunk.data for log in logs for chunk in log.read(0).chunks)


def run_askpass(tmp_path: Path, credential: GitCredential, url: str, prompt: str) -> Any:
    shell = shutil.which("sh")
    if shell is None:
        pytest.skip("no sh on this host")
    helper = tmp_path / "askpass"
    helper.write_bytes(render_askpass(credential, url))
    return subprocess.run([shell, str(helper), prompt], capture_output=True, check=False)

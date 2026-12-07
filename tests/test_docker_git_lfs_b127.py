"""B127 on real git-lfs: a credentialed pull smudges without the credential (round 116).

Round 115 (B97b) splits a credentialed pull into ``git fetch`` under the askpass helper and a
merge after the helper is removed, so a Git LFS smudge runs with no credential in reach.
Round 113 had taught the helper to answer the LFS endpoint (``<path>/info/lfs``) of the bound
repository, a claim that was worked out from git-lfs's credential handling and never run.

Here a real sandbox on an image with git and git-lfs (``SANDFORT_TEST_LFS_IMAGE``, default
``sandfort-test-git-lfs:local``, built from ``tests/dockerfiles/git-lfs``) pulls through the API
from a private repository on the host. The server holds a pointer file and a private LFS
endpoint that answers only a request with the right basic credential, and it records every
request it gets:

1. the fetch carries the credential (an authenticated request on the git paths, and the
   fetched commit is in ``FETCH_HEAD``);
2. the smudge reaches the LFS endpoint without any ``Authorization`` header, so the pull
   answers 409 with git's error and the token is nowhere in the answer;
3. control: the same smudge with a credential the sandbox itself holds downloads the object,
   so the endpoint does serve a credentialed request and a variant of the pull that kept the
   credential through the smudge would end the pull with 200 and fail the checks of 2.

Skipped without a daemon, without the image locally (it is never built or pulled), or when
the host git has no ``git-http-backend``.
"""

import base64
import hashlib
import json
import os
import shutil
import subprocess
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

import test_docker_git as base
from sandfort.toolbox.git_credentials import ASKPASS_DIR
from test_docker_git import (
    BRANCH,
    CLONE_PATH,
    GIT_TOKEN,
    GIT_USER,
    REPO_NAME,
    auth,
    host_git,
    make_handler,
    post,
    seed_bare_repository,
    toolbox_path,
)

pytestmark = pytest.mark.docker

# Fixtures of the plain git test; ``image`` below replaces its image fixture by name.
app, client, http, started_sandbox = base.app, base.client, base.http, base.started_sandbox
IMAGE = os.environ.get("SANDFORT_TEST_LFS_IMAGE", "sandfort-test-git-lfs:local")
LFS_PATH = f"/{REPO_NAME}/info/lfs"
LFS_JSON = [("Content-Type", "application/vnd.git-lfs+json")]
PAYLOAD = b"B127 payload that only a credentialed LFS download may return\n"
OID = hashlib.sha256(PAYLOAD).hexdigest()
POINTER = f"version https://git-lfs.github.com/spec/v1\noid sha256:{OID}\nsize {len(PAYLOAD)}\n"
ASSET = "asset.bin"
ATTRIBUTES = "*.bin filter=lfs diff=lfs merge=lfs -text\n"
EXEC_TIMEOUT_S = 120
EXPECTED_AUTHORIZATION = "Basic " + base64.b64encode(f"{GIT_USER}:{GIT_TOKEN}".encode()).decode()
ASKPASS_SCRIPT = (
    '#!/bin/sh\ncase "$1" in Username*) echo "$B127_USER" ;; *) echo "$B127_TOKEN" ;; esac\n'
)


@dataclass(frozen=True)
class Seen:
    method: str
    path: str
    has_authorization: bool

    @property
    def is_lfs(self) -> bool:
        return self.path.startswith(LFS_PATH)


@dataclass
class LfsServer:
    port: int
    bare: Path
    home: Path
    seen: list[Seen] = field(default_factory=list)

    @property
    def url(self) -> str:
        return f"http://{base.HOST_GATEWAY}:{self.port}/{REPO_NAME}"

    def lfs_requests(self) -> list[Seen]:
        return [row for row in self.seen if row.is_lfs]

    def git_requests(self) -> list[Seen]:
        return [row for row in self.seen if not row.is_lfs]

    def head(self) -> str:
        return host_git(self.home, "--git-dir", str(self.bare), "rev-parse", f"refs/heads/{BRANCH}")

    def publish_pointer(self, work: Path) -> None:
        """Push a commit that adds ``.gitattributes`` and an LFS pointer file (no LFS needed)."""
        host_git(self.home, "clone", str(self.bare), str(work))
        (work / ".gitattributes").write_text(ATTRIBUTES)
        (work / ASSET).write_text(POINTER)
        host_git(self.home, "-C", str(work), "add", ".gitattributes", ASSET)
        host_git(self.home, "-C", str(work), "commit", "-m", "add an lfs pointer")
        host_git(self.home, "-C", str(work), "push", "origin", BRANCH)


def make_lfs_handler(
    bare: Path, backend: Path, home: Path, seen: list[Seen]
) -> type[BaseHTTPRequestHandler]:
    """The authenticated git handler plus a private LFS endpoint that records every request."""
    plain = make_handler(bare.parent, backend, home)

    class LfsHandler(plain):  # type: ignore[valid-type, misc]
        def _serve(self) -> None:
            path = self.path.partition("?")[0]
            supplied = self.headers.get("Authorization")
            seen.append(Seen(self.command, path, supplied is not None))
            if not path.startswith(LFS_PATH):
                super()._serve()
                return
            if not self._authorized(supplied):
                challenge = [("WWW-Authenticate", 'Basic realm="sandfort-lfs"')]
                self._reply(401, [*LFS_JSON, *challenge], b'{"message": "credentials needed"}')
            elif path == f"{LFS_PATH}/objects/batch":
                self._batch()
            elif path == f"{LFS_PATH}/objects/{OID}":
                self._reply(200, [("Content-Type", "application/octet-stream")], PAYLOAD)
            else:
                self._reply(404, LFS_JSON, b'{"message": "not found"}')

        def _authorized(self, supplied: str | None) -> bool:
            return supplied == EXPECTED_AUTHORIZATION

        def _batch(self) -> None:
            requested = json.loads(self._read_body() or b"{}")
            href = f"http://{self.headers.get('Host')}{LFS_PATH}/objects/{OID}"
            objects = [
                {
                    "oid": item["oid"],
                    "size": item["size"],
                    "actions": {
                        "download": {
                            "href": href,
                            "header": {"Authorization": EXPECTED_AUTHORIZATION},
                        }
                    },
                }
                for item in requested.get("objects", [])
            ]
            body = json.dumps({"transfer": "basic", "objects": objects}).encode()
            self._reply(200, LFS_JSON, body)

    return LfsHandler


@pytest.fixture
def image(client: Any) -> str:
    """The local test image. It is never built or pulled here: a missing tag skips."""
    try:
        client.images.get(IMAGE)
    except base.docker.errors.ImageNotFound:
        pytest.skip(f"image {IMAGE} is not available locally (see tests/dockerfiles/git-lfs)")
    return IMAGE


@pytest.fixture
def lfs_server(tmp_path: Path) -> Iterator[LfsServer]:
    if shutil.which("git") is None:
        pytest.skip("the host has no git")
    home = tmp_path / "home"
    home.mkdir()
    try:
        backend = Path(host_git(home, "--exec-path")) / "git-http-backend"
        bare = seed_bare_repository(tmp_path, home)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        pytest.skip(f"host git cannot prepare the test repository: {exc}")
    if not backend.exists():
        pytest.skip(f"the host git has no http-backend at {backend}")
    seen: list[Seen] = []
    server = ThreadingHTTPServer(("0.0.0.0", 0), make_lfs_handler(bare, backend, home, seen))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield LfsServer(port=int(server.server_address[1]), bare=bare, home=home, seen=seen)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


async def sandbox_exec(
    http: httpx.AsyncClient,
    key: str,
    sandbox_id: str,
    script: str,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    payload = {"argv": ["sh", "-c", script], "timeout_s": EXEC_TIMEOUT_S, "env": env or {}}
    return await post(http, key, toolbox_path(sandbox_id, "process", "execute"), payload)


async def clone_with_lfs_filter(
    http: httpx.AsyncClient, key: str, sandbox_id: str, server: LfsServer, work: Path
) -> None:
    """Clone the plain repository, switch the LFS filter on in it, then publish the pointer.

    The filter goes in before the pointer commit exists, so the clone itself smudges nothing.
    It lives in the repository config, because the service runs git with no global or system
    config.
    """
    credential = {"username": GIT_USER, "token": GIT_TOKEN}
    cloned = {"url": server.url, "path": CLONE_PATH, "credential": credential}
    await post(http, key, toolbox_path(sandbox_id, "git", "clone"), cloned)
    installed = await sandbox_exec(
        http, key, sandbox_id, f"cd {CLONE_PATH} && git lfs install --local --skip-repo"
    )
    assert installed["exit_code"] == 0, installed
    server.publish_pointer(work)


async def test_credentialed_pull_smudges_without_the_credential(
    lfs_server: LfsServer,
    app: FastAPI,
    http: httpx.AsyncClient,
    started_sandbox: tuple[str, str, str],
    tmp_path: Path,
) -> None:
    key, sandbox_id, ref = started_sandbox
    await base.require_host_reachable(app, ref, lfs_server.url)
    await clone_with_lfs_filter(http, key, sandbox_id, lfs_server, tmp_path / "publisher")
    lfs_server.seen.clear()

    pulled = await http.post(
        toolbox_path(sandbox_id, "git", "pull"),
        headers=auth(key),
        json={
            "path": CLONE_PATH,
            "remote": "origin",
            "branch": BRANCH,
            "credential": {"username": GIT_USER, "token": GIT_TOKEN},
            "remote_url": lfs_server.url,
        },
    )

    assert pulled.status_code == 409, pulled.text
    assert GIT_TOKEN not in pulled.text
    assert "git pull failed" in pulled.text
    assert "smudge" in pulled.text.lower()
    # 1. The fetch carried the credential and brought the pointer commit in.
    assert any(row.has_authorization for row in lfs_server.git_requests())
    fetched = await sandbox_exec(http, key, sandbox_id, f"git -C {CLONE_PATH} rev-parse FETCH_HEAD")
    assert fetched["stdout"].strip() == lfs_server.head()
    # 2. The smudge reached the private LFS endpoint, and never with an Authorization header.
    lfs = lfs_server.lfs_requests()
    assert lfs, "the smudge never reached the LFS endpoint, so the test proves nothing"
    assert [row for row in lfs if row.has_authorization] == []
    leftovers = await http.get(
        toolbox_path(sandbox_id, "fs", "list"), headers=auth(key), params={"path": ASKPASS_DIR}
    )
    assert leftovers.json()["data"]["entries"] == []


async def test_control_a_credential_in_reach_downloads_the_object(
    lfs_server: LfsServer,
    app: FastAPI,
    http: httpx.AsyncClient,
    started_sandbox: tuple[str, str, str],
    tmp_path: Path,
) -> None:
    """The endpoint serves a credentialed smudge, so the first test can fail for a variant."""
    key, sandbox_id, ref = started_sandbox
    await base.require_host_reachable(app, ref, lfs_server.url)
    await clone_with_lfs_filter(http, key, sandbox_id, lfs_server, tmp_path / "publisher")
    lfs_server.seen.clear()
    script = (
        f"printf '%s' '{ASKPASS_SCRIPT}' > /tmp/b127-askpass && chmod 755 /tmp/b127-askpass"
        f" && cd {CLONE_PATH} && git fetch -q origin {BRANCH}"
        f" && git merge -q --ff-only FETCH_HEAD && cat {ASSET}"
    )
    env = {
        "GIT_ASKPASS": "/tmp/b127-askpass",
        "GIT_TERMINAL_PROMPT": "0",
        "B127_USER": GIT_USER,
        "B127_TOKEN": GIT_TOKEN,
    }

    done = await sandbox_exec(http, key, sandbox_id, script, env)

    assert done["exit_code"] == 0, done
    assert done["stdout"] == PAYLOAD.decode()
    assert any(row.has_authorization for row in lfs_server.lfs_requests())

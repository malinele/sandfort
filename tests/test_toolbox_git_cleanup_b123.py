"""Round 115 (B123b): the helper-cleanup tests of the git toolbox, split out of
``test_toolbox_git``.

The askpass helper is removed whether the git exec fails, the driver raises, the install fails
or the removal itself fails, and an operation error always wins over a removal error.
"""

import httpx
import pytest

import git_toolbox_support as support
from git_toolbox_support import (
    CREDENTIAL,
    REPO,
    TOKEN,
    URL,
    USERNAME,
    create_sandbox,
    failed,
    git_argv,
    post_git,
    script,
)
from sandfort.api.schemas.toolbox_git import GitCredential
from sandfort.drivers.base import ExecRequest, ExecResult
from sandfort.drivers.errors import DriverError
from sandfort.drivers.fake import FakeDriver
from sandfort.toolbox.git_credentials import (
    REDACTED,
    ephemeral_askpass,
)

# Fixtures from the support module.
app, client, driver, key, org_id = (
    support.app,
    support.client,
    support.driver,
    support.key,
    support.org_id,
)


async def test_helper_is_removed_when_the_git_exec_fails(
    client: httpx.AsyncClient, key: str, driver: FakeDriver
) -> None:
    sandbox_id = await create_sandbox(client, key)

    def rejected(request: ExecRequest) -> ExecResult:
        helper = request.env["GIT_ASKPASS"]
        return failed(f"fatal: auth failed for 'https://{USERNAME}:{TOKEN}@h/' via {helper}")

    handler = script(driver, git={"push": rejected})

    payload = {"path": REPO, "branch": "main", "credential": CREDENTIAL, "remote_url": URL}

    response = await post_git(client, key, sandbox_id, "push", payload, status=409)

    helper = handler.git_requests()[-1].env["GIT_ASKPASS"]
    assert [git_argv(argv)[0] for argv in handler.argvs()] == [
        "git",
        "git",
        "git",  # B132: for-each-ref, the sweep's symref listing
        "git",  # B109: update-ref -d of the tracking ref, before the helper exists
        "mkdir",
        "sh",
        "git",
        "rm",
    ]
    assert handler.argvs()[-1] == ["rm", "-f", helper]
    assert TOKEN not in response.text and helper not in response.text
    assert REDACTED in response.json()["error"]["message"]


async def test_helper_is_removed_when_the_driver_raises(
    client: httpx.AsyncClient, key: str, driver: FakeDriver
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(driver, git={"clone": DriverError("connection reset by sandbox")})
    payload = {"url": URL, "path": REPO, "credential": CREDENTIAL}

    await post_git(client, key, sandbox_id, "clone", payload, status=502)

    assert [git_argv(argv)[0] for argv in handler.argvs()] == ["mkdir", "sh", "git", "rm"]


async def test_failed_install_runs_no_git_but_still_removes(
    client: httpx.AsyncClient, key: str, driver: FakeDriver
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(driver, helpers={"sh": failed("read-only file system", 1)})
    payload = {"path": REPO, "branch": "main", "credential": CREDENTIAL, "remote_url": URL}

    await post_git(client, key, sandbox_id, "pull", payload, status=502)

    programs = [git_argv(argv)[0] for argv in handler.argvs()]
    assert programs == ["git", "git", "git", "git", "mkdir", "sh", "rm"]  # B132 listing


async def test_cleanup_failure_after_success_is_reported(
    client: httpx.AsyncClient, key: str, driver: FakeDriver
) -> None:
    sandbox_id = await create_sandbox(client, key)
    script(driver, helpers={"rm": failed("device busy", 1)})
    payload = {"path": REPO, "branch": "main", "credential": CREDENTIAL, "remote_url": URL}

    response = await post_git(client, key, sandbox_id, "push", payload, status=502)

    assert response.json()["error"]["message"] == "could not remove the git credential helper"


class StubDriver:
    def __init__(self, failing: str | None = None) -> None:
        self.failing = failing
        self.seen: list[ExecRequest] = []

    async def exec(self, ref: str, request: ExecRequest) -> ExecResult:
        self.seen.append(request)
        return failed("nope", 1) if request.argv[0] == self.failing else ExecResult(exit_code=0)


@pytest.mark.parametrize("failing", [None, "rm"])
async def test_operation_error_wins_and_helper_removal_still_runs(failing: str | None) -> None:
    stub = StubDriver(failing)
    credential = GitCredential(username=USERNAME, token=TOKEN)

    with pytest.raises(RuntimeError, match="boom"):
        async with ephemeral_askpass(stub, "ref-1", credential, URL) as askpass:
            raise RuntimeError("boom")

    assert [request.argv[0] for request in stub.seen] == ["mkdir", "sh", "rm"]
    assert list(stub.seen[-1].argv) == ["rm", "-f", askpass.path]

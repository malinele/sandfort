"""Round 112 (B109): a push or pull against the bound url names its refs and keeps tracking right.

Git handed ``remote_url`` instead of a remote name has no fetch refspec for it. Before this
round a pull without ``branch`` merged the remote's default branch, a push without ``branch``
pushed whatever the repository's ``push.default`` chose, and neither updated
``refs/remotes/<remote>/*``, so ``git/status`` said ``ahead N`` after a successful push.

With ``remote_url`` the request must now name ``branch`` as a plain branch name (422 with
field ``branch`` before anything runs). A push sends ``refs/heads/<b>:refs/heads/<b>`` and,
after the helper is removed, the server runs
``git update-ref --no-deref refs/remotes/<remote>/<b> refs/heads/<b>``. A pull fetches
``+refs/heads/<b>:refs/remotes/<remote>/<b>``. A remote given as a url has no tracking ref.
Calls without ``remote_url`` are unchanged.

Real git on this host through the round 110 harness (127.0.0.1 only), FakeDriver argv checks
with the ``test_toolbox_git`` helpers. Units on ``sandfort.toolbox.git_refs`` are in
``tests/test_git_refs_units_r112.py``.
"""

from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

import git_redteam_support as support
from git_redteam_support import World, call_git, git, sync_payload
from sandfort.drivers.base import ExecRequest, ExecResult
from sandfort.drivers.fake import FakeDriver
from sandfort.toolbox.git_refs import SYMREF_FORMAT
from test_toolbox_git import (
    CREDENTIAL,
    HARDENING,
    ISOLATE,
    NO_PROMPT,
    NULL_CONFIG,
    PINNED_EXEC,
    REPO,
    TARGET_PINS,
    URL,
    create_sandbox,
    failed,
    post_git,
    script,
    subcommand,
)

app, client, key, world = support.app, support.client, support.key, support.world
ACTIONS = ["push", "pull"]
PUSH_REFSPEC = "refs/heads/main:refs/heads/main"
PULL_REFSPEC = "+refs/heads/main:refs/remotes/origin/main"
TRACKING = "refs/remotes/origin/main"
UPDATE_REF = ["update-ref", "--no-deref", "refs/remotes/origin/main", "refs/heads/main"]
NOT_BRANCH_NAMES = [
    "HEAD:main",
    "main:other",
    "+main",
    "refs/heads/main",
    "HEAD",
    "@",
    "a..b",
    "a b",
    "x.lock",
    "feature/x.lock",
    "feature/",
    "/main",
    "a//b",
    ".hidden",
    "a/.b",
    "a.",
    "a@{1}",
    "a~1",
    "a^",
    "a*",
    "a?",
    "a[b",
    "a\\b",
]


def bound(**extra: Any) -> dict[str, Any]:
    return {"path": REPO, "credential": CREDENTIAL, "remote_url": URL, "branch": "main", **extra}


def fake(app: FastAPI) -> FakeDriver:
    driver = app.state.driver
    assert isinstance(driver, FakeDriver)
    return driver


async def status_of(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World
) -> dict[str, Any]:
    response, _ = await call_git(app, client, key, world, "status", {"path": REPO})
    assert response.status_code == 200, response.text
    data: dict[str, Any] = response.json()["data"]
    return data


def rev(world: World, ref: str, cwd: Path | None = None) -> str:
    return git("rev-parse", "--verify", ref, cwd=cwd or world.app).strip()


# --- real git: tracking refs follow the call ------------------------------------------------


async def test_credentialed_push_leaves_status_in_sync(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World
) -> None:
    world.local_commit()

    response, _ = await call_git(app, client, key, world, "push", sync_payload(world))

    assert response.status_code == 200, response.text
    status = await status_of(app, client, key, world)
    assert status["ahead"] == 0
    assert status["behind"] == 0
    assert rev(world, "refs/remotes/origin/main") == rev(world, "main")
    assert rev(world, "main", world.bare) == rev(world, "main")


async def test_credentialed_pull_leaves_status_in_sync(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World
) -> None:
    world.server_commit()

    response, _ = await call_git(app, client, key, world, "pull", sync_payload(world))

    assert response.status_code == 200, response.text
    status = await status_of(app, client, key, world)
    assert status["ahead"] == 0
    assert status["behind"] == 0
    assert rev(world, "refs/remotes/origin/main") == rev(world, "main", world.bare)
    assert rev(world, "main") == rev(world, "main", world.bare)


async def test_push_replaces_a_planted_tracking_symref_without_following_it(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World
) -> None:
    git("branch", "victim", cwd=world.app)
    victim = rev(world, "victim")
    world.local_commit()
    git("symbolic-ref", "refs/remotes/origin/main", "refs/heads/victim", cwd=world.app)

    response, _ = await call_git(app, client, key, world, "push", sync_payload(world))

    assert response.status_code == 200, response.text
    assert rev(world, "victim") == victim
    assert rev(world, "refs/remotes/origin/main") == rev(world, "main")


@pytest.mark.parametrize("action", ACTIONS)
async def test_real_git_bound_call_without_branch_runs_nothing(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World, action: str
) -> None:
    payload = {k: v for k, v in sync_payload(world).items() if k != "branch"}

    response, handler = await call_git(app, client, key, world, action, payload)

    assert response.status_code == 422, response.text
    assert response.json()["error"]["details"] == {"field": "branch"}
    assert handler.seen == []


# --- FakeDriver: the exact argv -------------------------------------------------------------


async def test_push_names_the_branch_and_updates_tracking_after_the_helper_is_gone(
    app: FastAPI, client: httpx.AsyncClient, key: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(fake(app))

    await post_git(client, key, sandbox_id, "push", bound())

    head = [*ISOLATE, "git", "-C", REPO, *HARDENING]
    pushed = [*head, *TARGET_PINS, "push", "--no-recurse-submodules", URL, PUSH_REFSPEC]
    programs = [argv[0] if argv[0] != "env" else "git" for argv in handler.argvs()]
    assert programs == ["git", "git", "git", "git", "mkdir", "sh", "git", "rm", "git"]
    assert handler.argvs()[2] == [*head, "for-each-ref", SYMREF_FORMAT, "refs/remotes/"]  # B132
    # git 2.56+ updates the tracking ref during the push, through a symref (B109)
    assert handler.argvs()[3] == [*head, "update-ref", "--no-deref", "-d", TRACKING]
    assert handler.argvs()[6] == pushed
    assert handler.argvs()[-1] == [*head, *UPDATE_REF]
    assert handler.seen[-1].env == {**NO_PROMPT, **NULL_CONFIG, **PINNED_EXEC}


async def test_pull_deletes_the_tracking_ref_then_fetches_into_it(
    app: FastAPI, client: httpx.AsyncClient, key: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(fake(app))

    await post_git(client, key, sandbox_id, "pull", bound())

    head = [*ISOLATE, "git", "-C", REPO, *HARDENING]
    assert handler.argvs()[3] == [*head, "update-ref", "--no-deref", "-d", TRACKING]  # B120
    # since round 115 (B97b) the credentialed exec is ``git fetch`` with the old pull's pins and
    # refspec, and the merge or rebase after it runs with no helper (round 116, B97b-2)
    gits = [subcommand(request.argv) for request in handler.git_requests()]
    assert gits[:4] == ["remote", "config", "for-each-ref", "update-ref"]  # B132 listing
    assert gits[4] == "fetch"
    assert "pull" not in gits
    # nothing may rewrite the tracking ref after the sync, and no later git exec has the helper
    assert "update-ref" not in gits[5:]
    assert all("GIT_ASKPASS" not in request.env for request in handler.git_requests()[5:])
    pulled = [*head, *TARGET_PINS, "fetch"]
    assert handler.argvs()[6] == [*pulled, "--no-recurse-submodules", URL, PULL_REFSPEC]


# A credentialed pull runs as ``git fetch`` under the helper since round 115 (B97b).
SYNC_NAMES = {"push": {"push"}, "pull": {"fetch"}}


@pytest.mark.parametrize(
    ("action", "refspec"), [("push", PUSH_REFSPEC), ("pull", "refs/heads/main")]
)
async def test_a_url_given_as_remote_has_no_tracking_ref(
    app: FastAPI, client: httpx.AsyncClient, key: str, action: str, refspec: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(fake(app))

    await post_git(client, key, sandbox_id, action, bound(remote=URL))

    gits = [subcommand(request.argv) for request in handler.git_requests()]
    assert gits[:2] == ["config", "for-each-ref"]  # the B132 sweep finds nothing to delete
    assert gits[2] in SYNC_NAMES[action]  # no ``update-ref`` between the listing and the sync
    assert "update-ref" not in gits  # and none after it, so no tracking ref is made for a url
    if action == "push":
        assert gits == ["config", "for-each-ref", "push"]
    sync = handler.git_requests()[2]
    assert sync.argv[-2:] == [URL, refspec]


async def test_failed_tracking_update_answers_409_after_the_push(
    app: FastAPI, client: httpx.AsyncClient, key: str
) -> None:
    sandbox_id = await create_sandbox(client, key)

    def update_fails(request: ExecRequest) -> ExecResult:
        if "-d" in request.argv:  # the delete before the push succeeds
            return ExecResult(exit_code=0)
        return failed("fatal: cannot lock ref")

    handler = script(fake(app), git={"update-ref": update_fails})

    response = await post_git(client, key, sandbox_id, "push", bound(), status=409)

    error = response.json()["error"]
    assert error["details"]["reason"] == "operation_failed"
    assert error["message"].startswith("git update-ref failed")
    assert [argv[0] for argv in handler.argvs()][-2:] == ["rm", "env"]


# --- refused before anything runs -----------------------------------------------------------


@pytest.mark.parametrize("action", ACTIONS)
@pytest.mark.parametrize("credentialed", [True, False])
async def test_remote_url_without_branch_is_refused_before_any_exec(
    app: FastAPI, client: httpx.AsyncClient, key: str, action: str, credentialed: bool
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(fake(app))
    payload = {"path": REPO, "remote_url": URL}
    if credentialed:
        payload["credential"] = CREDENTIAL

    response = await post_git(client, key, sandbox_id, action, payload, status=422)

    assert response.json()["error"]["code"] == "UNPROCESSABLE"
    assert response.json()["error"]["details"] == {"field": "branch"}
    assert handler.seen == []


@pytest.mark.parametrize("branch", NOT_BRANCH_NAMES)
async def test_a_refspec_or_bad_name_as_branch_is_refused_before_any_exec(
    app: FastAPI, client: httpx.AsyncClient, key: str, branch: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(fake(app))

    response = await post_git(client, key, sandbox_id, "pull", bound(branch=branch), status=422)

    assert response.json()["error"]["details"] == {"field": "branch"}
    assert handler.seen == []


async def test_a_remote_name_that_is_no_ref_name_is_refused_with_remote_url(
    app: FastAPI, client: httpx.AsyncClient, key: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(fake(app))

    response = await post_git(client, key, sandbox_id, "push", bound(remote="a b"), status=422)

    assert response.json()["error"]["details"] == {"field": "remote"}
    assert handler.seen == []


@pytest.mark.parametrize("action", ACTIONS)
async def test_by_name_without_remote_url_or_branch_is_unchanged(
    app: FastAPI, client: httpx.AsyncClient, key: str, action: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(fake(app))

    await post_git(client, key, sandbox_id, action, {"path": REPO})

    assert handler.argvs() == [["git", "-C", REPO, action, "origin"]]

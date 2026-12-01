"""Round 113 (B120): a pull does not fetch through a tracking ref that is a symbolic ref.

A pull with ``remote_url`` and a named remote fetches
``+refs/heads/<b>:refs/remotes/<remote>/<b>`` (round 112). Sandbox code could make that
tracking ref a symbolic ref to another branch (``git symbolic-ref refs/remotes/origin/main
refs/heads/victim``), and git 2.39 then force-moves the branch the symref names. Before the
fetch the service now deletes the tracking ref without following it
(``git update-ref --no-deref -d``), in an exec of its own that holds no credential, so the
fetch always creates a regular ref. This is done ahead of the fetch/merge split (B97), which
need not repeat it. A call by url, or without ``remote_url``, has no tracking ref.

Real git on this host through the round 110 harness, units on the argv builder.
"""

import httpx
import pytest
from fastapi import FastAPI

import git_redteam_support as support
from git_redteam_support import World, call_git, git, sync_payload
from sandfort.toolbox.git_refs import SyncTarget
from test_toolbox_git import (
    HARDENING,
    ISOLATE,
    NO_PROMPT,
    NULL_CONFIG,
    PINNED_EXEC,
    REPO,
    URL,
    create_sandbox,
    post_git,
    script,
)
from test_toolbox_git_refs_r112 import bound, fake

app, client, key, world = support.app, support.client, support.key, support.world
TRACKING = "refs/remotes/origin/main"
DELETE_REF = ["update-ref", "--no-deref", "-d", TRACKING]


async def test_a_planted_tracking_symref_does_not_move_the_branch_it_names(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World
) -> None:
    git("branch", "victim", cwd=world.app)
    victim = git("rev-parse", "victim", cwd=world.app).strip()
    world.server_commit()
    git("symbolic-ref", TRACKING, "refs/heads/victim", cwd=world.app)

    response, _ = await call_git(app, client, key, world, "pull", sync_payload(world))

    assert response.status_code == 200, response.text
    assert git("rev-parse", "victim", cwd=world.app).strip() == victim
    assert git("symbolic-ref", "--short", "-q", "HEAD", cwd=world.app).strip() == "main"
    probe = git("for-each-ref", "--format=%(symref)", TRACKING, cwd=world.app)
    assert probe.strip() == ""  # a regular ref now
    assert git("rev-parse", TRACKING, cwd=world.app) == git("rev-parse", "main", cwd=world.bare)


async def test_a_pull_without_a_planted_symref_still_updates_tracking(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World
) -> None:
    world.server_commit()

    response, _ = await call_git(app, client, key, world, "pull", sync_payload(world))

    assert response.status_code == 200, response.text
    assert git("rev-parse", TRACKING, cwd=world.app) == git("rev-parse", "main", cwd=world.bare)


def test_tracking_delete_argv_only_for_a_named_remote_with_remote_url() -> None:
    named = SyncTarget("origin", "main", None, URL)

    expected = [*ISOLATE, "git", "-C", REPO, *HARDENING, *DELETE_REF]
    assert named.tracking_delete_argv("pull", REPO) == expected
    assert named.tracking_delete_argv("push", REPO) == expected  # git 2.56+ push (B109)
    for action in ("push", "pull"):
        assert SyncTarget(URL, "main", None, URL).tracking_delete_argv(action, REPO) is None
        assert SyncTarget("origin", "main", None, None).tracking_delete_argv(action, REPO) is None


@pytest.mark.parametrize("action", ["push", "pull"])
async def test_the_tracking_delete_exec_runs_with_the_pinned_listing_env_and_no_askpass(
    app: FastAPI, client: httpx.AsyncClient, key: str, action: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(fake(app))

    await post_git(client, key, sandbox_id, action, bound())

    deletes = [request for request in handler.seen if request.argv[-4:] == DELETE_REF]
    assert len(deletes) == 1
    # No credential (no GIT_ASKPASS), no prompt, the isolated config and the pinned PATH and
    # empty loader names: the same env as the config-check exec.
    assert deletes[0].env == {**NO_PROMPT, **NULL_CONFIG, **PINNED_EXEC}
    assert deletes[0].env["LD_PRELOAD"] == ""

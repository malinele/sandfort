"""Round 113 (B116): a submodule checkout cannot be pushed or pulled with a credential.

A submodule checkout has a ``.git`` file that points at ``<super>/.git/modules/<name>``, and
that git dir's config sets ``core.worktree``. The config guard refuses ``core.worktree`` on a
credentialed push or pull (it can point git at a work tree of the sandbox's choice, and the
listing drops values so the guard cannot tell an in-repo path from another one), so
``path`` set to a submodule checkout always answers 422. Decision (round 113): the refusal
stays and is documented, and the 422 message names this case so the caller is not left
guessing. A call without a credential, and the superproject itself, are not affected.

Real git on this host with a real submodule, through the round 110 harness (127.0.0.1 only).
"""

import httpx
from fastapi import FastAPI

import git_redteam_support as support
from git_redteam_support import REPO, World, call_git, git, sync_payload
from sandfort.toolbox.git_config_guard import UNSAFE_CONFIG_MESSAGE

app, client, key, world = support.app, support.client, support.key, support.world
SUBMODULE = f"{REPO}/sub"


def _add_submodule(world: World) -> None:
    allow = ["-c", "protocol.file.allow=always"]
    git(*allow, "submodule", "add", "-q", str(world.bare), "sub", cwd=world.app)
    git("commit", "-q", "-m", "add submodule", cwd=world.app)
    git("config", "pull.rebase", "false", cwd=world.app)
    git("remote", "set-url", "origin", world.url, cwd=world.app / "sub")


async def test_a_credentialed_pull_in_a_submodule_checkout_is_refused_and_says_why(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World
) -> None:
    _add_submodule(world)
    world.server_commit()
    modules_config = git("config", "--get", "core.worktree", cwd=world.app / "sub").strip()
    assert modules_config, "premise: the submodule's git dir sets core.worktree"

    response, handler = await call_git(
        app, client, key, world, "pull", {**sync_payload(world), "path": SUBMODULE}
    )

    assert response.status_code == 422, response.text
    error = response.json()["error"]
    assert error["details"] == {"field": "remote_url"}
    assert "submodule" in error["message"]
    assert not handler.helper_written()
    assert not world.token_reached_evil()


async def test_the_superproject_with_a_submodule_is_still_served(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World
) -> None:
    _add_submodule(world)
    world.server_commit()

    response, _ = await call_git(app, client, key, world, "pull", sync_payload(world))

    assert response.status_code == 200, response.text


def test_the_refusal_message_names_the_submodule_limit_and_keeps_the_rest() -> None:
    assert "submodule checkout" in UNSAFE_CONFIG_MESSAGE
    assert "core.worktree" not in UNSAFE_CONFIG_MESSAGE  # the answer never names a key
    assert "hook" in UNSAFE_CONFIG_MESSAGE
    assert "bundle settings" in UNSAFE_CONFIG_MESSAGE

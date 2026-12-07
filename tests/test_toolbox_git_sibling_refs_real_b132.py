"""B132 with real git on this host (round 110 harness, 127.0.0.1 only, skips without git).

A second remote ``y`` has the same url as ``origin`` and the sandbox turned its tracking ref
``refs/remotes/y/main`` into a symref to ``refs/heads/other``. Git 2.56 and newer would follow
that symref during a push to the bound url and move ``other``. The host git is older (2.39
when this was written), so these tests prove the deletion, not the 2.56 follow: after a
credentialed push or pull the symref is gone, ``other`` did not move, and the symrefs of
unrelated remotes under ``refs/remotes/`` are gone too (``origin/HEAD`` included).
"""

import subprocess
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI

import git_redteam_support as support
from git_redteam_support import World, call_git, git, needs_git, sync_payload

app, client, key, world = support.app, support.client, support.key, support.world
pytestmark = needs_git


def rev(world: World, ref: str, cwd: Path | None = None) -> str:
    return git("rev-parse", "--verify", ref, cwd=cwd or world.app).strip()


def has_ref(world: World, ref: str) -> bool:
    done = subprocess.run(
        ["git", "-C", str(world.app), "show-ref", "--verify", "-q", ref], check=False
    )
    return done.returncode == 0


def is_symref(world: World, ref: str) -> bool:
    done = subprocess.run(
        ["git", "-C", str(world.app), "symbolic-ref", "-q", ref],
        capture_output=True,
        check=False,
    )
    return done.returncode == 0


def plant(world: World) -> str:
    """Remote ``y`` with the bound url and a planted symref; returns ``other``'s sha."""
    git("branch", "other", cwd=world.app)
    other = rev(world, "other")
    git("remote", "add", "y", world.url, cwd=world.app)
    git("symbolic-ref", "refs/remotes/y/main", "refs/heads/other", cwd=world.app)
    git("symbolic-ref", "refs/remotes/z/feature", "refs/heads/other", cwd=world.app)
    assert is_symref(world, "refs/remotes/y/main")
    assert is_symref(world, "refs/remotes/origin/HEAD")  # the clone made it
    return other


@pytest.mark.parametrize("action", ["push", "pull"])
async def test_a_credentialed_call_removes_the_planted_sibling_symref(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World, action: str
) -> None:
    other = plant(world)
    if action == "push":
        world.local_commit()
    else:
        world.server_commit()

    response, _ = await call_git(app, client, key, world, action, sync_payload(world))

    assert response.status_code == 200, response.text
    assert rev(world, "other") == other
    assert not has_ref(world, "refs/remotes/y/main")
    assert not is_symref(world, "refs/remotes/y/main")
    assert not has_ref(world, "refs/remotes/z/feature")
    assert not is_symref(world, "refs/remotes/origin/HEAD")
    assert rev(world, "refs/remotes/origin/main") == rev(world, "main", world.bare)
    assert rev(world, "main") == rev(world, "main", world.bare)


@pytest.mark.parametrize("action", ["push", "pull"])
@pytest.mark.parametrize(
    ("name", "target"),
    [("-x", "refs/heads/other"), ("+x", "refs/heads/other"), ("refs/x", "refs/heads/nothere")],
)
async def test_a_sibling_named_with_a_sign_or_refs_loses_its_symref_even_dangling(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World, action: str, name: str,
    target: str,
) -> None:
    git("branch", "other", cwd=world.app)
    other = rev(world, "other")
    git("config", f"remote.{name}.url", world.url, cwd=world.app)
    git("config", f"remote.{name}.fetch", f"+refs/heads/*:refs/remotes/{name}/*", cwd=world.app)
    git("symbolic-ref", f"refs/remotes/{name}/main", target, cwd=world.app)
    assert is_symref(world, f"refs/remotes/{name}/main")
    world.local_commit() if action == "push" else world.server_commit()

    response, _ = await call_git(app, client, key, world, action, sync_payload(world))

    assert response.status_code == 200, response.text
    assert not is_symref(world, f"refs/remotes/{name}/main")
    assert not has_ref(world, f"refs/remotes/{name}/main")
    assert rev(world, "other") == other
    assert not has_ref(world, "refs/heads/nothere")


async def test_a_plain_sibling_tracking_ref_is_deleted_and_others_are_kept(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World
) -> None:
    git("remote", "add", "y", f"{world.url}/", cwd=world.app)
    git("remote", "add", "far", "http://127.0.0.1:9/other/r.git", cwd=world.app)
    git("update-ref", "refs/remotes/y/main", "HEAD", cwd=world.app)
    git("update-ref", "refs/remotes/y/keep", "HEAD", cwd=world.app)
    git("update-ref", "refs/remotes/far/main", "HEAD", cwd=world.app)
    world.local_commit()

    response, _ = await call_git(app, client, key, world, "push", sync_payload(world))

    assert response.status_code == 200, response.text
    assert not has_ref(world, "refs/remotes/y/main")
    assert has_ref(world, "refs/remotes/y/keep")  # another branch of the sibling
    assert has_ref(world, "refs/remotes/far/main")  # another repository
    assert rev(world, "main", world.bare) == rev(world, "main")


async def test_an_uncredentialed_push_does_not_sweep(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World
) -> None:
    git("symbolic-ref", "refs/remotes/z/feature", "refs/heads/main", cwd=world.app)
    payload = {k: v for k, v in sync_payload(world).items() if k != "credential"}

    response, handler = await call_git(app, client, key, world, "push", payload)

    assert response.status_code == 409, response.text  # the bound server wants the token
    assert is_symref(world, "refs/remotes/z/feature")
    assert all("for-each-ref" not in request.argv for request in handler.seen)

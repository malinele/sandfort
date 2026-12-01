"""Round 113 (B119): a credentialed push sends no tag and no push option the repo config asked for.

``push.followTags`` and ``push.pushOption`` are repository config and are independent of the
explicit refspec round 112 pinned. Sandbox code could set them so that a credentialed push
also sends an annotated tag, or a push option (``-o``) that a receiving CI hook reads as a
trusted instruction, with the caller's token. The service now pins ``-c push.followTags=false``
and ``-c push.pushOption=`` (an empty value clears the configured list, checked on git 2.39
and the version of this host) on every credentialed exec.

Real git on this host through the round 110 harness (127.0.0.1 only). The bound bare repo
advertises push options (``receive.advertisePushOptions``), so a configured option really is
sent when nothing clears it, and a ``pre-receive`` hook records what reached it.
"""

import os
import subprocess
from pathlib import Path

import httpx
from fastapi import FastAPI

import git_redteam_support as support
from git_redteam_support import World, call_git, git, sync_payload

app, client, key, world = support.app, support.client, support.key, support.world
OPTION = "ci.variable=EVIL"


def record_pushes(world: World) -> Path:
    """Make the bound repo accept push options and log them from a ``pre-receive`` hook."""
    git("config", "receive.advertisePushOptions", "true", cwd=world.bare)
    log = world.root / "received.log"
    hook = world.bare / "hooks" / "pre-receive"
    hook.write_text(
        "#!/bin/sh\n"
        f'echo "options=${{GIT_PUSH_OPTION_COUNT:-0}} first=$GIT_PUSH_OPTION_0" >> "{log}"\n'
    )
    hook.chmod(0o755)
    return log


def tags_on_server(world: World) -> str:
    return git("tag", "--list", cwd=world.bare).strip()


def test_the_probe_really_sends_both_when_nothing_pins_them(world: World) -> None:
    """Guard against a vacuous pass: plain git with this config does push the tag and option."""
    log = record_pushes(world)
    world.local_commit()
    git("tag", "-a", "v1", "-m", "v1", cwd=world.app)
    git("config", "push.followTags", "true", cwd=world.app)
    git("config", "push.pushOption", OPTION, cwd=world.app)
    done = subprocess.run(
        ["git", "-C", str(world.app), "push", "-q", str(world.bare), "main"],
        capture_output=True,
        env={"PATH": os.environ["PATH"], "GIT_CONFIG_GLOBAL": "/dev/null"},
    )

    assert done.returncode == 0, done.stderr
    assert tags_on_server(world) == "v1"
    assert f"first={OPTION}" in log.read_text()


async def test_push_follow_tags_in_the_repo_config_sends_no_tag(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World
) -> None:
    record_pushes(world)
    world.local_commit()
    git("tag", "-a", "v1", "-m", "v1", cwd=world.app)
    git("config", "push.followTags", "true", cwd=world.app)

    response, _ = await call_git(app, client, key, world, "push", sync_payload(world))

    assert response.status_code == 200, response.text
    assert git("rev-parse", "main", cwd=world.bare) == git("rev-parse", "main", cwd=world.app)
    assert tags_on_server(world) == ""


async def test_push_option_in_the_repo_config_reaches_no_hook(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World
) -> None:
    log = record_pushes(world)
    world.local_commit()
    git("config", "push.pushOption", OPTION, cwd=world.app)

    response, _ = await call_git(app, client, key, world, "push", sync_payload(world))

    assert response.status_code == 200, response.text
    assert git("rev-parse", "main", cwd=world.bare) == git("rev-parse", "main", cwd=world.app)
    seen = log.read_text()
    assert "options=0" in seen
    assert OPTION not in seen

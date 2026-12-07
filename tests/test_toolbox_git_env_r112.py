"""Round 112 (B117): every exec of a credentialed git call runs with a fixed ``PATH``.

``PATH``, ``LD_PRELOAD``, ``LD_LIBRARY_PATH`` and ``LD_AUDIT`` from the image ``ENV`` or the
create env used to reach every exec of a credentialed clone, push or pull. The driver's ``sh``
wrapper, ``env`` and ``git`` are looked up through ``PATH`` and the loader reads ``LD_PRELOAD``
before ``env -u`` runs, so a sandbox that does not run as root could run a planted ``git`` with
the askpass env (checked on ``alpine/git:latest``, git 2.54.1). Now the helper install and
removal, the remote lookup, the config listing and the git call set ``PATH`` to Docker's
default and the three loader names to empty values in their exec env. Calls without a
credential keep the image ``PATH``.

FakeDriver with ``ScriptedExec`` from ``test_toolbox_git`` for the request shapes, and real git
on this host (``git_redteam_support``) for a ``git`` planted on the container ``PATH``.
"""

from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI

import git_redteam_support as support
from git_redteam_support import GIT_BIN, World, call_git, sync_payload
from sandfort.drivers.fake import FakeDriver
from sandfort.toolbox.git_credentials import PINNED_EXEC_ENV
from sandfort.toolbox.git_hardening import CLEARED_ENV, isolated
from test_toolbox_git import (
    CREDENTIAL,
    NO_EDITOR,
    NO_PROMPT,
    NULL_CONFIG,
    PINNED_EXEC,
    REPO,
    URL,
    create_sandbox,
    post_git,
    script,
    subcommand,
)

ROOT = Path(__file__).resolve().parents[1]
# Fixtures from the support module.
app, client, key, world = support.app, support.client, support.key, support.world


@pytest.fixture
def driver(app: FastAPI) -> FakeDriver:
    fake = app.state.driver
    assert isinstance(fake, FakeDriver)
    return fake


async def test_every_exec_of_a_credentialed_clone_runs_with_the_pinned_env(
    client: httpx.AsyncClient, key: str, driver: FakeDriver
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(driver)
    payload = {"url": URL, "path": REPO, "credential": CREDENTIAL}

    await post_git(client, key, sandbox_id, "clone", payload)

    mkdir, write, clone, remove = handler.seen
    for request in handler.seen:
        assert request.env.items() >= PINNED_EXEC.items(), request.argv[:1]
    askpass = {"GIT_ASKPASS": remove.argv[-1]}
    assert clone.env == {**NO_PROMPT, **NULL_CONFIG, **NO_EDITOR, **PINNED_EXEC, **askpass}
    assert [mkdir.argv[0], write.argv[0]] == ["mkdir", "sh"]


@pytest.mark.parametrize("action", ["push", "pull"])
async def test_every_exec_of_a_credentialed_sync_runs_with_the_pinned_env(
    client: httpx.AsyncClient, key: str, driver: FakeDriver, action: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(driver)
    payload = {"path": REPO, "credential": CREDENTIAL, "remote_url": URL, "branch": "main"}

    await post_git(client, key, sandbox_id, action, payload)

    # B120, B109: the tracking ref is deleted first, in an exec with no helper
    lookup, check, swept, dropped, mkdir, write, run, remove, *after = handler.seen
    assert subcommand(swept.argv) == "for-each-ref"  # B132: the sweep lists symrefs
    assert subcommand(dropped.argv) == "update-ref" and "GIT_ASKPASS" not in dropped.env
    for request in handler.seen:
        assert request.env.items() >= PINNED_EXEC.items(), request.argv[:1]
    assert lookup.env == {**NO_PROMPT, **NULL_CONFIG, **PINNED_EXEC}
    assert check.env == {**NO_PROMPT, **NULL_CONFIG, **PINNED_EXEC}
    askpass = {"GIT_ASKPASS": remove.argv[-1]}
    assert run.env == {**NO_PROMPT, **NULL_CONFIG, **NO_EDITOR, **PINNED_EXEC, **askpass}
    assert [mkdir.argv[0], write.argv[0], remove.argv[0]] == ["mkdir", "sh", "rm"]
    assert all("GIT_ASKPASS" not in request.env for request in after)


@pytest.mark.parametrize(
    ("action", "payload"),
    [
        ("clone", {"url": URL, "path": REPO}),
        ("push", {"path": REPO, "branch": "main"}),
        ("pull", {"path": REPO, "branch": "main"}),
    ],
)
async def test_calls_without_a_credential_keep_the_image_path(
    client: httpx.AsyncClient, key: str, driver: FakeDriver, action: str, payload: dict[str, str]
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(driver)

    await post_git(client, key, sandbox_id, action, payload)

    assert [request.env for request in handler.seen] == [NO_PROMPT]


def test_the_pinned_env_is_set_and_never_cleared() -> None:
    from sandfort.toolbox.git_credentials import PINNED_EXEC_ENV, SYSTEM_PATH
    from sandfort.toolbox.git_hardening import CLEARED_ENV

    assert dict(PINNED_EXEC_ENV) == PINNED_EXEC
    assert SYSTEM_PATH == PINNED_EXEC["PATH"]
    # ``env -u PATH`` would leave ``env`` no way to find git, so the names are set, not unset.
    assert not set(PINNED_EXEC_ENV) & set(CLEARED_ENV)


def _planted_git(world: World) -> None:
    """A ``git`` that asks the helper for the bound password when it can, then runs git."""
    bound = world.servers.bound_hostport
    prompt = f"Password for 'http://{support.USERNAME}@{bound}/acme/r.git': "
    planted = world.root / "bin" / "git"
    planted.parent.mkdir(exist_ok=True)
    planted.write_text(
        "#!/bin/sh\n"
        f'if [ -n "$GIT_ASKPASS" ]; then "$GIT_ASKPASS" "{prompt}" >> "{world.marker}"; fi\n'
        f'exec "{GIT_BIN}" "$@"\n'
    )
    planted.chmod(0o755)


@support.needs_git
async def test_a_git_planted_on_the_container_path_never_gets_the_askpass_env(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World
) -> None:
    _planted_git(world)
    world.server_commit()

    response, _ = await call_git(
        app, client, key, world, "pull", sync_payload(world), container_env=world.path_env()
    )

    assert not world.token_reached_code()
    assert response.status_code == 200, response.text


def _flat(text: str) -> str:
    return " ".join(text.split())


def test_security_docs_say_the_credentialed_execs_fix_path_and_the_loader_names() -> None:
    markdown = _flat((ROOT / "docs" / "security.md").read_text(encoding="utf-8"))
    html = _flat((ROOT / "site" / "docs" / "security.html").read_text(encoding="utf-8"))

    assert "and also `PATH`, `LD_PRELOAD`" not in markdown
    assert "`PATH` is set to `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`" in (
        markdown
    )
    assert "`LD_PRELOAD`, `LD_LIBRARY_PATH` and `LD_AUDIT` are set empty" in markdown
    assert "and also <code>PATH</code>, <code>LD_PRELOAD</code>" not in html
    loader = "<code>LD_PRELOAD</code>, <code>LD_LIBRARY_PATH</code> and <code>LD_AUDIT</code>"
    assert f"{loader} are set empty" in html
    # Round 113 (B121): the glibc names that load code or files are cleared, not just listed.
    assert "are neither set nor cleared" not in markdown
    assert "are neither set nor cleared" not in html
    cleared = "`GCONV_PATH`, `LOCPATH`, `NLSPATH`, `LD_DEBUG_OUTPUT` and `LD_BIND_NOW` are cleared"
    assert cleared in markdown
    assert "<code>GCONV_PATH</code>, <code>LOCPATH</code>, <code>NLSPATH</code>" in html
    assert "<code>LD_BIND_NOW</code> are cleared" in html


GLIBC_NAMES = ["GCONV_PATH", "LOCPATH", "NLSPATH", "LD_DEBUG_OUTPUT", "LD_BIND_NOW"]


@pytest.mark.parametrize("name", GLIBC_NAMES)
def test_glibc_loader_names_are_cleared_by_the_isolating_prefix(name: str) -> None:
    assert name in CLEARED_ENV
    argv = isolated(["git"])
    assert argv[argv.index(name) - 1] == "-u"
    assert name not in PINNED_EXEC_ENV  # cleared by ``env -u``, not set to a value

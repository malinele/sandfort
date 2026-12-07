"""``/v1/sandboxes/{id}/toolbox/git``: FakeDriver, temp SQLite, httpx ASGI transport.

Daemon-free. Every git operation and every askpass helper step is an exec, so the FakeDriver
exec handler is scripted per test and records each request: tests assert the exact argv,
that ``GIT_ASKPASS`` is set on the credentialed git exec only, that the helper is removed
even when the operation fails, and that the token never shows up in an argv, environment,
audit row, stored log or response body. Assertions go through HTTP status codes and bodies
only (the routes sit behind the app factory, so route tables are never introspected).
"""

from typing import Any

import httpx
import pytest
from fastapi import FastAPI

import git_toolbox_support as support
from git_toolbox_support import (
    BASE,
    BASE_URL,
    BOUND_REFSPECS,
    CREDENTIAL,
    FULL_ACCESS,
    HARDENING,
    ISOLATE,
    NO_EDITOR,
    NO_PROMPT,
    NOW,
    NULL_CONFIG,
    PEPPER,
    PINNED_EXEC,
    REPO,
    ROOT,
    SHA,
    TARGET_PINS,
    TOKEN,
    URL,
    USERNAME,
    Outcome,
    ScriptedExec,
    add_key,
    add_org,
    assert_token_absent,
    audit_events,
    auth,
    call,
    create_sandbox,
    failed,
    git_argv,
    git_path,
    leaking,
    out,
    post_git,
    run_askpass,
    script,
    stored_log_bytes,
    subcommand,
    sync_requests,
)
from sandfort.api.schemas.toolbox_git import GitCredential
from sandfort.drivers.base import ExecRequest
from sandfort.drivers.fake import FakeDriver
from sandfort.toolbox.git import parse_status
from sandfort.toolbox.git_credentials import (
    ASKPASS_DIR,
    WRITE_ARGV0,
    WRITE_SCRIPT,
    render_askpass,
)

# Fixtures from the support module.
app, client, driver, key, org_id = (
    support.app,
    support.client,
    support.driver,
    support.key,
    support.org_id,
)

# Re-export shim (round 115, B123b): the importers still say ``from test_toolbox_git import``.
__all__ = [
    "add_key",
    "add_org",
    "app",
    "assert_token_absent",
    "audit_events",
    "auth",
    "BASE",
    "BASE_URL",
    "BOUND_REFSPECS",
    "call",
    "client",
    "create_sandbox",
    "CREDENTIAL",
    "driver",
    "failed",
    "FULL_ACCESS",
    "git_argv",
    "git_path",
    "HARDENING",
    "ISOLATE",
    "key",
    "leaking",
    "NO_EDITOR",
    "NO_PROMPT",
    "NOW",
    "NULL_CONFIG",
    "org_id",
    "out",
    "Outcome",
    "PEPPER",
    "PINNED_EXEC",
    "post_git",
    "REPO",
    "ROOT",
    "run_askpass",
    "script",
    "ScriptedExec",
    "SHA",
    "stored_log_bytes",
    "subcommand",
    "TARGET_PINS",
    "TOKEN",
    "URL",
    "USERNAME",
]


# --- argv composition -----------------------------------------------------------------


async def test_clone_without_credential_runs_one_git_exec_without_askpass(
    client: httpx.AsyncClient, key: str, driver: FakeDriver
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(driver)

    response = await post_git(client, key, sandbox_id, "clone", {"url": URL, "path": REPO})

    assert response.json()["data"] == {"path": REPO, "output": ""}
    assert handler.argvs() == [["git", "clone", "--", URL, REPO]]
    assert handler.seen[0].env == NO_PROMPT


async def test_clone_with_credential_sets_askpass_on_the_git_exec_only(
    client: httpx.AsyncClient, key: str, driver: FakeDriver
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(driver)
    payload = {"url": URL, "path": REPO, "branch": "main", "depth": 1, "credential": CREDENTIAL}

    await post_git(client, key, sandbox_id, "clone", payload)

    mkdir, write, clone, remove = handler.seen
    helper = write.argv[-1]
    assert helper.startswith(f"{ASKPASS_DIR}/askpass-")
    assert list(mkdir.argv) == ["mkdir", "-p", "-m", "700", ASKPASS_DIR]
    assert list(write.argv) == ["sh", "-c", WRITE_SCRIPT, WRITE_ARGV0, helper]
    assert write.stdin == render_askpass(GitCredential(username=USERNAME, token=TOKEN), URL)
    assert list(clone.argv) == [
        *ISOLATE,
        "git",
        *HARDENING,
        *TARGET_PINS,
        "clone",
        "--template=",
        "--branch",
        "main",
        "--depth",
        "1",
        "--",
        URL,
        REPO,
    ]
    assert clone.env == {
        **NO_PROMPT,
        **NULL_CONFIG,
        **NO_EDITOR,
        **PINNED_EXEC,
        "GIT_ASKPASS": helper,
    }
    assert list(remove.argv) == ["rm", "-f", helper]
    with_askpass = ["GIT_ASKPASS" in request.env for request in handler.seen]
    assert with_askpass == [False, False, True, False]
    assert_token_absent(handler.seen)


@pytest.mark.parametrize("method", ["GET", "POST"])
async def test_status_parses_porcelain_output(
    client: httpx.AsyncClient, key: str, driver: FakeDriver, method: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    porcelain = (
        "## main...origin/main [ahead 2, behind 1]\x00 M src/app.py\x00"
        "R  new.txt\x00old.txt\x00?? notes.md\x00"
    )
    handler = script(driver, git={"status": out(porcelain)})
    request: dict[str, Any] = (
        {"params": {"path": REPO}} if method == "GET" else {"json": {"path": REPO}}
    )

    response = await call(
        client, method, git_path(sandbox_id, "status"), key, status=200, **request
    )

    assert handler.argvs() == [["git", "-C", REPO, "status", "--porcelain=v1", "--branch", "-z"]]
    assert handler.seen[0].env == {}
    assert response.json()["data"] == {
        "branch": "main",
        "ahead": 2,
        "behind": 1,
        "files": [
            {"path": "src/app.py", "index": " ", "worktree": "M"},
            {"path": "new.txt", "index": "R", "worktree": " "},
            {"path": "notes.md", "index": "?", "worktree": "?"},
        ],
    }


def test_parse_status_handles_unborn_and_detached_heads() -> None:
    unborn = parse_status(b"## No commits yet on main\x00A  README.md\x00")
    detached = parse_status(b"## HEAD (no branch)\x00")

    assert (unborn.branch, unborn.ahead, unborn.behind) == ("main", 0, 0)
    assert [(f.path, f.index, f.worktree) for f in unborn.files] == [("README.md", "A", " ")]
    assert detached.branch is None and detached.files == ()


async def test_add_passes_paths_after_double_dash(
    client: httpx.AsyncClient, key: str, driver: FakeDriver
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(driver)

    await post_git(client, key, sandbox_id, "add", {"path": REPO, "files": ["a.txt", "-odd"]})
    await post_git(client, key, sandbox_id, "add", {"path": REPO})

    assert handler.argvs() == [
        ["git", "-C", REPO, "add", "--", "a.txt", "-odd"],
        ["git", "-C", REPO, "add", "--", "."],
    ]


async def test_commit_passes_author_as_config_and_returns_head_sha(
    client: httpx.AsyncClient, key: str, driver: FakeDriver
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(driver, git={"rev-parse": out(SHA + "\n")})
    payload = {
        "path": REPO,
        "message": "initial import",
        "author_name": "Ada Lovelace",
        "author_email": "ada@example.test",
    }

    response = await post_git(client, key, sandbox_id, "commit", payload)

    assert response.json()["data"] == {"sha": SHA}
    assert handler.argvs() == [
        [
            "git",
            "-C",
            REPO,
            "-c",
            "user.name=Ada Lovelace",
            "-c",
            "user.email=ada@example.test",
            "commit",
            "-m",
            "initial import",
        ],
        ["git", "-C", REPO, "rev-parse", "HEAD"],
    ]


@pytest.mark.parametrize("action", ["push", "pull"])
async def test_credentialed_push_and_pull_use_a_fresh_helper_each_time(
    client: httpx.AsyncClient, key: str, driver: FakeDriver, action: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(driver)
    payload = {"path": REPO, "branch": "main", "credential": CREDENTIAL, "remote_url": URL}

    for _ in range(2):
        await post_git(client, key, sandbox_id, action, payload)

    gits = sync_requests(handler, action)  # B97b: a credentialed pull may be a fetch
    assert len(gits) == 2
    helpers = [request.env["GIT_ASKPASS"] for request in gits]
    verb = subcommand(gits[0].argv)
    flags = ["--no-recurse-submodules"]
    refspec = BOUND_REFSPECS[action]
    expected = [*ISOLATE, "git", "-C", REPO, *HARDENING, *TARGET_PINS, verb, *flags, URL, refspec]
    assert [list(request.argv) for request in gits] == [expected, expected]
    assert len(set(helpers)) == 2
    removed = [request.argv[-1] for request in handler.seen if request.argv[0] == "rm"]
    assert removed == helpers
    assert all(request.env.items() >= NULL_CONFIG.items() for request in gits)
    assert_token_absent(handler.seen)


@pytest.mark.parametrize(
    ("action", "selected"),
    [
        ("push", ["push"]),
        ("pull", ["pull", "fetch"]),
    ],
)
def test_sync_requests_picks_the_sync_exec_of_the_action_only(
    action: str, selected: list[str]
) -> None:
    handler = ScriptedExec()
    for verb in ("remote", "update-ref", "push", "pull", "fetch", "merge", "rebase", "merge-base"):
        handler.seen.append(ExecRequest(argv=["git", "-C", REPO, verb]))
    handler.seen.append(ExecRequest(argv=["rm", "-f", "/x"]))

    picked = sync_requests(handler, action)

    assert [subcommand(request.argv) for request in picked] == selected


async def test_credentialed_push_resolves_the_remote_url_without_the_askpass_env(
    client: httpx.AsyncClient, key: str, driver: FakeDriver
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(driver)

    payload = {"path": REPO, "branch": "main", "credential": CREDENTIAL, "remote_url": URL}

    await post_git(client, key, sandbox_id, "push", payload)

    lookup = handler.seen[0]
    expected = [*ISOLATE, "git", "-C", REPO, *HARDENING, "remote", "get-url", "--push", "origin"]
    assert list(lookup.argv) == expected
    assert lookup.env == {**NO_PROMPT, **NULL_CONFIG, **PINNED_EXEC}


@pytest.mark.parametrize("action", ["push", "pull"])
async def test_push_and_pull_without_credential_have_no_askpass(
    client: httpx.AsyncClient, key: str, driver: FakeDriver, action: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(driver)

    await post_git(client, key, sandbox_id, action, {"path": REPO})

    assert handler.argvs() == [["git", "-C", REPO, action, "origin"]]
    assert handler.seen[0].env == NO_PROMPT


# --- auth and scoping -------------------------------------------------------------------


async def test_unauthenticated_request_is_rejected(
    client: httpx.AsyncClient, driver: FakeDriver
) -> None:
    handler = script(driver)

    response = await client.post(
        git_path("sbx_00000000000000000000000000", "clone"),
        json={"url": URL, "path": REPO, "credential": CREDENTIAL},
    )

    assert response.status_code == 401
    assert TOKEN not in response.text
    assert handler.seen == []


async def test_sandbox_of_another_org_is_not_found(
    app: FastAPI, client: httpx.AsyncClient, key: str, driver: FakeDriver
) -> None:
    sandbox_id = await create_sandbox(client, key)
    other_key = await add_key(app, await add_org(app, "globex"), FULL_ACCESS)
    handler = script(driver)
    payload = {"path": REPO, "branch": "main", "credential": CREDENTIAL, "remote_url": URL}

    response = await post_git(client, other_key, sandbox_id, "push", payload, status=404)

    assert response.json()["error"]["code"] == "NOT_FOUND"
    assert handler.seen == []

"""Round 115 (B97b): a credentialed pull is a credentialed fetch, then a merge with no helper.

Exec order: remote lookup, config listing, tracking ref delete, helper install, ``git fetch``
(the old pull's pins, flags, url and refspec), helper removal, then with no helper
``symbolic-ref`` (only a ``refs/heads/`` target names a branch), ``rev-parse`` (an unborn
HEAD takes ``FETCH_HEAD`` with ``merge --ff-only``, git pull's pull into void), both
``merge-base --is-ancestor`` checks when neither a rebase key nor ``pull.ff`` is set, and
``merge`` or ``rebase`` of ``FETCH_HEAD``. The local steps get 60 s, the merge 600 s. A bad
value answers 422 before the helper when git dies on it for any HEAD, else after the fetch.
Divergence answers git's 409 (exit code 128). Uncredentialed pulls and pushes are unchanged.
"""

from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI

import git_toolbox_support as support
from git_toolbox_support import (
    BOUND_REFSPECS,
    CREDENTIAL,
    HARDENING,
    ISOLATE,
    NO_EDITOR,
    NO_PROMPT,
    NULL_CONFIG,
    PINNED_EXEC,
    REPO,
    TARGET_PINS,
    TOKEN,
    URL,
    USERNAME,
    Outcome,
    ScriptedExec,
    assert_token_absent,
    create_sandbox,
    failed,
    out,
    post_git,
    script,
    subcommand,
)
from sandfort.api.app import create_app
from sandfort.config import Settings
from sandfort.drivers.base import ExecRequest, ExecResult
from sandfort.drivers.fake import FakeDriver
from sandfort.toolbox.git_credentials import REDACTED
from sandfort.toolbox.git_pull import INVALID_PULL_CONFIG_MESSAGE

app, client, driver = support.app, support.client, support.driver  # the support fixtures
key, org_id = support.key, support.org_id
PAYLOAD = {"path": REPO, "branch": "main", "credential": CREDENTIAL, "remote_url": URL}
LOCAL = [*ISOLATE, "git", "-C", REPO, *HARDENING]  # every exec after the helper is gone
AFTER_ENV = {**NO_PROMPT, **NULL_CONFIG, **NO_EDITOR, **PINNED_EXEC}
FETCH = [*LOCAL, *TARGET_PINS, "fetch", "--no-recurse-submodules", URL, BOUND_REFSPECS["pull"]]
SYMREF = [*LOCAL, "symbolic-ref", "-q", "HEAD"]
BORN = [*LOCAL, "rev-parse", "-q", "--verify", "HEAD"]
ANCESTRY = [
    [*LOCAL, "merge-base", "--is-ancestor", "HEAD", "FETCH_HEAD"],
    [*LOCAL, "merge-base", "--is-ancestor", "FETCH_HEAD", "HEAD"],
]
MERGE = [*LOCAL, "merge", "--no-edit", "FETCH_HEAD"]
VOID = [*MERGE[:-1], "--ff-only", MERGE[-1]]  # git pull's pull into void (an unborn HEAD)
REBASE = [*LOCAL, "rebase", "FETCH_HEAD"]
HELPER = ["remote", "config", "for-each-ref", "update-ref", "mkdir", "sh", "fetch", "rm"]
AFTER = [*HELPER, "symbolic-ref", "rev-parse"]


def listing(*entries: tuple[str, str | None]) -> ExecResult:
    """``git config --list --no-includes -z`` output for ``entries`` (None: a bare key)."""
    return out("".join(f"{k}\0" if v is None else f"{k}\n{v}\0" for k, v in entries))


def scripted(
    driver: FakeDriver,
    *entries: tuple[str, str | None],
    head: Outcome | None = None,
    **git: Outcome,
) -> ScriptedExec:
    outcomes: dict[str, Outcome] = {"config": listing(*entries), **git}
    outcomes["symbolic-ref"] = out("refs/heads/main\n") if head is None else head
    return script(driver, git=outcomes)


def names(handler: ScriptedExec) -> list[str]:
    """Each exec as its git subcommand, or its program name for the helper steps."""
    return [subcommand(r.argv) if r.argv[0] in ("env", "git") else r.argv[0] for r in handler.seen]


async def test_credentialed_pull_fetches_under_the_helper_then_merges_without_it(
    app: FastAPI, client: httpx.AsyncClient, key: str, driver: FakeDriver, org_id: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = scripted(driver, fetch=out("fetched\n"), merge=out("Fast-forward\n"))

    response = await post_git(client, key, sandbox_id, "pull", PAYLOAD)

    assert names(handler) == [*AFTER, "merge-base", "merge-base", "merge"]
    fetch, remove, symref, born, *ancestry, merge = handler.seen[6:]
    assert list(fetch.argv) == FETCH
    assert fetch.env == {**AFTER_ENV, "GIT_ASKPASS": remove.argv[-1]}
    assert fetch.timeout_s == 600.0
    local = [list(r.argv) for r in (symref, born, *ancestry)]
    assert [local, list(merge.argv)] == [[SYMREF, BORN, *ANCESTRY], MERGE]
    for request in (symref, born, *ancestry, merge):
        assert request.env == AFTER_ENV
    # Only the merge, where a smudge filter may download, keeps the old pull's 600 s budget.
    assert [r.timeout_s for r in handler.seen[8:]] == [60.0] * 4 + [600.0]
    assert response.json()["data"] == {"path": REPO, "output": "fetched\nFast-forward\n"}
    events = await support.audit_events(app, org_id)
    assert [event.action for event in events][-1] == "toolbox.git.pull"
    assert_token_absent(handler.seen)
    assert TOKEN not in response.text


@pytest.mark.parametrize(
    ("entries", "step", "checks"),
    [
        ([("pull.ff", "only")], [*LOCAL, "merge", "--no-edit", "--ff-only", "FETCH_HEAD"], 0),
        ([("pull.ff", "false")], [*LOCAL, "merge", "--no-edit", "--no-ff", "FETCH_HEAD"], 0),
        ([("pull.ff", "only"), ("pull.rebase", "true")], [*MERGE[:-1], "--ff-only", MERGE[-1]], 0),
        ([("pull.rebase", "true")], REBASE, 0),
        ([("pull.rebase", None)], REBASE, 0),
        ([("pull.rebase", "false")], MERGE, 0),
        ([("pull.rebase", "merges")], [*LOCAL, "rebase", "--rebase-merges", "FETCH_HEAD"], 0),
        ([("pull.rebase", "interactive")], REBASE, 0),
        ([("pull.rebase", "false"), ("branch.main.rebase", "true")], REBASE, 0),
        ([("pull.rebase", "true"), ("branch.main.rebase", "false")], MERGE, 0),
        ([("branch.other.rebase", "true")], MERGE, 2),
        ([("pull.rebase", "true"), ("pull.rebase", "false")], MERGE, 0),
    ],
)
async def test_the_step_after_the_fetch_follows_the_repository_config(
    client: httpx.AsyncClient,
    key: str,
    driver: FakeDriver,
    entries: list[tuple[str, str | None]],
    step: list[str],
    checks: int,
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = scripted(driver, *entries)

    await post_git(client, key, sandbox_id, "pull", PAYLOAD)

    assert names(handler)[:10] == AFTER
    assert names(handler)[10:-1] == ["merge-base"] * checks
    assert list(handler.seen[-1].argv) == step
    assert handler.seen[-1].env == AFTER_ENV


@pytest.mark.parametrize(
    "entries",
    [
        [("pull.rebase", "garbage")],
        [("pull.ff", "sometimes")],
        [("pull.ff", "only"), ("branch.main.rebase", "garbage"), ("pull.ff", "maybe")],
        [("pull.rebase", "garbage"), ("branch.main.rebase", "nope")],
    ],
)
async def test_a_value_git_dies_on_for_any_head_is_refused_before_the_helper_exists(
    client: httpx.AsyncClient, key: str, driver: FakeDriver, entries: list[tuple[str, str]]
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = scripted(driver, *entries)

    response = await post_git(client, key, sandbox_id, "pull", PAYLOAD, status=422)

    assert response.json()["error"]["message"] == INVALID_PULL_CONFIG_MESSAGE
    assert names(handler) == ["remote", "config"]  # no delete, no helper, no fetch
    assert "garbage" not in response.text and "nope" not in response.text


async def test_a_bad_rebase_value_of_the_head_branch_is_refused_after_the_fetch(
    client: httpx.AsyncClient, key: str, driver: FakeDriver
) -> None:
    """``branch.main.rebase`` only counts when HEAD is ``main``, known after the helper."""
    sandbox_id = await create_sandbox(client, key)
    handler = scripted(driver, ("branch.main.rebase", "garbage"))

    response = await post_git(client, key, sandbox_id, "pull", PAYLOAD, status=422)

    assert response.json()["error"]["message"] == INVALID_PULL_CONFIG_MESSAGE
    assert names(handler) == [*HELPER, "symbolic-ref"]  # helper removed, nothing merged


@pytest.mark.parametrize(
    ("head", "rebased"),
    [
        (out("refs/heads/main\n"), True),  # branch.main.rebase wins, pull.rebase is not read
        (out("refs/heads/other\n"), False),  # pull.rebase wins and git dies on it
        (failed("", 1), False),  # detached: pull.rebase wins
        (out("refs/tags/main\n"), False),  # not a branch: git's current branch is none
        (out("main\n"), False),  # only a refs/heads/ target names a branch
    ],
)
async def test_only_the_winning_rebase_key_is_parsed(
    client: httpx.AsyncClient, key: str, driver: FakeDriver, head: ExecResult, rebased: bool
) -> None:
    sandbox_id = await create_sandbox(client, key)
    entries = [("pull.rebase", "garbage"), ("branch.main.rebase", "true")]
    handler = scripted(driver, *entries, head=head)

    await post_git(client, key, sandbox_id, "pull", PAYLOAD, status=200 if rebased else 422)

    assert names(handler) == ([*AFTER, "rebase"] if rebased else [*HELPER, "symbolic-ref"])
    assert list(handler.seen[-1].argv) == (REBASE if rebased else SYMREF)


@pytest.mark.parametrize(
    "entries",
    [[], [("pull.rebase", "true")], [("pull.ff", "false")], [("branch.main.rebase", "merges")]],
)
async def test_an_unborn_branch_takes_the_fetched_commit_like_git_pull_into_void(
    client: httpx.AsyncClient, key: str, driver: FakeDriver, entries: list[tuple[str, str]]
) -> None:
    """No divergence check and no rebase: ``merge --ff-only`` also beats ``merge.ff=false``."""
    sandbox_id = await create_sandbox(client, key)
    handler = scripted(driver, *entries, **{"rev-parse": failed("", 1)})

    await post_git(client, key, sandbox_id, "pull", PAYLOAD)

    assert names(handler) == [*AFTER, "merge"]
    assert [list(handler.seen[-1].argv), handler.seen[-1].timeout_s] == [VOID, 600.0]
    assert handler.seen[-1].env == AFTER_ENV


def ancestry(head_in_fetched: int, fetched_in_head: int) -> Outcome:
    def answer(request: ExecRequest) -> ExecResult:
        exit_code = head_in_fetched if request.argv[-1] == "FETCH_HEAD" else fetched_in_head
        return ExecResult(exit_code=exit_code)

    return answer


async def test_a_diverged_history_without_a_configured_choice_answers_gits_409(
    client: httpx.AsyncClient, key: str, driver: FakeDriver
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = scripted(driver, **{"merge-base": ancestry(1, 1)})

    response = await post_git(client, key, sandbox_id, "pull", PAYLOAD, status=409)

    error = response.json()["error"]
    assert error["message"].startswith("git pull failed: ")
    assert error["message"].endswith("fatal: Need to specify how to reconcile divergent branches.")
    assert error["details"] == {"reason": "operation_failed", "exit_code": 128}
    assert names(handler) == [*AFTER, "merge-base", "merge-base"]


@pytest.mark.parametrize(("forward", "backward"), [(0, 1), (1, 0), (0, 0)])
async def test_one_way_ancestry_is_not_divergence(
    client: httpx.AsyncClient, key: str, driver: FakeDriver, forward: int, backward: int
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = scripted(driver, **{"merge-base": ancestry(forward, backward)})

    await post_git(client, key, sandbox_id, "pull", PAYLOAD)

    assert list(handler.seen[-1].argv) == MERGE


@pytest.mark.parametrize("failing", ["symbolic-ref", "rev-parse", "merge-base", "merge"])
async def test_a_failing_step_after_the_fetch_answers_git_pull_failed_and_redacts(
    client: httpx.AsyncClient, key: str, driver: FakeDriver, failing: str
) -> None:
    """Exit 128 is an error. Only exit 1 means detached (symbolic-ref) or unborn (rev-parse)."""
    sandbox_id = await create_sandbox(client, key)
    broken = failed(f"fatal: bad object {TOKEN} for {USERNAME}", exit_code=128)
    if failing == "symbolic-ref":
        handler = scripted(driver, head=broken)
    else:
        handler = scripted(driver, **{failing: broken})

    response = await post_git(client, key, sandbox_id, "pull", PAYLOAD, status=409)

    error = response.json()["error"]
    assert error["message"].startswith("git pull failed: fatal: bad object")
    assert REDACTED in error["message"] and TOKEN not in response.text
    assert error["details"]["exit_code"] == 128
    assert names(handler)[-1] == failing  # nothing runs after the failing step


async def test_a_failed_fetch_removes_the_helper_and_merges_nothing(
    client: httpx.AsyncClient, key: str, driver: FakeDriver
) -> None:
    sandbox_id = await create_sandbox(client, key)

    def rejected(request: ExecRequest) -> ExecResult:
        return failed(f"fatal: auth failed {TOKEN} via {request.env['GIT_ASKPASS']}")

    handler = scripted(driver, fetch=rejected)

    response = await post_git(client, key, sandbox_id, "pull", PAYLOAD, status=409)

    assert response.json()["error"]["message"].startswith("git pull failed")
    assert names(handler) == HELPER
    assert TOKEN not in response.text
    assert handler.seen[-1].argv[-1] not in response.text  # the helper path


async def test_merge_output_is_redacted_like_the_fetch_output(
    client: httpx.AsyncClient, key: str, driver: FakeDriver
) -> None:
    sandbox_id = await create_sandbox(client, key)
    scripted(driver, merge=out(f"filter said {TOKEN}\n"))

    response = await post_git(client, key, sandbox_id, "pull", PAYLOAD)

    assert response.json()["data"]["output"] == f"filter said {REDACTED}\n"


@pytest.mark.parametrize(
    "payload",
    [{"path": REPO, "branch": "main"}, {"path": REPO, "branch": "main", "remote_url": URL}],
)
async def test_an_uncredentialed_pull_is_still_one_git_pull(
    client: httpx.AsyncClient, key: str, driver: FakeDriver, payload: dict[str, str]
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = scripted(driver)

    await post_git(client, key, sandbox_id, "pull", payload)

    assert [subcommand(r.argv) for r in handler.git_requests()][-1] == "pull"
    assert not {"fetch", "symbolic-ref", "merge-base", "merge", "rebase"} & set(names(handler))
    if "remote_url" not in payload:
        assert handler.argvs() == [["git", "-C", REPO, "pull", "origin", "main"]]


async def test_a_credentialed_push_ignores_the_pull_config(
    client: httpx.AsyncClient, key: str, driver: FakeDriver
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = scripted(driver, ("pull.rebase", "garbage"), ("pull.ff", "sometimes"))

    await post_git(client, key, sandbox_id, "push", PAYLOAD)

    pushed = [*HELPER[:4], "mkdir", "sh", "push", "rm", "update-ref"]  # B132 sweep listing
    assert names(handler) == pushed


# --- allowlisted sandbox: the fetch uses the egress proxy, the merge has no network -------
EGRESS = {"egress_proxy_address": "proxy.internal:3128", "egress_secret": "e" * 40}


@pytest.fixture
async def egress_client(tmp_path: Path) -> AsyncIterator[tuple[FastAPI, httpx.AsyncClient]]:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'egress.db'}"
    config = Config(str(support.ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    options = {"driver": "fake", "database_url": url, "autostop_enabled": False, **EGRESS}
    application = create_app(Settings(api_key_pepper=support.PEPPER, **options))
    transport = httpx.ASGITransport(app=application)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
            yield application, http
    finally:
        await application.state.engine.dispose()


async def test_on_an_allowlisted_sandbox_only_the_fetch_gets_the_proxy(
    egress_client: tuple[FastAPI, httpx.AsyncClient],
) -> None:
    application, http = egress_client
    org = await support.add_org(application, "acme")
    api_key = await support.add_key(application, org, support.FULL_ACCESS)
    allowlist = {"egress_allowlist": ["git.example.test"]}
    created = await support.call(http, "POST", support.BASE, api_key, status=201, json=allowlist)
    sandbox_id = created.json()["data"]["id"]

    stored: dict[str, str] = {}

    def fetched(request: ExecRequest) -> ExecResult:
        stored["proxy"] = request.env["https_proxy"]
        return out(f"proxy {stored['proxy']}\n")

    def merged(request: ExecRequest) -> ExecResult:  # e.g. a filter printing the image env
        password = stored["proxy"].split("@")[0].rsplit(":", 1)[1]
        return out(f"saw {stored['proxy']} {password} {request.env.get('https_proxy')}\n")

    handler = scripted(application.state.driver, fetch=fetched, merge=merged)

    response = await post_git(http, api_key, sandbox_id, "pull", PAYLOAD)

    fetch, merge = handler.seen[6], handler.seen[-1]
    assert stored["proxy"] and "http.proxy=" not in fetch.argv
    assert list(merge.argv) == MERGE  # the empty proxy pin is back: no network for the merge
    assert merge.env == AFTER_ENV
    expected = f"proxy {REDACTED}\nsaw {REDACTED} {REDACTED} None\n"
    assert response.json()["data"]["output"] == expected
    assert TOKEN not in response.text

"""B132: before a credentialed push or pull the server sweeps the other remotes' tracking refs.

Git 2.56 and newer update, during a push to a url, the tracking ref of the configured remote
whose url equals the pushed url, through a symref. Round 114 deleted only the tracking ref of
the remote the caller named, so a second remote ``y`` with the same url and a symref planted
at ``refs/remotes/y/<branch>`` could still make a push move another local branch.

Since round 116 a credentialed push or pull, after the config check and before the remote
call, deletes with ``git update-ref --no-deref -d``:

- ``refs/remotes/<y>/<branch>`` of every other configured remote whose ``url`` or ``pushurl``
  names the same repository as ``remote_url`` (``same_target``: scheme and host without case,
  default port, userinfo, query, fragment, trailing slashes and one ``.git`` suffix ignored)
- every symbolic ref under ``refs/remotes/`` (listed with ``git for-each-ref``)

More than 16 matching remotes, more than 64 symrefs or a cut listing answer 422 (field
``remote_url``) before the sweep. An uncredentialed call has no config listing and no sweep.
FakeDriver argv checks with the ``git_toolbox_support`` helpers, units on the matching.
"""

from typing import Any

import httpx
import pytest

import git_toolbox_support as support
from git_toolbox_support import (
    CREDENTIAL,
    HARDENING,
    ISOLATE,
    NO_PROMPT,
    NULL_CONFIG,
    PINNED_EXEC,
    REPO,
    URL,
    create_sandbox,
    out,
    post_git,
    script,
    subcommand,
)
from sandfort.drivers.base import ExecResult
from sandfort.drivers.fake import FakeDriver
from sandfort.errors import Unprocessable
from sandfort.toolbox.git_credentials import require_same_target, same_target
from sandfort.toolbox.git_refs import (
    MAX_SWEPT_REMOTES,
    MAX_SWEPT_SYMREFS,
    SYMREF_FORMAT,
    listed_symrefs,
    sibling_remotes,
)

app, client, driver, key, org_id = (
    support.app,
    support.client,
    support.driver,
    support.key,
    support.org_id,
)
HEAD = [*ISOLATE, "git", "-C", REPO, *HARDENING]
LIST_SYMREFS = [*HEAD, "for-each-ref", SYMREF_FORMAT, "refs/remotes/"]
LISTING_ENV = {**NO_PROMPT, **NULL_CONFIG, **PINNED_EXEC}
SYNC = {"push": "push", "pull": "fetch"}


def delete(ref: str) -> list[str]:
    return [*HEAD, "update-ref", "--no-deref", "-d", ref]


def listing(*entries: tuple[str, str]) -> ExecResult:
    parts = [f"{key}\n{value}" for key, value in entries]
    return out("\x00".join(parts) + "\x00")


def bound(**extra: Any) -> dict[str, Any]:
    return {"path": REPO, "credential": CREDENTIAL, "remote_url": URL, "branch": "main", **extra}


def remotes(*names: str, url: str = URL) -> list[tuple[str, str]]:
    return [(f"remote.{name}.url", url) for name in names]


# --- same_target ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "found",
    [
        URL,
        "https://GIT.Example.TEST/acme/app.git",  # host case
        "HTTPS://git.example.test/acme/app.git",  # scheme case
        "https://bot:secret@git.example.test/acme/app.git",  # userinfo
        "https://git.example.test/acme/app.git/",  # a trailing slash
        "https://git.example.test/acme/app",  # no .git suffix
        "https://git.example.test/acme/app/",
        "https://git.example.test/acme/app.git#frag",  # a fragment
        "https://git.example.test/acme/app.git?x=1",  # a query
        "https://git.example.test:443/acme/app.git",  # the default port
        "https://git.example.test/acme/App.git",  # path case
        "https://git.example.test/acme/%61pp.git",  # a percent escape
    ],
)
def test_same_target_matches_loose_spellings_of_the_bound_url(found: str) -> None:
    assert same_target(found, URL)


@pytest.mark.parametrize(
    "found",
    [
        "https://other.example.test/acme/app.git",  # another host
        "https://git.example.test/acme/other.git",  # another path
        "https://git.example.test/acme/app.git/x",
        "https://git.example.test/acme",
        "http://git.example.test/acme/app.git",  # another scheme
        "https://git.example.test:8443/acme/app.git",  # another port
        "git@git.example.test:acme/app.git",  # not http(s)
        "ssh://git.example.test/acme/app.git",
        "",
        "not a url",
    ],
)
def test_same_target_keeps_other_repositories_apart(found: str) -> None:
    assert not same_target(found, URL)


@pytest.mark.parametrize(
    "found",
    [URL, "https://GIT.example.test/acme/app.git", "https://u@git.example.test/acme/app.git"],
)
def test_every_url_the_strict_check_accepts_also_matches_the_sweep(found: str) -> None:
    require_same_target(found, URL)  # does not raise
    assert same_target(found, URL)


# --- sibling_remotes --------------------------------------------------------------------


def raw(*entries: tuple[str, str]) -> bytes:
    return listing(*entries).stdout


def test_sibling_remotes_are_the_other_remotes_with_the_same_target_in_config_order() -> None:
    config = raw(
        ("core.bare", "false"),
        ("remote.origin.url", URL),
        ("remote.y.url", "https://GIT.example.test/acme/app/"),
        ("remote.far.url", "https://other.example.test/acme/app.git"),
        ("remote.push-only.url", "https://other.example.test/x.git"),
        ("remote.push-only.pushurl", "https://git.example.test/acme/app.git#f"),
        ("remote.Team.Fork.url", URL),  # subsection case and dots are kept
        ("remote.y.pushurl", URL),  # a second key of the same remote is not listed twice
    )

    assert sibling_remotes(config, URL, "origin") == ["y", "push-only", "Team.Fork"]


def test_the_named_remote_is_excluded_but_another_case_of_it_is_not() -> None:
    config = raw(*remotes("origin", "Origin"))

    assert sibling_remotes(config, URL, "origin") == ["Origin"]


def test_with_a_url_as_remote_every_matching_remote_is_swept() -> None:
    assert sibling_remotes(raw(*remotes("origin", "y")), URL, None) == ["origin", "y"]


@pytest.mark.parametrize("name", ["a b", "a..b", ".hidden", "x.lock", "a~1", "a/.b", ""])
def test_a_remote_name_no_tracking_ref_can_have_is_skipped(name: str) -> None:
    config = raw((f"remote.{name}.url", URL), ("remote.ok.url", URL))

    assert sibling_remotes(config, URL, "origin") == ["ok"]


# git accepts these as remote names and refs/remotes/<name>/main as their tracking ref
ODD_NAMES = ["-x", "+x", "refs/x", "HEAD", "@", "a@b", "a\u2028b", "x."]


@pytest.mark.parametrize("name", ODD_NAMES)
def test_a_remote_name_git_accepts_is_swept_even_with_a_leading_sign(name: str) -> None:
    assert sibling_remotes(raw((f"remote.{name}.url", URL)), URL, "origin") == [name]
    listed = ExecResult(exit_code=0, stdout=f"refs/remotes/{name}/main\n".encode())
    assert listed_symrefs(listed) == [f"refs/remotes/{name}/main"]


def test_a_matching_remote_whose_name_is_not_utf8_answers_422() -> None:
    config = b"remote.r\xff.url\n" + URL.encode() + b"\x00"
    with pytest.raises(Unprocessable) as caught:
        sibling_remotes(config, URL, "origin")
    assert caught.value.details == {"field": "remote_url"}
    other = b"remote.r\xff.url\nhttps://far.test/r.git\x00remote.ok.url\n" + URL.encode()
    assert sibling_remotes(other + b"\x00", URL, "origin") == ["ok"]  # another repository


def test_a_symref_listing_that_is_not_utf8_answers_422() -> None:
    with pytest.raises(Unprocessable) as caught:
        listed_symrefs(ExecResult(exit_code=0, stdout=b"refs/remotes/r\xff/main\n"))
    assert caught.value.details == {"field": "remote_url"}


@pytest.mark.parametrize("key", ["remote.url", "remote.y.fetch", "remote.y.urlx", "branch.y.url"])
def test_keys_that_are_not_a_remote_url_are_ignored(key: str) -> None:
    assert sibling_remotes(raw((key, URL)), URL, "origin") == []


def test_more_than_the_cap_of_matching_remotes_is_refused() -> None:
    names = [f"r{index}" for index in range(MAX_SWEPT_REMOTES + 1)]

    with pytest.raises(Unprocessable) as caught:
        sibling_remotes(raw(*remotes(*names)), URL, "origin")
    assert caught.value.details == {"field": "remote_url"}
    assert sibling_remotes(raw(*remotes(*names[:-1])), URL, "origin") == names[:-1]


# --- service level: the exact argv ------------------------------------------------------


def symrefs(*names: str) -> ExecResult:
    return out("".join(f"{name}\n" for name in names) + "\n\n")  # empty lines: plain refs


def sweep_handler(driver: FakeDriver, **git: Any) -> Any:
    config = listing(*remotes("origin", "y"), ("remote.far.url", "https://far.test/r.git"))
    return script(driver, git={"config": config, **git})


@pytest.mark.parametrize("action", ["push", "pull"])
async def test_the_sweep_runs_after_the_config_check_and_before_the_remote_call(
    client: httpx.AsyncClient, key: str, driver: FakeDriver, action: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    found = symrefs("refs/remotes/other/main", "refs/remotes/y/main", "refs/remotes/origin/main")
    handler = sweep_handler(driver, **{"for-each-ref": found})

    await post_git(client, key, sandbox_id, action, bound())

    argvs = handler.argvs()
    gits = [subcommand(argv) if argv[0] == "env" else argv[0] for argv in argvs]
    sync = gits.index(SYNC[action])
    assert gits[:3] == ["remote", "config", "for-each-ref"]
    assert argvs[2] == LIST_SYMREFS
    # siblings first, then symrefs, each ref once; the named tracking ref keeps its own delete
    assert argvs[3:6] == [
        delete("refs/remotes/y/main"),
        delete("refs/remotes/other/main"),
        delete("refs/remotes/origin/main"),
    ]
    assert gits[6:sync] == ["mkdir", "sh"]
    assert all(handler.seen[index].env == LISTING_ENV for index in range(2, 6))


async def test_a_symref_is_deleted_without_following_it(
    client: httpx.AsyncClient, key: str, driver: FakeDriver
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = sweep_handler(driver, **{"for-each-ref": symrefs("refs/remotes/other/feature")})

    await post_git(client, key, sandbox_id, "push", bound())

    sweep = [argv for argv in handler.argvs() if argv[-2:-1] == ["-d"]]
    assert sweep == [
        delete("refs/remotes/y/main"),
        delete("refs/remotes/other/feature"),  # --no-deref: the symref goes, not its target
        delete("refs/remotes/origin/main"),
    ]


@pytest.mark.parametrize("action", ["push", "pull"])
async def test_too_many_matching_remotes_answer_422_before_any_further_git_call(
    client: httpx.AsyncClient, key: str, driver: FakeDriver, action: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    names = [f"r{index}" for index in range(MAX_SWEPT_REMOTES + 1)]
    handler = script(driver, git={"config": listing(*remotes("origin", *names))})

    response = await post_git(client, key, sandbox_id, action, bound(), status=422)

    assert response.json()["error"]["details"] == {"field": "remote_url"}
    assert [subcommand(argv) for argv in handler.argvs()] == ["remote", "config"]


@pytest.mark.parametrize(
    "listed",
    [
        symrefs(*(f"refs/remotes/r{index}/HEAD" for index in range(MAX_SWEPT_SYMREFS + 1))),
        ExecResult(exit_code=0, stdout=b"refs/remotes/a/main\n", truncated=True),
    ],
)
async def test_too_many_symrefs_or_a_cut_listing_answer_422_before_any_delete(
    client: httpx.AsyncClient, key: str, driver: FakeDriver, listed: ExecResult
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = sweep_handler(driver, **{"for-each-ref": listed})

    response = await post_git(client, key, sandbox_id, "push", bound(), status=422)

    assert response.json()["error"]["details"] == {"field": "remote_url"}
    assert [subcommand(argv) for argv in handler.argvs()] == ["remote", "config", "for-each-ref"]


async def test_exactly_the_symref_cap_is_swept(
    client: httpx.AsyncClient, key: str, driver: FakeDriver
) -> None:
    sandbox_id = await create_sandbox(client, key)
    names = [f"refs/remotes/r{index}/HEAD" for index in range(MAX_SWEPT_SYMREFS)]
    handler = script(driver, git={"for-each-ref": symrefs(*names)})

    await post_git(client, key, sandbox_id, "push", bound())

    deleted = [argv[-1] for argv in handler.argvs() if argv[-2:-1] == ["-d"]]
    assert deleted == [*names, "refs/remotes/origin/main"]


async def test_lines_outside_refs_remotes_are_never_deleted(
    client: httpx.AsyncClient, key: str, driver: FakeDriver
) -> None:
    sandbox_id = await create_sandbox(client, key)
    # ``victim`` and ``heads/victim`` are valid names, only the prefix keeps them out
    listed = symrefs(
        "refs/heads/main",
        "--stdin",
        "refs/remotesx/a",
        "victim",
        "heads/victim",
        "refs/remotes/ok/x",
    )
    handler = script(driver, git={"for-each-ref": listed})

    await post_git(client, key, sandbox_id, "push", bound())

    deleted = [argv[-1] for argv in handler.argvs() if argv[-2:-1] == ["-d"]]
    assert deleted == ["refs/remotes/ok/x", "refs/remotes/origin/main"]


async def test_a_failed_symref_listing_answers_409_before_the_push(
    client: httpx.AsyncClient, key: str, driver: FakeDriver
) -> None:
    sandbox_id = await create_sandbox(client, key)
    broken = ExecResult(exit_code=128, stderr=b"fatal: broken")
    handler = script(driver, git={"for-each-ref": broken})

    response = await post_git(client, key, sandbox_id, "push", bound(), status=409)

    assert response.json()["error"]["message"].startswith("git for-each-ref failed")
    assert "push" not in [subcommand(argv) for argv in handler.argvs()]


async def test_a_url_given_as_remote_sweeps_every_matching_remote(
    client: httpx.AsyncClient, key: str, driver: FakeDriver
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = sweep_handler(driver)

    await post_git(client, key, sandbox_id, "push", bound(remote=URL))

    deleted = [argv[-1] for argv in handler.argvs() if argv[-2:-1] == ["-d"]]
    assert deleted == ["refs/remotes/origin/main", "refs/remotes/y/main"]


async def test_remotes_with_a_leading_sign_or_a_refs_name_are_swept_by_argv(
    client: httpx.AsyncClient, key: str, driver: FakeDriver
) -> None:
    sandbox_id = await create_sandbox(client, key)
    config = listing(*remotes("origin", "-x", "+x", "refs/x"))
    found = symrefs("refs/remotes/+x/main", "refs/remotes/-y/HEAD")
    handler = script(driver, git={"config": config, "for-each-ref": found})

    await post_git(client, key, sandbox_id, "push", bound())

    deleted = [argv[-1] for argv in handler.argvs() if argv[-2:-1] == ["-d"]]
    assert deleted == [
        "refs/remotes/-x/main",  # a dangling symref is not listed, the name still finds it
        "refs/remotes/+x/main",
        "refs/remotes/refs/x/main",
        "refs/remotes/-y/HEAD",
        "refs/remotes/origin/main",
    ]


@pytest.mark.parametrize("action", ["push", "pull"])
async def test_an_uncredentialed_call_runs_no_sweep(
    client: httpx.AsyncClient, key: str, driver: FakeDriver, action: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = sweep_handler(driver)
    payload = {k: v for k, v in bound().items() if k != "credential"}

    await post_git(client, key, sandbox_id, action, payload)

    gits = [subcommand(argv) for argv in handler.argvs()]
    assert "for-each-ref" not in gits
    deleted = [argv[-1] for argv in handler.argvs() if argv[-2:-1] == ["-d"]]
    assert deleted == ["refs/remotes/origin/main"]  # only the named remote's own ref

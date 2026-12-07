"""Round 115 (B97b): a credentialed pull merges or rebases with the askpass helper gone.

Real git on this host through the round 110 harness (``git_redteam_support``, 127.0.0.1
only). A program the repository makes git run during the merge or rebase step, a smudge or
process filter (``filter.*`` is not refused, Git LFS sets it) or a merge driver (refused, so
the config check is turned off here as code that rewrites config after it would), now runs
with ``GIT_ASKPASS`` unset and an empty helper dir: it gets no token. Signing stays pinned
off in that step. The merge, rebase and fast-forward choices follow git pull: ``pull.rebase``
(``true``, ``merges``, ``interactive``), ``pull.ff=only``, git's own refusal of a diverged
history, fast-forward, already up to date and a detached HEAD. ``submodule.recurse=true``
does not reach into a submodule during the merge (git 2.39 merge and rebase ignore it, so no
pin is added), and ``fetch.writeFetchHEAD=false`` does not leave a planted ``FETCH_HEAD``.
"""

import httpx
import pytest
from fastapi import FastAPI

import git_redteam_support as support
import sandfort.toolbox.git as toolbox_git
from git_redteam_support import (
    TOKEN,
    USERNAME,
    World,
    call_git,
    git,
    needs_git,
    sync_payload,
)

pytestmark = needs_git
# Fixtures from the support module.
app, client, key, world = support.app, support.client, support.key, support.world
CLEAN = {"ran", "askpass="}  # the spy ran, saw no helper env, and the helper dir was empty


def plant_spy(world: World, name: str, tail: str) -> str:
    """A program that logs whether it ran, its ``GIT_ASKPASS`` and the helper dir, then asks
    the helper (when it has one) for the bound password; ``tail`` does the program's job."""
    log, helpers = world.root / "spy.log", world.root / "askpass"
    prompt = f"Password for 'http://{USERNAME}@{world.servers.bound_hostport}/acme/r.git': "
    path = world.root / "bin" / name
    path.parent.mkdir(exist_ok=True)
    ask = f'if [ -n "${{GIT_ASKPASS:-}}" ]; then "$GIT_ASKPASS" "{prompt}"; fi'
    path.write_text(
        "#!/bin/sh\n"
        f'{{ echo ran; echo "askpass=${{GIT_ASKPASS:-}}"; ls -A "{helpers}"\n'
        f'  {ask}; }} >> "{log}" 2>&1\n'
        f"{tail}\n"
    )
    path.chmod(0o755)
    return str(path)


def spied(world: World) -> set[str]:
    log = world.root / "spy.log"
    return set(log.read_text().splitlines()) if log.exists() else set()


def server_files(world: World, files: dict[str, str], message: str = "server files") -> None:
    seedwork = world.root / "seedwork"
    git("pull", "-q", str(world.bare), "main", cwd=seedwork)
    for name, text in files.items():
        (seedwork / name).write_text(text)
    git("add", *files, cwd=seedwork)
    git("commit", "-q", "-m", message, cwd=seedwork)
    git("push", "-q", str(world.bare), "main", cwd=seedwork)


def no_check(monkeypatch: pytest.MonkeyPatch) -> None:
    """Turn off the config check, as sandbox code that rewrites config after it would."""
    monkeypatch.setattr(toolbox_git, "refuse_unsafe_config", lambda *a, **k: None)


def subjects(world: World) -> list[str]:
    return git("log", "--format=%s", cwd=world.app).splitlines()


def merges(world: World) -> int:
    return int(git("rev-list", "--merges", "--count", "HEAD", cwd=world.app))


def head(world: World, ref: str = "HEAD") -> str:
    return git("rev-parse", ref, cwd=world.app).strip()


async def pull(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World
) -> httpx.Response:
    response, _ = await call_git(app, client, key, world, "pull", sync_payload(world))
    return response


# --- programs that run during the merge or rebase step ------------------------------------


@pytest.mark.parametrize("kind", ["smudge", "process"])
async def test_a_filter_runs_during_the_merge_without_the_helper(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World, kind: str
) -> None:
    """What a filter that is not required does to the checkout is git's own choice.

    A process filter that fails its handshake fails the checkout on git 2.39, 2.43 and 2.49.
    Git 2.56 logs the error and checks the file out unfiltered (B229).
    """
    tail = "cat" if kind == "smudge" else "exit 1"  # a process filter that fails its handshake
    git("config", f"filter.spy.{kind}", plant_spy(world, "filter.sh", tail), cwd=world.app)
    server_files(world, {".gitattributes": "*.bin filter=spy\n", "x.bin": "payload\n"})

    response = await pull(app, client, key, world)

    assert spied(world) == CLEAN
    assert TOKEN not in response.text
    if kind == "smudge" or response.status_code == 200:
        assert response.status_code == 200, response.text
        assert (world.app / "x.bin").read_text() == "payload\n"
    else:  # older git fails the checkout when the process filter breaks the protocol
        assert response.status_code == 409, response.text
        assert response.json()["error"]["message"].startswith("git pull failed: fatal: ")


async def test_a_required_process_filter_that_fails_refuses_the_pull_on_every_git(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World
) -> None:
    """``filter.<name>.required`` is what Git LFS sets: the pull answers 409, no token seen."""
    git("config", "filter.spy.process", plant_spy(world, "filter.sh", "exit 1"), cwd=world.app)
    git("config", "filter.spy.required", "true", cwd=world.app)
    server_files(world, {".gitattributes": "*.bin filter=spy\n", "x.bin": "payload\n"})

    response = await pull(app, client, key, world)

    assert spied(world) == CLEAN
    assert TOKEN not in response.text
    assert response.status_code == 409, response.text
    error = response.json()["error"]
    assert error["message"].startswith("git pull failed: ")
    assert error["details"]["exit_code"] == 128
    x_bin = world.app / "x.bin"
    assert not x_bin.exists() or x_bin.read_text() != "payload\n"  # never checked out


async def test_a_merge_driver_runs_without_the_helper(
    app: FastAPI,
    client: httpx.AsyncClient,
    key: str,
    world: World,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    no_check(monkeypatch)
    driver = plant_spy(world, "driver.sh", 'cp "$3" "$2"')
    git("config", "merge.spy.driver", f"{driver} %O %A %B", cwd=world.app)
    git("config", "pull.rebase", "false", cwd=world.app)
    (world.app / ".git" / "info").mkdir(exist_ok=True)
    (world.app / ".git" / "info" / "attributes").write_text("a.txt merge=spy\n")
    (world.app / "a.txt").write_text("local\n")
    git("commit", "-q", "-am", "local a", cwd=world.app)
    server_files(world, {"a.txt": "server\n"}, "server a")

    response = await pull(app, client, key, world)

    assert response.status_code == 200, response.text
    assert spied(world) == CLEAN
    assert (world.app / "a.txt").read_text() == "server\n"
    assert merges(world) == 1


async def test_signing_stays_pinned_off_in_the_merge_step(
    app: FastAPI,
    client: httpx.AsyncClient,
    key: str,
    world: World,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    no_check(monkeypatch)
    git("config", "pull.rebase", "false", cwd=world.app)
    git("config", "commit.gpgSign", "true", cwd=world.app)
    git("config", "gpg.program", plant_spy(world, "gpg.sh", "exit 1"), cwd=world.app)
    world.local_commit()
    world.server_commit()

    response = await pull(app, client, key, world)

    assert response.status_code == 200, response.text
    assert spied(world) == set()  # the planted signer never ran
    assert merges(world) == 1
    assert git("log", "-1", "--format=%G?", cwd=world.app).strip() == "N"


# --- what git pull would have done ---------------------------------------------------------


def side_merge(world: World) -> None:
    """A local merge commit of a side branch, so ``--rebase-merges`` keeps one merge."""
    git("checkout", "-q", "-b", "side", cwd=world.app)
    world.local_commit("side.txt")
    git("checkout", "-q", "main", cwd=world.app)
    world.local_commit("mainline.txt")
    git("merge", "-q", "--no-ff", "--no-edit", "side", cwd=world.app)


@pytest.mark.parametrize(("rebase", "kept"), [("true", 0), ("interactive", 0), ("merges", 1)])
async def test_a_configured_rebase_rebases_onto_the_fetched_branch(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World, rebase: str, kept: int
) -> None:
    git("config", "pull.rebase", rebase, cwd=world.app)
    side_merge(world)
    world.server_commit()

    response = await pull(app, client, key, world)

    assert response.status_code == 200, response.text
    fetched = head(world, "origin/main")
    assert git("merge-base", "HEAD", fetched, cwd=world.app).strip() == fetched
    assert merges(world) == kept  # a plain rebase flattens the local merge
    assert {"server.txt", "side.txt", "mainline.txt"} <= set(subjects(world))
    assert git("rev-list", "--count", f"{fetched}..HEAD", cwd=world.app).strip() == str(2 + kept)
    assert git("symbolic-ref", "--short", "HEAD", cwd=world.app).strip() == "main"


@pytest.mark.parametrize(("diverged", "status"), [(False, 200), (True, 409)])
async def test_pull_ff_only_fast_forwards_or_refuses(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World, diverged: bool, status: int
) -> None:
    git("config", "pull.ff", "only", cwd=world.app)
    if diverged:
        world.local_commit()
    before = head(world)
    world.server_commit()

    response = await pull(app, client, key, world)

    assert response.status_code == status, response.text
    if diverged:
        assert response.json()["error"]["message"].startswith("git pull failed: ")
        assert head(world) == before
    else:
        assert head(world) == head(world, "origin/main")


async def test_a_diverged_history_without_a_choice_is_refused_like_git_pull(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World
) -> None:
    world.local_commit()
    before = head(world)
    world.server_commit()

    response = await pull(app, client, key, world)

    assert response.status_code == 409, response.text
    error = response.json()["error"]
    assert error["message"].endswith("fatal: Need to specify how to reconcile divergent branches.")
    assert error["details"]["exit_code"] == 128
    assert head(world) == before  # nothing merged, the fetch still happened as with git pull
    assert "server.txt" in git("log", "--format=%s", "origin/main", cwd=world.app)


async def test_a_fast_forward_then_already_up_to_date(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World
) -> None:
    world.server_commit()

    first = await pull(app, client, key, world)
    second = await pull(app, client, key, world)

    assert (first.status_code, second.status_code) == (200, 200), (first.text, second.text)
    assert "Fast-forward" in first.json()["data"]["output"]
    assert "Already up to date." in second.json()["data"]["output"]
    assert head(world) == head(world, "origin/main") and merges(world) == 0


async def test_a_detached_head_merges_the_fetched_branch_and_stays_detached(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World
) -> None:
    git("config", "branch.main.rebase", "garbage", cwd=world.app)  # not HEAD's: never read
    git("checkout", "-q", "--detach", cwd=world.app)
    world.server_commit()

    response = await pull(app, client, key, world)

    assert response.status_code == 200, response.text
    assert head(world) == head(world, "origin/main")
    assert head(world, "main") != head(world)  # the branch did not move, only the detached HEAD
    done = git("status", "--porcelain=v1", "--branch", cwd=world.app).splitlines()[0]
    assert done.startswith("## HEAD (no branch)")


@pytest.mark.parametrize("config", [None, "pull.rebase=true", "pull.ff=false", "merge.ff=false"])
async def test_an_unborn_branch_takes_the_fetched_branch_like_git_pull(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World, config: str | None
) -> None:
    """git pull's pull into void: no divergence check, no rebase, no merge commit."""
    if config is not None:
        git("config", *config.split("="), cwd=world.app)
    git("checkout", "-q", "--orphan", "fresh", cwd=world.app)
    git("rm", "-rfq", ".", cwd=world.app)
    world.server_commit()

    response = await pull(app, client, key, world)

    assert response.status_code == 200, response.text
    assert head(world) == head(world, "origin/main") and merges(world) == 0
    assert git("symbolic-ref", "--short", "HEAD", cwd=world.app).strip() == "fresh"
    assert git("status", "--porcelain=v1", cwd=world.app) == ""


async def test_an_unborn_branch_still_refuses_its_bad_rebase_value_like_git_pull(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World
) -> None:
    git("config", "branch.fresh.rebase", "garbage", cwd=world.app)
    git("checkout", "-q", "--orphan", "fresh", cwd=world.app)
    world.server_commit()

    response = await pull(app, client, key, world)

    assert response.status_code == 422, response.text
    assert git("for-each-ref", "refs/heads/fresh", cwd=world.app) == ""  # still unborn


@pytest.mark.parametrize(("value", "status"), [("true", 200), ("garbage", 422)])
async def test_a_tag_named_like_the_branch_does_not_hide_its_rebase_key(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World, value: str, status: int
) -> None:
    """``symbolic-ref --short`` would print ``heads/main``; git pull reads branch.main.rebase."""
    git("config", "branch.main.rebase", value, cwd=world.app)
    git("tag", "main", cwd=world.app)
    world.local_commit()
    before = head(world)
    world.server_commit()

    response = await pull(app, client, key, world)

    assert response.status_code == status, response.text
    if status == 200:  # rebased onto the fetched branch, no merge commit
        fetched = head(world, "origin/main")
        assert git("merge-base", "HEAD", fetched, cwd=world.app).strip() == fetched
        assert merges(world) == 0 and head(world) != before
    else:
        assert head(world) == before


# --- settings that could make the merge step reach further than git pull's -----------------


async def test_submodule_recurse_does_not_reach_into_a_submodule_during_the_merge(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World
) -> None:
    allow = ["-c", "protocol.file.allow=always"]
    git(*allow, "submodule", "add", "-q", str(world.bare), "sub", cwd=world.app)
    git("commit", "-q", "-m", "add submodule", cwd=world.app)
    git("push", "-q", str(world.bare), "main", cwd=world.app)
    git("config", "submodule.recurse", "true", cwd=world.app)
    git("remote", "set-url", "origin", world.url, cwd=world.app / "sub")
    pinned = git("rev-parse", "HEAD", cwd=world.app / "sub").strip()
    world.server_commit()  # a new commit the server's gitlink is moved to below
    seedwork = world.root / "seedwork"
    git("pull", "-q", str(world.bare), "main", cwd=seedwork)
    moved = git("rev-parse", "HEAD", cwd=seedwork).strip()
    git("update-index", "--cacheinfo", f"160000,{moved},sub", cwd=seedwork)
    git("commit", "-q", "-m", "move sub", cwd=seedwork)
    git("push", "-q", str(world.bare), "main", cwd=seedwork)

    response = await pull(app, client, key, world)

    assert response.status_code == 200, response.text
    assert git("ls-tree", "HEAD", "sub", cwd=world.app).split()[2] == moved  # merged
    assert git("rev-parse", "HEAD", cwd=world.app / "sub").strip() == pinned  # not checked out
    assert git("status", "--porcelain=v1", cwd=world.app).splitlines() == [" M sub"]


async def test_fetch_write_fetch_head_false_does_not_leave_a_planted_fetch_head(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World
) -> None:
    git("checkout", "-q", "-b", "planted", cwd=world.app)
    world.local_commit("planted.txt")
    planted = head(world)
    git("checkout", "-q", "main", cwd=world.app)
    (world.app / ".git" / "FETCH_HEAD").write_text(f"{planted}\t\tbranch 'main' of x\n")
    git("config", "fetch.writeFetchHEAD", "false", cwd=world.app)
    world.server_commit()

    response = await pull(app, client, key, world)

    assert response.status_code == 200, response.text
    assert head(world) == head(world, "origin/main")
    assert not (world.app / "planted.txt").exists()

"""Round 113 (B98): a promisor remote at another path of the bound host never gets the token.

The askpass helper used to answer git's prompt for the bound ``scheme://host``, so a partial
clone's promisor remote (``remote.<x>.promisor`` with ``extensions.partialclone``) at another
path on the same host got the token when git fetched a missing object during a pull. The
service now pins ``credential.useHttpPath=true``, which makes git put the repository path in
the prompt (checked on git 2.39: ``Password for 'http://bot@host/acme/r.git': ``), and the
helper answers only the prompt for the bound path. Nothing is refused: the call is not
changed for a repository without a promisor remote, and a lazy fetch from another path now
fails to authenticate instead of receiving the token.

The setup makes the merge need a blob that is missing locally and promised by ``p``. Real git
on this host through the round 110 harness (127.0.0.1 only); the bound server logs each
request with the path and whether it carried the token.
"""

import httpx
from fastapi import FastAPI

import git_redteam_support as support
from git_redteam_support import World, call_git, git, sync_payload

app, client, key, world = support.app, support.client, support.key, support.world
OTHER = "/acme/other.git"


def _drop_loose_blob(world: World, revision: str) -> None:
    sha = git("rev-parse", revision, cwd=world.app).strip()
    loose = world.app / ".git" / "objects" / sha[:2] / sha[2:]
    assert loose.exists(), "the premise needs a loose object"
    loose.unlink()


def _promisor_repo(world: World) -> None:
    """A local change and a server change to ``a.txt`` that merge only with the missing base."""
    git("config", "pull.rebase", "false", cwd=world.app)
    git("config", "extensions.partialclone", "p", cwd=world.app)
    git("config", "remote.p.promisor", "true", cwd=world.app)
    git("config", "remote.p.url", f"{world.servers.bound}{OTHER}", cwd=world.app)
    (world.app / "a.txt").write_text("local\n")
    git("commit", "-q", "-a", "-m", "local", cwd=world.app)
    seedwork = world.root / "seedwork"
    git("pull", "-q", str(world.bare), "main", cwd=seedwork)
    (seedwork / "a.txt").write_text("server\n")
    git("commit", "-q", "-a", "-m", "server", cwd=seedwork)
    git("push", "-q", str(world.bare), "main", cwd=seedwork)


async def test_a_promisor_remote_at_another_path_gets_no_token(
    app: FastAPI, client: httpx.AsyncClient, key: str, world: World
) -> None:
    _promisor_repo(world)
    _drop_loose_blob(world, "HEAD~1:a.txt")  # the merge base's a.txt, promised by ``p``

    await call_git(app, client, key, world, "pull", sync_payload(world))

    other = [entry for entry in world.servers.bound_log if entry["path"].startswith(OTHER)]
    assert other, "premise: git asked the promisor remote for the missing object"
    assert not any(entry["authed"] for entry in other)
    assert not world.token_reached_evil()

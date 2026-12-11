"""Count the server's open descriptors under preview streams and terminals (round 108, B48).

``measure`` starts the real API and preview proxy in this process the way ``sandfort-server``
does (one event loop, two uvicorn servers, SQLite, the fake driver) and drives them from a
second process (``tests/fd_reserve_child.py``), so what is counted is the server's own table.
Run ``python -m tests.fd_reserve_harness --streams 500 --terminals 8`` for a larger run.
"""

import argparse
import asyncio
import contextlib
import json
import os
import socket
import sys
import tempfile
import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import uvicorn
from alembic import command
from alembic.config import Config

from sandfort.api.app import create_app
from sandfort.api.wiring import sandbox_lookup
from sandfort.auth.api_keys import generate_api_key
from sandfort.config import Settings
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.org import ApiKey, Org, Scope
from sandfort.drivers.fake import FakeDriver
from sandfort.ids import new_api_key_id, new_org_id
from sandfort.main import create_proxy_app

ROOT = Path(__file__).resolve().parents[1]
LOOPBACK = "127.0.0.1"
PEPPER = "measurement-pepper"
STARTED_AT = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)
SETTLE_S = 0.5  # the server finishes accepts and closes before a count
SETTLE_POLL_S = 0.1  # between the re-reads that follow
SETTLE_DEADLINE_S = 5.0  # a count that still moves after this long is returned as it stands
SETTLE_STABLE_READS = 3  # equal consecutive reads that count as settled (B239)
STARTUP_TIMEOUT_S = 20.0
# uvicorn closes an idle keep-alive connection after 5 s by default, which is shorter than a run
# and would drop the keep-alive clients between stages (B239). Held for longer than any run.
KEEP_ALIVE_TIMEOUT_S = 600


@dataclass(frozen=True)
class FdMeasurement:
    """Descriptors of the server process at each stage (absolute counts).

    The servers run inside the test process, so every absolute count also holds what earlier
    tests left open. ``before`` is taken before the servers exist, and ``server_cost`` is the
    warm idle floor the servers themselves add on top of it.
    """

    before: int  # the process before migrate and the servers: whatever the caller already holds
    start: int  # both servers listening, nothing requested
    idle: int  # after one seeded sandbox and the clients closed: the warm idle floor
    with_keepalives: int
    keepalives: int
    with_streams: int
    streams: int
    with_terminals: int
    terminals: int
    after_close: int

    @property
    def server_cost(self) -> int:
        return self.idle - self.before

    @property
    def keepalives_added(self) -> int:
        return self.with_keepalives - self.idle

    @property
    def streams_added(self) -> int:
        return self.with_streams - self.with_keepalives

    @property
    def terminals_added(self) -> int:
        return self.with_terminals - self.with_streams


def open_descriptors() -> int:
    """This process's open descriptors; the listing's own handle is not counted."""
    return len(os.listdir("/dev/fd")) - 1


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind((LOOPBACK, 0))
        port: int = probe.getsockname()[1]
    return port


def migrate(database_url: str) -> None:
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", database_url)
    command.upgrade(config, "head")


async def add_org_key(app: Any) -> str:
    org = Org(id=new_org_id(), name="Measure", slug="measure", created_at=STARTED_AT)
    generated = generate_api_key(PEPPER)
    stored = ApiKey(
        id=new_api_key_id(),
        org_id=org.id,
        name="measure",
        prefix=generated.prefix,
        secret_hash=generated.secret_hash,
        scopes=frozenset({Scope.SANDBOXES_READ, Scope.SANDBOXES_WRITE, Scope.TOOLBOX}),
        created_at=STARTED_AT,
    )
    async with UnitOfWork(app.state.session_factory) as uow:
        await uow.orgs.add(org)
        await uow.api_keys.add(stored)
        await uow.commit()
    return generated.key


class ChildProcess:
    """The load process, driven line by line."""

    def __init__(self, process: asyncio.subprocess.Process) -> None:
        self.process = process

    async def ask(self, cmd: str, n: int = 0) -> dict[str, Any]:
        assert self.process.stdin is not None and self.process.stdout is not None
        self.process.stdin.write(json.dumps({"cmd": cmd, "n": n}).encode() + b"\n")
        await self.process.stdin.drain()
        raw = await asyncio.wait_for(self.process.stdout.readline(), timeout=120)
        answer: dict[str, Any] = json.loads(raw)
        if "error" in answer:
            raise RuntimeError(f"load process {cmd}: {answer['error']}")
        return answer

    async def stop(self) -> None:
        assert self.process.stdin is not None
        with contextlib.suppress(ConnectionError):
            self.process.stdin.write(b'{"cmd": "quit"}\n')
            await self.process.stdin.drain()
        await asyncio.wait_for(self.process.wait(), timeout=20)


async def spawn(api_port: int, proxy_port: int, key: str) -> ChildProcess:
    env = {**os.environ, "PYTHONPATH": f"{ROOT / 'src'}{os.pathsep}{ROOT}"}
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "tests.fd_reserve_child",
        str(api_port),
        str(proxy_port),
        key,
        cwd=ROOT,
        env=env,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
    )
    return ChildProcess(process)


async def settled() -> int:
    """Wait SETTLE_S, then re-read until the count holds still, so closing sockets are gone.

    Descriptors of the previous phase can still be closing after SETTLE_S, and one read then
    reports a count that is too high. Three equal reads in a row end the wait, and the deadline
    ends it for a count that never settles. This is not what caused the B239 drop of 32, which
    was the idle keep-alive connections expiring (see KEEP_ALIVE_TIMEOUT_S).
    """
    await asyncio.sleep(SETTLE_S)
    deadline = time.monotonic() + SETTLE_DEADLINE_S
    recent = [open_descriptors()]
    while time.monotonic() < deadline:
        if len(recent) >= SETTLE_STABLE_READS and len(set(recent[-SETTLE_STABLE_READS:])) == 1:
            break
        await asyncio.sleep(SETTLE_POLL_S)
        recent.append(open_descriptors())
    return recent[-1]


async def stage(child: ChildProcess, cmd: str, count: int) -> tuple[int, int]:
    """Run one load command and return (descriptors with the load held, count asked for)."""
    await child.ask(cmd, count)
    return await settled(), count


async def run_stages(
    app: Any, child: ChildProcess, before: int, streams: int, terminals: int, keepalives: int
) -> FdMeasurement:
    start = open_descriptors()
    upstream = await child.ask("init")
    sandbox = await child.ask("seed")
    lookup = sandbox_lookup(app.state.session_factory)
    found = await lookup(sandbox["sandbox_id"])
    assert found is not None
    driver = app.state.driver
    assert isinstance(driver, FakeDriver)
    driver.register_endpoint(found.driver_ref or "", LOOPBACK, upstream["upstream_port"])
    idle = await settled()
    with_keepalives, _ = await stage(child, "keepalives", keepalives)
    with_streams, _ = await stage(child, "streams", streams)
    with_terminals, _ = await stage(child, "terminals", terminals)
    await child.ask("close")
    after_close = await settled()
    return FdMeasurement(
        before=before,
        start=start,
        idle=idle,
        with_keepalives=with_keepalives,
        keepalives=keepalives,
        with_streams=with_streams,
        streams=streams,
        with_terminals=with_terminals,
        terminals=terminals,
        after_close=after_close,
    )


async def measure(*, streams: int, terminals: int, keepalives: int) -> FdMeasurement:
    """Serve the app, apply the load stage by stage and count descriptors at each stage."""
    before = open_descriptors()
    with tempfile.TemporaryDirectory() as workdir:
        url = f"sqlite+aiosqlite:///{Path(workdir) / 'fd.db'}"
        migrate(url)
        api_port, proxy_port = free_port(), free_port()
        settings = Settings(
            driver="fake",
            database_url=url,
            api_key_pepper=PEPPER,
            host=LOOPBACK,
            port=api_port,
            proxy_port=proxy_port,
            proxy_enabled=True,
            max_ptys_per_org=0,
        )
        app = create_app(settings)
        proxy = create_proxy_app(settings, api_app=app)
        servers = [
            uvicorn.Server(
                uvicorn.Config(
                    a,
                    host=LOOPBACK,
                    port=p,
                    log_config=None,
                    access_log=False,
                    timeout_keep_alive=KEEP_ALIVE_TIMEOUT_S,
                )
            )
            for a, p in ((app, api_port), (proxy, proxy_port))
        ]
        serving = asyncio.gather(*(server.serve() for server in servers))
        try:
            await _wait_started(servers)
            key = await add_org_key(app)
            child = await spawn(api_port, proxy_port, key)
            try:
                return await run_stages(app, child, before, streams, terminals, keepalives)
            finally:
                await child.stop()
        finally:
            for server in servers:
                server.should_exit = True
            await serving


async def _wait_started(servers: Sequence[uvicorn.Server]) -> None:
    async def ready() -> None:
        while not all(server.started for server in servers):
            await asyncio.sleep(0.05)

    await asyncio.wait_for(ready(), timeout=STARTUP_TIMEOUT_S)


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Count server descriptors under load.")
    parser.add_argument("--streams", type=int, default=200)
    parser.add_argument("--terminals", type=int, default=8)
    parser.add_argument("--keepalives", type=int, default=100)
    args = parser.parse_args(argv)
    result = asyncio.run(
        measure(streams=args.streams, terminals=args.terminals, keepalives=args.keepalives)
    )
    print(
        json.dumps(
            result.__dict__
            | {
                "keepalives_added": result.keepalives_added,
                "streams_added": result.streams_added,
                "terminals_added": result.terminals_added,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()

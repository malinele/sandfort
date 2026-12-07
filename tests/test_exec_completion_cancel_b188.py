"""Round 118 (B188, B189, B178): the completion row under native task cancellation.

B188. ``anyio.CancelScope(shield=True)`` does not stop a native ``Task.cancel()``. A second cancel
that landed while the ``cancelled`` row was written dropped the row with no log line. The row is
now written by a task of its own that a repeated cancel cannot interrupt, and a write that is
itself cancelled (the event loop shutting down) logs the lost row.

B189. ``started_sandbox`` commits the first row and then closes its unit of work. A cancel that
landed in that close left a first row with no completion row and no log line. For a listed org
the ``cancelled`` row is now written there too. A cancel during the commit itself cannot tell
whether the first row was kept, so it writes no completion row and logs why.

B178. An unexpected error was logged twice for any org, and a third time for a listed org by
the completion row's outcome. It is now logged once for every org.
"""

import asyncio
import logging
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Any

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI

from sandfort.api.app import create_app
from sandfort.api.routes.toolbox import process as process_routes
from sandfort.api.routes.toolbox import process_audit
from sandfort.auth.api_keys import generate_api_key
from sandfort.auth.principal import Principal
from sandfort.config import Settings
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.events import ActorType, AuditEvent, AuditOutcome
from sandfort.domain.org import ApiKey, Org, Scope
from sandfort.drivers.base import ExecRequest, ExecResult
from sandfort.drivers.fake import FakeDriver
from sandfort.ids import new_api_key_id, new_org_id

ORG = "org_listed"
UNLISTED = "org_other"
STEP_S = 0.01
BLOCK_S = 10.0
WAIT_STEPS = 200
NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
LOGGER = process_audit.__name__
CANCELLED_DETAILS = {"exec_audit_id": "aud_1", "result": "cancelled"}
STARTED = AuditEvent(
    id="aud_1",
    org_id=ORG,
    actor_type=ActorType.API_KEY,
    actor_id="key_1",
    action="toolbox.process.execute",
    target_type="sandbox",
    target_id="sbx_1",
    request_id="req_1",
    occurred_at=NOW,
)


class SlowUnitOfWork:
    """Awaits on entry, on commit and (when asked) on exit; ``store`` keeps what a commit kept."""

    def __init__(
        self,
        store: list[dict[str, Any]],
        *,
        entered: asyncio.Event | None = None,
        commit_blocks: asyncio.Event | None = None,
        exit_blocks: asyncio.Event | None = None,
    ) -> None:
        self.pending: list[dict[str, Any]] = []
        self.store = store
        self.entered = entered
        self.commit_blocks = commit_blocks
        self.exit_blocks = exit_blocks

    async def __aenter__(self) -> "SlowUnitOfWork":
        if self.entered is not None:
            self.entered.set()
        await asyncio.sleep(STEP_S)
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.pending.clear()
        if self.exit_blocks is not None:
            self.exit_blocks.set()
            await asyncio.sleep(BLOCK_S)

    async def commit(self) -> None:
        if self.commit_blocks is not None:
            self.commit_blocks.set()
            await asyncio.sleep(BLOCK_S)
        await asyncio.sleep(STEP_S)
        self.store.extend(self.pending)
        self.pending.clear()


class SlowRecorder:
    async def record(self, uow: SlowUnitOfWork, **row: Any) -> AuditEvent:
        await asyncio.sleep(STEP_S)
        uow.pending.append(row)
        return STARTED.model_copy(update={"org_id": row["org_id"], "action": row["action"]})


def rows_of(store: list[dict[str, Any]]) -> "process_audit.CompletionRows":
    return process_audit.CompletionRows(
        open_uow=lambda: SlowUnitOfWork(store),  # type: ignore[arg-type, return-value]
        recorder=SlowRecorder(),  # type: ignore[arg-type]
        enabled_orgs=frozenset({ORG}),
    )


async def eventually(condition: Callable[[], bool]) -> None:
    for _ in range(WAIT_STEPS):
        if condition():
            return
        await asyncio.sleep(STEP_S)


def warnings_about(caplog: pytest.LogCaptureFixture, audit_id: str) -> list[str]:
    return [
        record.getMessage()
        for record in caplog.records
        if record.name == LOGGER
        and record.levelno == logging.WARNING
        and audit_id in record.getMessage()
    ]


async def with_row(
    call: Any, store: list[dict[str, Any]], entered: asyncio.Event
) -> process_routes.ExecOutcome:
    return await process_audit.with_completion_row(  # type: ignore[no-any-return]
        call,
        open_uow=lambda: SlowUnitOfWork(store, entered=entered),  # type: ignore[arg-type, return-value]
        recorder=SlowRecorder(),  # type: ignore[arg-type]
        started=STARTED,
        enabled_orgs=frozenset({ORG}),
    )


# --- B188 -----------------------------------------------------------------------------


async def test_a_second_native_cancel_during_the_cancelled_write_keeps_the_row(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.WARNING, logger=LOGGER)
    store: list[dict[str, Any]] = []
    entered = asyncio.Event()
    task = asyncio.ensure_future(with_row(asyncio.sleep(BLOCK_S), store, entered))
    await asyncio.sleep(STEP_S)

    task.cancel()
    await entered.wait()
    task.cancel()

    with pytest.raises(asyncio.CancelledError):
        await task
    await eventually(lambda: bool(store))
    [row] = store
    assert row["details"] == CANCELLED_DETAILS
    assert row["outcome"] is AuditOutcome.ERROR
    assert warnings_about(caplog, "aud_1"), caplog.text


async def test_a_cancel_during_the_exited_write_keeps_the_row(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.WARNING, logger=LOGGER)
    store: list[dict[str, Any]] = []
    entered = asyncio.Event()

    async def finished() -> process_routes.ExecOutcome:
        return process_routes.ExecOutcome(ExecResult(exit_code=3))

    task = asyncio.ensure_future(with_row(finished(), store, entered))
    await entered.wait()
    task.cancel()

    with pytest.raises(asyncio.CancelledError):
        await task
    await eventually(lambda: bool(store))
    [row] = store
    assert row["details"]["result"] == "exited"
    assert row["details"]["exit_code"] == 3
    assert warnings_about(caplog, "aud_1"), caplog.text


async def test_a_write_cancelled_by_shutdown_logs_the_lost_row(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.WARNING, logger=LOGGER)
    store: list[dict[str, Any]] = []
    entered = asyncio.Event()
    task = asyncio.ensure_future(with_row(asyncio.sleep(BLOCK_S), store, entered))
    await asyncio.sleep(STEP_S)
    task.cancel()
    await entered.wait()

    # As asyncio.run does on shutdown: every task left is cancelled.
    for other in asyncio.all_tasks():
        if other is not asyncio.current_task():
            other.cancel()

    with pytest.raises(asyncio.CancelledError):
        await task
    await asyncio.sleep(STEP_S * 3)
    assert store == []
    assert any("not written" in message for message in warnings_about(caplog, "aud_1"))


# --- B189 -----------------------------------------------------------------------------


async def started_then_cancelled(
    monkeypatch: pytest.MonkeyPatch,
    org_id: str,
    store: list[dict[str, Any]],
    **blocks: asyncio.Event,
) -> None:
    async def loaded(*args: Any) -> str:
        return "sandbox"

    monkeypatch.setattr(process_audit, "load_started_sandbox", loaded)
    first: list[dict[str, Any]] = []
    uow = SlowUnitOfWork(first, **blocks)
    task = asyncio.ensure_future(
        process_audit.started_sandbox(
            uow,  # type: ignore[arg-type]
            SlowRecorder(),  # type: ignore[arg-type]
            Principal(org_id=org_id, key_id="key_1", scopes=frozenset()),
            "sbx_1",
            "toolbox.process.execute",
            {},
            rows_of(store),
        )
    )
    [event] = blocks.values()
    await event.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


async def test_a_cancel_after_the_first_row_was_committed_writes_the_cancelled_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store: list[dict[str, Any]] = []

    await started_then_cancelled(monkeypatch, ORG, store, exit_blocks=asyncio.Event())

    await eventually(lambda: bool(store))
    [row] = store
    assert row["action"] == "toolbox.process.execute.completed"
    assert row["details"] == CANCELLED_DETAILS
    assert row["outcome"] is AuditOutcome.ERROR


async def test_a_cancel_after_the_commit_writes_nothing_for_an_org_not_listed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store: list[dict[str, Any]] = []

    await started_then_cancelled(monkeypatch, UNLISTED, store, exit_blocks=asyncio.Event())

    await asyncio.sleep(STEP_S * 5)
    assert store == []


async def test_a_cancel_during_the_commit_writes_no_row_and_logs_why(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger=LOGGER)
    store: list[dict[str, Any]] = []

    await started_then_cancelled(monkeypatch, ORG, store, commit_blocks=asyncio.Event())

    await asyncio.sleep(STEP_S * 5)
    assert store == []
    assert any("commit" in message for message in warnings_about(caplog, "aud_1")), caplog.text


# --- the routes, and B178 -----------------------------------------------------------------

PEPPER = "test-pepper"
LISTED = new_org_id()
OTHER = new_org_id()
ROOT = Path(__file__).resolve().parents[1]
FULL_ACCESS = frozenset({Scope.SANDBOXES_READ, Scope.SANDBOXES_WRITE, Scope.TOOLBOX})


@pytest.fixture
async def app(tmp_path: Path) -> AsyncIterator[FastAPI]:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'cancel.db'}"
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    settings = Settings(
        driver="fake",
        database_url=url,
        api_key_pepper=PEPPER,
        exec_transcript_org_ids=frozenset({LISTED}),
    )
    application = create_app(settings)
    application.include_router(process_routes.router)
    try:
        yield application
    finally:
        await application.state.engine.dispose()


async def call_route(app: FastAPI, org_id: str, route: str, body: dict[str, Any]) -> int:
    org = Org(id=org_id, name=org_id, slug=org_id.lower().replace("_", "-"), created_at=NOW)
    generated = generate_api_key(PEPPER)
    stored = ApiKey(
        id=new_api_key_id(),
        org_id=org_id,
        name="ci",
        prefix=generated.prefix,
        secret_hash=generated.secret_hash,
        scopes=FULL_ACCESS,
        created_at=NOW,
    )
    async with UnitOfWork(app.state.session_factory) as uow:
        await uow.orgs.add(org)
        await uow.api_keys.add(stored)
        await uow.commit()
    auth = {"Authorization": f"Bearer {generated.key}"}
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
        created = await http.post("/v1/sandboxes", headers=auth, json={})
        sandbox_id = created.json()["data"]["id"]
        path = f"/v1/sandboxes/{sandbox_id}/toolbox/process/{route}"
        response = await http.post(path, headers=auth, json=body)
    return response.status_code


async def unhandled_lines(app: FastAPI, caplog: pytest.LogCaptureFixture, org_id: str) -> int:
    caplog.clear()
    assert await call_route(app, org_id, "execute", {"command": "ls"}) == 500
    return sum(record.getMessage() == "unhandled error" for record in caplog.records)


async def test_an_unexpected_error_is_logged_once_for_a_listed_and_an_unlisted_org(
    app: FastAPI, caplog: pytest.LogCaptureFixture
) -> None:
    def broken(env: Any, request: ExecRequest) -> ExecResult:
        raise RuntimeError("driver bug")

    fake = app.state.driver
    assert isinstance(fake, FakeDriver)
    fake.exec_handler = broken
    caplog.set_level(logging.ERROR)

    baseline = await unhandled_lines(app, caplog, OTHER)
    listed = await unhandled_lines(app, caplog, LISTED)

    # The completion row states the failure without logging it, and the app logs it once.
    assert (baseline, listed) == (1, 1), caplog.text


@pytest.mark.parametrize(
    ("route", "body"),
    [("execute", {"command": "ls"}), ("code-run", {"language": "python", "code": "1"})],
)
async def test_both_routes_hand_the_completion_rows_to_started_sandbox(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch, route: str, body: dict[str, Any]
) -> None:
    seen: list[Any] = []
    original = process_routes.started_sandbox

    async def spy(*args: Any) -> Any:
        seen.append(args[-1])
        return await original(*args)

    monkeypatch.setattr(process_routes, "started_sandbox", spy)

    assert await call_route(app, LISTED, route, body) == 200

    [rows] = seen
    assert isinstance(rows, process_audit.CompletionRows)
    assert LISTED in rows.enabled_orgs

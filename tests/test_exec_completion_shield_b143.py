"""Round 117 (B143 review): the ``cancelled`` completion row survives a cancel scope.

A request can be cancelled by a cancel scope (server shutdown, a task group that is torn
down), not only by a bare ``CancelledError``. While that scope stays cancelled, every await
inside it is cancelled again, so the completion row is written under a shielded scope. The
unit of work and the recorder here await on entry, on record and on commit, as the database
does, so a write that is not shielded is cut off before it commits.
"""

import asyncio
from datetime import UTC, datetime
from types import TracebackType
from typing import Any

import anyio

from sandfort.api.routes.toolbox import process_audit
from sandfort.domain.events import ActorType, AuditEvent, AuditOutcome

ORG = "org_listed"
STEP_S = 0.01
BLOCK_S = 10.0
NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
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
    """Awaits on entry and on commit; ``committed`` holds what a commit kept."""

    def __init__(self, store: list[dict[str, Any]]) -> None:
        self.pending: list[dict[str, Any]] = []
        self.store = store

    async def __aenter__(self) -> "SlowUnitOfWork":
        await asyncio.sleep(STEP_S)
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.pending.clear()

    async def commit(self) -> None:
        await asyncio.sleep(STEP_S)
        self.store.extend(self.pending)
        self.pending.clear()


class SlowRecorder:
    async def record(self, uow: SlowUnitOfWork, **row: Any) -> None:
        await asyncio.sleep(STEP_S)
        uow.pending.append(row)


async def test_a_cancel_scope_cancellation_still_commits_the_cancelled_row() -> None:
    committed: list[dict[str, Any]] = []

    with anyio.CancelScope() as scope:

        async def blocks() -> Any:
            scope.cancel()
            await asyncio.sleep(BLOCK_S)

        await process_audit.with_completion_row(
            blocks(),
            open_uow=lambda: SlowUnitOfWork(committed),  # type: ignore[arg-type, return-value]
            recorder=SlowRecorder(),  # type: ignore[arg-type]
            started=STARTED,
            enabled_orgs=frozenset({ORG}),
        )

    assert scope.cancelled_caught is True
    [row] = committed
    assert row["action"] == "toolbox.process.execute.completed"
    assert row["outcome"] is AuditOutcome.ERROR
    assert row["details"] == {"exec_audit_id": "aud_1", "result": "cancelled"}
    assert row["request_id"] == "req_1"

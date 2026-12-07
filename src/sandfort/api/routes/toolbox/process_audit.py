"""The audit rows of ``/process/execute`` and ``/process/code-run``.

The first row (``toolbox.process.execute`` or ``toolbox.process.code_run``) is written in the
unit of work that loads the sandbox, before the driver is touched, so it cannot hold the exit
code. For an org listed in ``SANDFORT_EXEC_TRANSCRIPT_ORG_IDS`` (B1) a second row,
``<action>.completed``, is written after the call ended (B143). It carries the first row's
actor, target, request id, ip and user agent, the first row's id under ``exec_audit_id``, and:

* ``result`` ``exited`` with ``exit_code`` and ``stop_reason`` for a command that finished;
* ``result`` ``timed_out`` or ``client_disconnected`` with ``stop_reason`` and no exit code;
* ``result`` ``failed`` with the ``status`` and ``error_code`` the client is told, outcome
  ``denied`` or ``error`` as the error handler would record it (``audit_outcome_for``); this row
  states the refusal, so the handler writes no ``request.denied`` or ``request.failed`` row;
* ``result`` ``cancelled``, outcome ``error``, when the request itself was cancelled.

The first row's ``stdin``, and the ``args`` of a code run for a listed org, are wrapped in
``KeyedInput`` (B192): the recorder stores a digest keyed with a key derived from
``SANDFORT_AUDIT_CHAIN_KEY`` and the row's org, and the byte length, or the byte length alone
without that key, never an unsalted digest a reader could test guesses against.

It never holds stdout or stderr. The write is best effort: a failure is logged and the answer is
returned, because the command already ran. A replay of a keyed exec runs nothing and writes no
completion row. An org that is not listed gets no second row.

The completion row is written by a task of its own (B188). An anyio shield holds off a cancel
scope, but a native ``Task.cancel()`` still ends the wait; the write then goes on and the
request's cancellation is logged and raised. A write that is itself cancelled (the event loop
shutting down) logs the lost row. A cancellation that lands after the first row was committed,
while its unit of work closes, writes the ``cancelled`` row too (B189). One that lands during
the commit cannot tell whether the first row was kept, so it writes no completion row and logs
that.
"""

import asyncio
import logging
from collections.abc import Awaitable, Callable, Collection
from dataclasses import dataclass
from typing import Any, Protocol

import anyio

from sandfort.api.errors import audit_outcome_for
from sandfort.api.schemas.toolbox_process import CodeRunRequest, ExecuteRequest
from sandfort.auth.principal import Principal
from sandfort.clock import SystemClock
from sandfort.db.repositories.ports import UnitOfWorkPort
from sandfort.domain.events import ActorType, AuditEvent, AuditOutcome
from sandfort.domain.sandbox import Sandbox
from sandfort.drivers.base import ExecResult
from sandfort.services.audit import AuditRecorder
from sandfort.services.audit_digest import keyed_input
from sandfort.services.exec_transcript_audit import with_command_text
from sandfort.toolbox.guards import load_started_sandbox

EXECUTE_ACTION = "toolbox.process.execute"
CODE_RUN_ACTION = "toolbox.process.code_run"
COMPLETED_SUFFIX = ".completed"
EXEC_AUDIT_ID_KEY = "exec_audit_id"
RESULT_KEY = "result"
EXIT_CODE_KEY = "exit_code"
STOP_REASON_KEY = "stop_reason"
RESULT_EXITED = "exited"
RESULT_TIMED_OUT = "timed_out"
RESULT_CLIENT_GONE = "client_disconnected"
RESULT_FAILED = "failed"
RESULT_CANCELLED = "cancelled"

logger = logging.getLogger(__name__)

_CLOCK = SystemClock()
# The completion writes in flight. The event loop keeps only a weak reference to a task, so a
# write that outlives the request it belongs to is held here until it is done.
_WRITES_IN_FLIGHT: set[asyncio.Future[None]] = set()


class FinishedExec(Protocol):
    """What the route's ``ExecOutcome`` gives this module."""

    @property
    def result(self) -> ExecResult: ...

    @property
    def stop_reason(self) -> str | None: ...

    @property
    def client_gone(self) -> bool: ...


@dataclass(frozen=True, slots=True)
class CompletionRows:
    """Where the completion rows of a route go, and which orgs get them."""

    open_uow: Callable[[], UnitOfWorkPort]
    recorder: AuditRecorder
    enabled_orgs: Collection[str]

    async def after[Finished: FinishedExec](
        self, call: Awaitable[Finished], started: AuditEvent
    ) -> Finished:
        """``with_completion_row`` of ``call`` for the first row ``started``."""
        return await with_completion_row(
            call,
            open_uow=self.open_uow,
            recorder=self.recorder,
            started=started,
            enabled_orgs=self.enabled_orgs,
        )


def completion_action(action: str) -> str:
    """The completion row's action, the first row's action plus ``.completed``."""
    return action + COMPLETED_SUFFIX


def execute_details(body: ExecuteRequest, org_id: str, enabled: Collection[str]) -> dict[str, Any]:
    """The details of the first execute row (redacted by the recorder), with B1's command text."""
    details = {
        "command": body.command,
        "args": body.argv,
        "cwd": body.cwd,
        "env": body.env,
        "stdin": keyed_input(body.stdin),
        "timeout_s": body.timeout_s,
    }
    source_key = "command" if body.argv is None else "args"
    return with_command_text(details, source_key, org_id=org_id, enabled_orgs=enabled)


def code_run_details(body: CodeRunRequest, org_id: str, enabled: Collection[str]) -> dict[str, Any]:
    """The details of the first code-run row, with B1's command text.

    For a listed org the code is stored as text and its argv gets a keyed digest (B192).
    """
    argv = keyed_input(body.argv) if org_id in enabled else body.argv
    details = {
        "language": body.language,
        "code": body.code,
        "args": argv,
        "cwd": body.cwd,
        "env": body.env,
        "timeout_s": body.timeout_s,
    }
    return with_command_text(details, "code", org_id=org_id, enabled_orgs=enabled)


async def started_sandbox(
    uow: UnitOfWorkPort,
    recorder: AuditRecorder,
    principal: Principal,
    sandbox_id: str,
    action: str,
    details: dict[str, Any],
    rows: CompletionRows | None = None,
) -> tuple[Sandbox, AuditEvent]:
    """Guard the sandbox, then audit the call (redacted) before the driver is touched.

    With ``rows``, a cancellation after the row was written is recorded for a listed org (B189).
    """
    event: AuditEvent | None = None
    committed = False
    try:
        async with uow:
            sandbox = await load_started_sandbox(uow, principal.org_id, sandbox_id, _CLOCK)
            event = await recorder.record(
                uow,
                org_id=principal.org_id,
                actor_type=ActorType.API_KEY,
                actor_id=principal.key_id,
                action=action,
                target_type="sandbox",
                target_id=sandbox_id,
                details=details,
            )
            await uow.commit()
            committed = True
            return sandbox, event
    except asyncio.CancelledError:
        if rows is not None and event is not None:
            await _cancelled_after_first_row(rows, event, committed=committed)
        raise


async def _cancelled_after_first_row(
    rows: CompletionRows, started: AuditEvent, *, committed: bool
) -> None:
    """Record a cancellation that landed after ``started`` was written, before the call ran.

    After the commit (the unit of work was closing) the ``cancelled`` row is written. During the
    commit nobody can tell whether ``started`` was kept, so no row refers to it and a line is
    logged instead.
    """
    if started.org_id not in rows.enabled_orgs:
        return
    if not committed:
        logger.warning(
            "audit row %s may not be kept: the request was cancelled during its commit,"
            " so no completion row is written",
            started.id,
        )
        return
    cancelled = {RESULT_KEY: RESULT_CANCELLED}
    await _write(rows.open_uow, rows.recorder, started, AuditOutcome.ERROR, cancelled)


def finished_details(outcome: FinishedExec) -> dict[str, Any]:
    """The ``result`` of a call that returned; the exit code only for a command that exited."""
    if outcome.client_gone:
        return {RESULT_KEY: RESULT_CLIENT_GONE, STOP_REASON_KEY: outcome.stop_reason}
    if outcome.result.timed_out:
        return {RESULT_KEY: RESULT_TIMED_OUT, STOP_REASON_KEY: outcome.stop_reason}
    return {
        RESULT_KEY: RESULT_EXITED,
        EXIT_CODE_KEY: outcome.result.exit_code,
        STOP_REASON_KEY: outcome.stop_reason,
    }


async def _record(
    open_uow: Callable[[], UnitOfWorkPort],
    recorder: AuditRecorder,
    started: AuditEvent,
    outcome: AuditOutcome,
    details: dict[str, Any],
) -> None:
    """Write the completion row of ``started``; a failure is logged, never raised."""
    try:
        async with open_uow() as uow:
            await recorder.record(
                uow,
                org_id=started.org_id,
                actor_type=started.actor_type,
                actor_id=started.actor_id,
                action=completion_action(started.action),
                target_type=started.target_type,
                target_id=started.target_id,
                outcome=outcome,
                request_id=started.request_id,
                ip=started.ip,
                user_agent=started.user_agent,
                details={EXEC_AUDIT_ID_KEY: started.id, **details},
            )
            await uow.commit()
    except asyncio.CancelledError:
        logger.warning("completion audit row of %s not written: cancelled", started.id)
        raise
    except Exception:
        logger.exception("could not write the completion audit row of %s", started.id)


async def _write(
    open_uow: Callable[[], UnitOfWorkPort],
    recorder: AuditRecorder,
    started: AuditEvent,
    outcome: AuditOutcome,
    details: dict[str, Any],
) -> None:
    """``_record`` as a task of its own, which a cancellation of the caller does not stop.

    The shield holds off a cancel scope. A native ``Task.cancel()`` of the caller still ends the
    wait: the write goes on, and the cancellation is logged and raised.
    """
    write = asyncio.ensure_future(_record(open_uow, recorder, started, outcome, details))
    _WRITES_IN_FLIGHT.add(write)
    write.add_done_callback(_WRITES_IN_FLIGHT.discard)
    with anyio.CancelScope(shield=True):
        try:
            await asyncio.shield(write)
        except asyncio.CancelledError:
            if not write.done():
                logger.warning(
                    "completion audit row of %s: the request was cancelled while the row was"
                    " written, the write goes on",
                    started.id,
                )
            raise


async def with_completion_row[Finished: FinishedExec](
    call: Awaitable[Finished],
    *,
    open_uow: Callable[[], UnitOfWorkPort],
    recorder: AuditRecorder,
    started: AuditEvent,
    enabled_orgs: Collection[str],
) -> Finished:
    """Await ``call``; for a listed org, then write the completion row of ``started``.

    An error or a cancellation is recorded and raised on unchanged.
    """
    if started.org_id not in enabled_orgs:
        return await call
    try:
        outcome = await call
    except asyncio.CancelledError:
        details = {RESULT_KEY: RESULT_CANCELLED}
        await _write(open_uow, recorder, started, AuditOutcome.ERROR, details)
        raise
    except Exception as exc:
        # The handler that answers ``exc`` logs it; the row only states it (B178).
        refusal, told = audit_outcome_for(exc, log_unknown=False)
        await _write(open_uow, recorder, started, refusal, {RESULT_KEY: RESULT_FAILED, **told})
        raise
    await _write(open_uow, recorder, started, AuditOutcome.SUCCESS, finished_details(outcome))
    return outcome

"""Round 117 (B143): a completion audit row with the exit code, for an opted-in org.

The ``toolbox.process.execute`` and ``toolbox.process.code_run`` rows are written before the
driver runs, so they cannot hold the exit code. For an org listed in
``SANDFORT_EXEC_TRANSCRIPT_ORG_IDS`` a second row, ``<action>.completed``, is written after the
driver returned. It carries the same request id and actor as the first row, the first row's id
under ``exec_audit_id``, the ``result`` and, only for a command that exited, the ``exit_code``.
No stdout or stderr. A timeout, a client that left, or a failure records the result without an
exit code. An org that is not listed gets no new row. FakeDriver, temp SQLite, httpx.
"""

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI

from sandfort.api.app import create_app
from sandfort.api.routes.toolbox import process as process_routes
from sandfort.api.routes.toolbox import process_audit
from sandfort.api.schemas.toolbox_process import STOP_REASON_OOM_KILLED
from sandfort.auth.api_keys import generate_api_key
from sandfort.clock import FrozenClock
from sandfort.config import Settings
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.events import ActorType, AuditEvent, AuditOutcome
from sandfort.domain.org import ApiKey, Org, Scope
from sandfort.drivers.base import ExecRequest, ExecResult
from sandfort.drivers.errors import DriverConflict, DriverTimeout
from sandfort.drivers.fake import FakeDriver
from sandfort.ids import new_api_key_id, new_org_id
from sandfort.services.audit import AuditRecorder
from sandfort.services.audit_chain import verify_chain

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
PEPPER = "test-pepper"
BASE = "/v1/sandboxes"
FULL_ACCESS = frozenset({Scope.SANDBOXES_READ, Scope.SANDBOXES_WRITE, Scope.TOOLBOX})
EXECUTE = "toolbox.process.execute"
CODE_RUN = "toolbox.process.code_run"
EXECUTE_DONE = "toolbox.process.execute.completed"
CODE_RUN_DONE = "toolbox.process.code_run.completed"
STDOUT_TEXT = b"stdout-words-never-stored"
STDERR_TEXT = b"stderr-words-never-stored"
EXIT_CODE = 3

LISTED = new_org_id()
OTHER = new_org_id()

Handler = Callable[[Mapping[str, str], ExecRequest], ExecResult]


def exits_with(code: int) -> Handler:
    def handler(env: Mapping[str, str], request: ExecRequest) -> ExecResult:
        return ExecResult(exit_code=code, stdout=STDOUT_TEXT, stderr=STDERR_TEXT)

    return handler


def raises(error: Exception) -> Handler:
    def handler(env: Mapping[str, str], request: ExecRequest) -> ExecResult:
        raise error

    return handler


@pytest.fixture
async def app(tmp_path: Path) -> AsyncIterator[FastAPI]:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'completion.db'}"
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
    fake = application.state.driver
    assert isinstance(fake, FakeDriver)
    fake.exec_handler = exits_with(EXIT_CODE)
    try:
        yield application
    finally:
        await application.state.engine.dispose()


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
        yield http


async def org_key(app: FastAPI, org_id: str) -> str:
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
    return generated.key


async def run(
    app: FastAPI,
    client: httpx.AsyncClient,
    org_id: str,
    route: str,
    body: Mapping[str, Any],
    *,
    status: int = 200,
    headers: Mapping[str, str] | None = None,
) -> list[AuditEvent]:
    """Create a sandbox in ``org_id``, call ``route`` and return the rows written after create."""
    key = await org_key(app, org_id)
    auth = {"Authorization": f"Bearer {key}"}
    created = await client.post(BASE, headers=auth, json={})
    assert created.status_code == 201, created.text
    sandbox_id = created.json()["data"]["id"]
    path = f"{BASE}/{sandbox_id}/toolbox/process/{route}"
    response = await client.post(path, headers={**auth, **(headers or {})}, json=body)
    assert response.status_code == status, response.text
    async with UnitOfWork(app.state.session_factory) as uow:
        rows = list(await uow.audit.list(org_id, limit=50))
    return [row for row in rows if row.action != "sandbox.create"]


def set_handler(app: FastAPI, handler: Handler) -> None:
    fake = app.state.driver
    assert isinstance(fake, FakeDriver)
    fake.exec_handler = handler


async def chain_findings(app: FastAPI, org_id: str) -> list[Any]:
    async with UnitOfWork(app.state.session_factory) as uow:
        rows = list(await uow.audit.list_chained(org_id, limit=50))
    return list(verify_chain(rows))


# --- execute ---------------------------------------------------------------------


async def test_a_listed_exec_writes_a_completion_row_with_the_exit_code(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    rows = await run(app, client, LISTED, "execute", {"command": "exit 3"})

    assert [row.action for row in rows] == [EXECUTE, EXECUTE_DONE]
    started, done = rows
    assert done.outcome is AuditOutcome.SUCCESS
    assert done.details == {
        "exec_audit_id": started.id,
        "result": "exited",
        "exit_code": EXIT_CODE,
        "stop_reason": None,
    }
    assert done.request_id is not None
    assert done.request_id == started.request_id
    assert (done.actor_type, done.actor_id) == (started.actor_type, started.actor_id)
    assert (done.target_type, done.target_id) == ("sandbox", started.target_id)
    text = repr([row.details for row in rows])
    assert all(output.decode() not in text for output in (STDOUT_TEXT, STDERR_TEXT))
    assert await chain_findings(app, LISTED) == []


async def test_an_exit_code_of_zero_is_recorded(app: FastAPI, client: httpx.AsyncClient) -> None:
    set_handler(app, exits_with(0))

    rows = await run(app, client, LISTED, "execute", {"argv": ["true"]})

    assert (rows[-1].action, rows[-1].details["exit_code"]) == (EXECUTE_DONE, 0)


@pytest.mark.parametrize(
    ("route", "body", "action"),
    [
        ("execute", {"command": "exit 3"}, EXECUTE),
        ("code-run", {"language": "python", "code": "print(1)"}, CODE_RUN),
    ],
)
async def test_an_org_not_listed_gets_one_row_as_before(
    app: FastAPI, client: httpx.AsyncClient, route: str, body: dict[str, Any], action: str
) -> None:
    rows = await run(app, client, OTHER, route, body)

    assert [row.action for row in rows] == [action]


async def test_a_timeout_records_the_result_without_an_exit_code(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    def timed_out(env: Mapping[str, str], request: ExecRequest) -> ExecResult:
        return ExecResult(exit_code=124, timed_out=True)

    set_handler(app, timed_out)

    rows = await run(app, client, LISTED, "execute", {"command": "sleep 99", "timeout_s": 1})

    done = rows[-1]
    assert done.action == EXECUTE_DONE
    assert done.outcome is AuditOutcome.SUCCESS
    assert done.details == {"exec_audit_id": rows[0].id, "result": "timed_out", "stop_reason": None}


async def test_a_driver_error_records_an_error_row_without_an_exit_code(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    set_handler(app, raises(DriverTimeout("the daemon did not answer")))

    rows = await run(app, client, LISTED, "execute", {"command": "ls"}, status=504)

    assert [row.action for row in rows] == [EXECUTE, EXECUTE_DONE]
    done = rows[-1]
    assert done.outcome is AuditOutcome.ERROR
    assert done.details == {
        "exec_audit_id": rows[0].id,
        "result": "failed",
        "status": 504,
        "error_code": "DRIVER_TIMEOUT",
    }
    assert "exit_code" not in done.details
    assert await chain_findings(app, LISTED) == []


async def test_a_driver_conflict_is_recorded_denied_once(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    set_handler(app, raises(DriverConflict("the exec was refused")))

    rows = await run(app, client, LISTED, "execute", {"command": "ls"}, status=409)

    # The completion row states the refusal, so the handler adds no request.denied row.
    assert [row.action for row in rows] == [EXECUTE, EXECUTE_DONE]
    assert rows[-1].outcome is AuditOutcome.DENIED
    assert rows[-1].details["status"] == 409
    assert rows[-1].details["error_code"] == "CONFLICT"


async def test_a_driver_error_for_an_org_not_listed_is_unchanged(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    set_handler(app, raises(DriverTimeout("the daemon did not answer")))

    rows = await run(app, client, OTHER, "execute", {"command": "ls"}, status=504)

    assert [row.action for row in rows] == [EXECUTE, "request.failed"]


async def test_a_stop_reason_is_kept_next_to_the_exit_code(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    def oom(env: Mapping[str, str], request: ExecRequest) -> ExecResult:
        return ExecResult(exit_code=137, oom_killed=True)

    set_handler(app, oom)

    rows = await run(app, client, LISTED, "execute", {"command": "python big.py"})

    assert rows[-1].details["exit_code"] == 137
    assert rows[-1].details["stop_reason"] == STOP_REASON_OOM_KILLED


async def test_a_keyed_replay_writes_no_second_completion_row(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    key = await org_key(app, LISTED)
    auth = {"Authorization": f"Bearer {key}", "Idempotency-Key": "once"}
    created = await client.post(BASE, headers=auth | {"Idempotency-Key": "create"}, json={})
    path = f"{BASE}/{created.json()['data']['id']}/toolbox/process/execute"
    for _ in range(2):
        response = await client.post(path, headers=auth, json={"command": "exit 3"})
        assert response.status_code == 200, response.text

    async with UnitOfWork(app.state.session_factory) as uow:
        actions = [row.action for row in await uow.audit.list(LISTED, limit=50)]
    assert actions.count(EXECUTE_DONE) == 1
    assert actions.count("sandbox.exec.replay") == 1


async def test_a_listed_code_run_writes_its_own_completion_row(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    body = {"language": "python", "code": "raise SystemExit(3)"}

    rows = await run(app, client, LISTED, "code-run", body)

    assert [row.action for row in rows] == [CODE_RUN, CODE_RUN_DONE]
    assert rows[-1].details["exit_code"] == EXIT_CODE
    assert rows[-1].details["exec_audit_id"] == rows[0].id


# --- the wrapper: a client that left, and a cancelled request ---------------------


async def started_row(app: FastAPI, recorder: AuditRecorder) -> AuditEvent:
    await org_key(app, LISTED)
    async with UnitOfWork(app.state.session_factory) as uow:
        event = await recorder.record(
            uow,
            org_id=LISTED,
            actor_type=ActorType.API_KEY,
            actor_id="key_1",
            action=EXECUTE,
            target_type="sandbox",
            target_id="sbx_1",
            request_id="req_1",
        )
        await uow.commit()
    return event


async def completion_of(
    app: FastAPI, call: Callable[[], Awaitable[process_routes.ExecOutcome]]
) -> tuple[AuditEvent, list[AuditEvent]]:
    recorder = AuditRecorder(FrozenClock(NOW))
    started = await started_row(app, recorder)
    await process_audit.with_completion_row(
        call(),
        open_uow=lambda: UnitOfWork(app.state.session_factory),
        recorder=recorder,
        started=started,
        enabled_orgs=frozenset({LISTED}),
    )
    async with UnitOfWork(app.state.session_factory) as uow:
        rows = list(await uow.audit.list(LISTED, action=EXECUTE_DONE, limit=10))
    return started, rows


async def test_a_client_that_left_is_recorded_without_an_exit_code(app: FastAPI) -> None:
    async def gone() -> process_routes.ExecOutcome:
        return process_routes.ExecOutcome(ExecResult(exit_code=137), client_gone=True)

    started, [done] = await completion_of(app, gone)

    assert done.details == {
        "exec_audit_id": started.id,
        "result": "client_disconnected",
        "stop_reason": None,
    }
    assert done.request_id == "req_1"


async def test_a_cancelled_request_records_cancelled_and_cancels_on(app: FastAPI) -> None:
    async def cancelled() -> process_routes.ExecOutcome:
        raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        await completion_of(app, cancelled)

    async with UnitOfWork(app.state.session_factory) as uow:
        [done] = list(await uow.audit.list(LISTED, action=EXECUTE_DONE, limit=10))
    assert done.details["result"] == "cancelled"
    assert done.outcome is AuditOutcome.ERROR
    assert "exit_code" not in done.details


async def test_a_failed_completion_write_does_not_fail_the_command(app: FastAPI) -> None:
    recorder = AuditRecorder(FrozenClock(NOW))
    started = await started_row(app, recorder)

    def broken_uow() -> UnitOfWork:
        raise RuntimeError("database gone")

    async def finished() -> process_routes.ExecOutcome:
        return process_routes.ExecOutcome(ExecResult(exit_code=0))

    outcome = await process_audit.with_completion_row(
        finished(),
        open_uow=broken_uow,
        recorder=recorder,
        started=started,
        enabled_orgs=frozenset({LISTED}),
    )

    assert outcome.result.exit_code == 0
    assert process_audit.completion_action(CODE_RUN) == CODE_RUN_DONE

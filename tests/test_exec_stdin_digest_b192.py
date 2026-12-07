"""Round 119 (B192): exec stdin and a listed org's code-run argv get a keyed digest.

Before, the first ``toolbox.process.execute`` row kept ``stdin`` as an unsalted ``redacted-sha256``
digest plus its byte length for every org, and the ``toolbox.process.code_run`` row of an org in
``SANDFORT_EXEC_TRANSCRIPT_ORG_IDS`` kept the unsalted digest of the argv. A reader of the row
could confirm a guess of a short secret by hashing it.

Now both are ``HMAC-SHA256`` under a per-organization key derived from
``SANDFORT_AUDIT_CHAIN_KEY`` with a fixed label (``HMAC-SHA256(HMAC-SHA256(chain_key, label),
"org:" + org_id)``), stored as ``redacted-hmac-sha256:<hex>`` under ``hmac_sha256`` next to
``length``. The org in the key keeps a value from being compared with one another org wrote.
Without the chain key only the byte length is kept. Rows written before stay as they were, and
the chain verifies over old and new rows.
FakeDriver, temp SQLite, httpx.
"""

import hashlib
import hmac
import json
import logging
from collections.abc import AsyncIterator, Mapping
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
from sandfort.auth.api_keys import generate_api_key
from sandfort.config import Settings
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.events import ActorType, AuditEvent
from sandfort.domain.org import ApiKey, Org, Scope
from sandfort.drivers.base import ExecResult
from sandfort.drivers.fake import FakeDriver
from sandfort.ids import AUDIT, new_api_key_id, new_id, new_org_id
from sandfort.services.audit import redact_details
from sandfort.services.audit_chain import (
    ChainPolicy,
    successor_id,
    unkeyed_link_hash,
    verify_chain,
)
from sandfort.services.audit_digest import KeyedInput

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)
PEPPER = "test-pepper"
BASE = "/v1/sandboxes"
FULL_ACCESS = frozenset({Scope.SANDBOXES_READ, Scope.SANDBOXES_WRITE, Scope.TOOLBOX})
CHAIN_KEY_ENV = "SANDFORT_AUDIT_CHAIN_KEY"
# Built from parts so no line reads like a real key.
KEY = "chain-key-" + "a" * 32
OTHER_KEY = "chain-key-" + "b" * 32
EXECUTE = "toolbox.process.execute"
CODE_RUN = "toolbox.process.code_run"
STDIN = "hunter2"
ARGV = ["--password", "hunter2"]
KEYED_FIELD = "hmac_sha256"
KEYED_PREFIX = "redacted-hmac-sha256:"
UNSALTED_PREFIX = "redacted-sha256:"
# The published domain-separation label, written out so a change to it fails here.
LABEL = b"sandfort/audit/input-digest/v1"

LISTED = new_org_id()


def raw_of(value: str | list[str]) -> bytes:
    """The bytes a digest is taken over: a string as UTF-8, a list as compact sorted JSON."""
    if isinstance(value, str):
        return value.encode()
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def derived_key(chain_key: str) -> bytes:
    """The spec's derived key: HMAC-SHA256(chain_key, label)."""
    return hmac.new(chain_key.encode(), LABEL, hashlib.sha256).digest()


def org_key(chain_key: str, org_id: str) -> bytes:
    """The spec's per-org key: HMAC-SHA256(derived, "org:" + org_id)."""
    return hmac.new(derived_key(chain_key), b"org:" + org_id.encode(), hashlib.sha256).digest()


def expected_keyed(value: str | list[str], chain_key: str, org_id: str) -> dict[str, Any]:
    """The spec: HMAC-SHA256 of the value under the org's key, with the byte length."""
    raw = raw_of(value)
    mac = hmac.new(org_key(chain_key, org_id), raw, hashlib.sha256).hexdigest()
    return {KEYED_FIELD: KEYED_PREFIX + mac, "length": len(raw)}


def unsalted_hex(value: str | list[str]) -> str:
    return hashlib.sha256(raw_of(value)).hexdigest()


@pytest.fixture
async def app(tmp_path: Path) -> AsyncIterator[FastAPI]:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'b192.db'}"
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
    fake.exec_handler = lambda env, request: ExecResult(exit_code=0)
    try:
        yield application
    finally:
        await application.state.engine.dispose()


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
        yield http


@pytest.fixture(autouse=True)
def no_chain_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(CHAIN_KEY_ENV, raising=False)


async def sandbox_in(app: FastAPI, client: httpx.AsyncClient, org_id: str) -> tuple[str, str]:
    """A new org ``org_id`` with a key and a started sandbox: ``(key, sandbox_id)``."""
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
    headers = {"Authorization": f"Bearer {generated.key}"}
    created = await client.post(BASE, headers=headers, json={})
    assert created.status_code == 201, created.text
    return generated.key, str(created.json()["data"]["id"])


async def call(
    app: FastAPI,
    client: httpx.AsyncClient,
    where: tuple[str, str],
    org_id: str,
    action: str,
    body: Mapping[str, Any],
) -> dict[str, Any]:
    """Run ``body`` in the sandbox ``where`` and return the details of the newest ``action`` row."""
    key, sandbox_id = where
    route = "execute" if action == EXECUTE else "code-run"
    response = await client.post(
        f"{BASE}/{sandbox_id}/toolbox/process/{route}",
        headers={"Authorization": f"Bearer {key}"},
        json=body,
    )
    assert response.status_code == 200, response.text
    async with UnitOfWork(app.state.session_factory) as uow:
        rows = list(await uow.audit.list(org_id, action=action, limit=10, order="desc"))
    return dict(rows[0].details)


async def run(
    app: FastAPI, client: httpx.AsyncClient, action: str, body: Mapping[str, Any], *, listed: bool
) -> tuple[str, dict[str, Any]]:
    """Run ``body`` once in a new org, ``LISTED`` (once per test) or not: ``(org_id, details)``."""
    org_id = LISTED if listed else new_org_id()
    where = await sandbox_in(app, client, org_id)
    return org_id, await call(app, client, where, org_id, action, body)


# --- stdin of an exec, every org --------------------------------------------------------------


async def test_with_the_chain_key_stdin_is_a_keyed_digest(
    app: FastAPI,
    client: httpx.AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setenv(CHAIN_KEY_ENV, KEY)
    caplog.set_level(logging.DEBUG)

    org_id, details = await run(
        app, client, EXECUTE, {"command": "cat", "stdin": STDIN}, listed=False
    )

    assert details["stdin"] == expected_keyed(STDIN, KEY, org_id)
    assert details["stdin"][KEYED_FIELD].startswith(KEYED_PREFIX)
    assert details["stdin"][KEYED_FIELD] != KEYED_PREFIX + unsalted_hex(STDIN)
    assert "sha256" not in details["stdin"]
    stored = json.dumps(details)
    assert unsalted_hex(STDIN) not in stored
    assert STDIN not in stored
    for secret in (KEY, derived_key(KEY).hex(), org_key(KEY, org_id).hex()):
        assert secret not in caplog.text
        assert secret not in stored
    assert STDIN not in repr(KeyedInput(STDIN))


async def test_the_same_stdin_and_key_give_the_same_value(
    app: FastAPI, client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(CHAIN_KEY_ENV, KEY)

    org_id = new_org_id()
    where = await sandbox_in(app, client, org_id)
    body = {"command": "cat", "stdin": STDIN}

    first = await call(app, client, where, org_id, EXECUTE, body)
    second = await call(app, client, where, org_id, EXECUTE, body)

    assert first["stdin"] == second["stdin"] == expected_keyed(STDIN, KEY, org_id)


async def test_the_same_stdin_in_another_org_gives_a_different_value(
    app: FastAPI, client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A principal of org A cannot exec a guess there and compare its row with org B's row."""
    monkeypatch.setenv(CHAIN_KEY_ENV, KEY)
    body = {"command": "cat", "stdin": STDIN}

    org_a, first = await run(app, client, EXECUTE, body, listed=False)
    org_b, second = await run(app, client, EXECUTE, body, listed=True)

    assert first["stdin"] == expected_keyed(STDIN, KEY, org_a)
    assert second["stdin"] == expected_keyed(STDIN, KEY, org_b)
    assert first["stdin"][KEYED_FIELD] != second["stdin"][KEYED_FIELD]


async def test_a_different_key_gives_a_different_value(
    app: FastAPI, client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    org_id = new_org_id()
    where = await sandbox_in(app, client, org_id)
    body = {"command": "cat", "stdin": STDIN}
    monkeypatch.setenv(CHAIN_KEY_ENV, KEY)
    first = await call(app, client, where, org_id, EXECUTE, body)
    monkeypatch.setenv(CHAIN_KEY_ENV, OTHER_KEY)
    second = await call(app, client, where, org_id, EXECUTE, body)

    assert second["stdin"] == expected_keyed(STDIN, OTHER_KEY, org_id)
    assert first["stdin"][KEYED_FIELD] != second["stdin"][KEYED_FIELD]
    assert first["stdin"]["length"] == second["stdin"]["length"]


async def test_without_the_chain_key_stdin_keeps_only_its_length(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    _, details = await run(app, client, EXECUTE, {"command": "cat", "stdin": STDIN}, listed=False)

    assert details["stdin"] == {"length": len(STDIN.encode())}
    assert unsalted_hex(STDIN) not in json.dumps(details)


async def test_no_stdin_is_still_stored_as_null(app: FastAPI, client: httpx.AsyncClient) -> None:
    _, details = await run(app, client, EXECUTE, {"command": "true"}, listed=False)

    assert details["stdin"] is None


# --- the argv of a listed org's code run ------------------------------------------------------


async def test_with_the_chain_key_a_listed_code_run_argv_is_a_keyed_digest(
    app: FastAPI, client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(CHAIN_KEY_ENV, KEY)
    body = {"language": "python", "code": "print(1)", "argv": ARGV}

    org_id, details = await run(app, client, CODE_RUN, body, listed=True)

    assert details["args"] == expected_keyed(ARGV, KEY, org_id)
    assert unsalted_hex(ARGV) not in json.dumps(details)
    assert "hunter2" not in json.dumps(details)


async def test_without_the_chain_key_a_listed_code_run_argv_keeps_only_its_length(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    body = {"language": "python", "code": "print(1)", "argv": ARGV}

    _, details = await run(app, client, CODE_RUN, body, listed=True)

    assert details["args"] == {"length": len(raw_of(ARGV))}
    assert unsalted_hex(ARGV) not in json.dumps(details)


# --- old rows stay, the chain verifies over old and new rows ----------------------------------


async def test_old_rows_are_kept_and_the_chain_verifies_over_old_and_new(
    app: FastAPI, client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    org_id = new_org_id()
    where = await sandbox_in(app, client, org_id)
    old_details = {"stdin": {"sha256": UNSALTED_PREFIX + unsalted_hex(STDIN), "length": 7}}
    async with UnitOfWork(app.state.session_factory) as uow:
        head = await uow.audit.latest_link(org_id)
        assert head is not None
        event_id = new_id(AUDIT)
        event_id = event_id if event_id > head.id else successor_id(head.id)
        old = AuditEvent(
            id=event_id,
            org_id=org_id,
            actor_type=ActorType.API_KEY,
            action=EXECUTE,
            details=old_details,
            occurred_at=NOW,
        )
        prev = head.entry_hash
        await uow.audit.add(old, prev_hash=prev, entry_hash=unkeyed_link_hash(prev, old))
        await uow.commit()

    await call(app, client, where, org_id, EXECUTE, {"command": "cat", "stdin": STDIN})
    monkeypatch.setenv(CHAIN_KEY_ENV, KEY)
    await call(app, client, where, org_id, EXECUTE, {"command": "cat", "stdin": STDIN})

    async with UnitOfWork(app.state.session_factory) as uow:
        rows = list(await uow.audit.list_chained(org_id))
    stored = {row.event.id: row.event.details for row in rows}
    assert stored[old.id] == old_details
    stdin_rows = [row.event.details["stdin"] for row in rows if row.event.action == EXECUTE]
    assert stdin_rows[1:] == [{"length": 7}, expected_keyed(STDIN, KEY, org_id)]
    assert list(verify_chain(rows, ChainPolicy(key=KEY.encode(), accept_unkeyed=True))) == []


# --- redact_details: a keyed input anywhere in the details, bound to the row's org -------------


def test_a_keyed_input_in_a_list_or_a_nested_mapping_is_keyed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(CHAIN_KEY_ENV, KEY)
    org_id = new_org_id()
    details = {"batch": [KeyedInput(STDIN), "plain"], "inner": {"note": KeyedInput(STDIN)}}

    result = redact_details(details, org_id=org_id)

    keyed = expected_keyed(STDIN, KEY, org_id)
    assert result == {"batch": [keyed, "plain"], "inner": {"note": keyed}}
    assert json.dumps(result)  # nothing unserializable reaches the row


def test_a_keyed_input_without_the_rows_org_is_refused() -> None:
    with pytest.raises(ValueError, match="org"):
        redact_details({"stdin": KeyedInput(STDIN)})

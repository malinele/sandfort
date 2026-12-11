"""Round 122 (B199): command, code, args, cmd and token get a keyed digest in audit rows.

Before, ``redact_details`` stored every value under ``stdin``, ``code``, ``command``, ``args``,
``cmd`` and ``token`` that was not a ``KeyedInput`` as an unsalted ``redacted-sha256`` digest plus
the byte length. A reader of the row could confirm a guess of a short value, such as
``mysql -pSECRET``, by hashing it. B192 keyed only ``stdin`` and a listed org's code-run argv.

Now each of those values is stored as ``{"hmac_sha256": "redacted-hmac-sha256:<hex>", "length"}``
with ``HMAC-SHA256(org_field_key, path + 0x00 + tag + value)``. ``org_field_key`` is
``HMAC-SHA256(HMAC-SHA256(chain_key, "sandfort/audit/field-digest/v1"), "org:" + org_id)``,
``path`` is the compact JSON list of the keys from the top of the details to the value (``null``
for a list item) and ``tag`` is ``s`` for a string, ``b`` for bytes and ``j`` for JSON. The field
and its place are in the MAC, so a value a caller names (a label called ``stdin``) never gives
the digest of an exec input, and a list never matches its JSON text. Without the chain key, or
without the org of the row, only the byte length is kept. No unsalted digest is written.
FakeDriver, temp SQLite, httpx.
"""

import hashlib
import hmac
import json
from collections.abc import AsyncIterator, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI

from sandfort.api.app import create_app
from sandfort.auth.api_keys import generate_api_key
from sandfort.config import Settings
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.org import ApiKey, Org, Scope
from sandfort.drivers.base import ExecResult
from sandfort.drivers.fake import FakeDriver
from sandfort.ids import new_api_key_id, new_org_id
from sandfort.services.audit import redact_details
from sandfort.services.audit_digest import KeyedInput

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)
PEPPER = "test-pepper"
BASE = "/v1/sandboxes"
FULL_ACCESS = frozenset({Scope.SANDBOXES_READ, Scope.SANDBOXES_WRITE, Scope.TOOLBOX})
CHAIN_KEY_ENV = "SANDFORT_AUDIT_CHAIN_KEY"
KEY = "chain-key-" + "c" * 32  # built from parts so no line reads like a real key
KEYED_FIELD = "hmac_sha256"
KEYED_PREFIX = "redacted-hmac-sha256:"
# The published label of the field digest, written out so a change to it fails here.
FIELD_LABEL = b"sandfort/audit/field-digest/v1"
SECRET_COMMAND = "mysql -p" + "s3cret"
SECRET_ARGV = ["mysql", "-p" + "s3cret"]
SECRET_CODE = "print('" + "s3cret" + "')"
SESSION_COMMAND = "export PGPASSWORD=" + "s3cret"
EXECUTE = "toolbox.process.execute"
CODE_RUN = "toolbox.process.code_run"
SESSION_EXEC = "toolbox.session.exec"
CONTEXT_RUNS = {
    "run": "toolbox.code_contexts.run",
    "run/stream": "toolbox.code_contexts.run_stream",
}
FieldPath = Sequence[str | None]  # keys from the top of the details, None for a list item


def raw_of(value: str | list[str]) -> bytes:
    """The bytes a digest is taken over: a string as UTF-8, a list as compact sorted JSON."""
    if isinstance(value, str):
        return value.encode()
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def expected_keyed(value: str | list[str], org_id: str, path: FieldPath) -> dict[str, Any]:
    """The field digest of ``value`` at ``path`` in ``org_id``, computed from the published spec."""
    root = hmac.new(KEY.encode(), FIELD_LABEL, hashlib.sha256).digest()
    org_field_key = hmac.new(root, b"org:" + org_id.encode(), hashlib.sha256).digest()
    tag = b"s" if isinstance(value, str) else b"j"
    message = json.dumps(list(path), separators=(",", ":")).encode() + b"\x00" + tag + raw_of(value)
    mac = hmac.new(org_field_key, message, hashlib.sha256).hexdigest()
    return {KEYED_FIELD: KEYED_PREFIX + mac, "length": len(raw_of(value))}


def assert_keyed(details: Mapping[str, Any], key: str, value: str | list[str], org: str) -> None:
    """The entry is the field digest of ``value`` in ``org``, and nothing unsalted is stored."""
    assert details[key] == expected_keyed(value, org, [key])
    assert "sha256" not in details[key]
    assert hashlib.sha256(raw_of(value)).hexdigest() not in json.dumps(details)


def assert_length_only(details: Mapping[str, Any], key: str, value: str | list[str]) -> None:
    assert details[key] == {"length": len(raw_of(value))}
    assert hashlib.sha256(raw_of(value)).hexdigest() not in json.dumps(details)


@pytest.fixture
async def app(tmp_path: Path) -> AsyncIterator[FastAPI]:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'b199.db'}"
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    application = create_app(Settings(driver="fake", database_url=url, api_key_pepper=PEPPER))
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


async def sandbox_in(
    app: FastAPI, client: httpx.AsyncClient, create: Mapping[str, Any] | None = None
) -> tuple[str, str, str]:
    """A new org with a key and a started sandbox: ``(org_id, key, sandbox_id)``."""
    org_id = new_org_id()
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
    created = await client.post(BASE, headers=auth(generated.key), json=dict(create or {}))
    assert created.status_code == 201, created.text
    return org_id, generated.key, str(created.json()["data"]["id"])


def auth(key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}"}


async def newest(app: FastAPI, org_id: str, action: str) -> dict[str, Any]:
    async with UnitOfWork(app.state.session_factory) as uow:
        rows = list(await uow.audit.list(org_id, action=action, limit=10, order="desc"))
    return dict(rows[0].details)


async def process_call(
    app: FastAPI, client: httpx.AsyncClient, route: str, body: Mapping[str, Any]
) -> tuple[str, dict[str, Any]]:
    """Run ``body`` on ``/process/<route>`` in a new org: ``(org_id, details of the row)``."""
    org_id, key, sandbox_id = await sandbox_in(app, client)
    response = await client.post(
        f"{BASE}/{sandbox_id}/toolbox/process/{route}", headers=auth(key), json=body
    )
    assert response.status_code == 200, response.text
    action = EXECUTE if route == "execute" else CODE_RUN
    return org_id, await newest(app, org_id, action)


async def session_exec(app: FastAPI, client: httpx.AsyncClient) -> tuple[str, dict[str, Any]]:
    """Run ``SESSION_COMMAND`` in a new session of a new org: ``(org_id, details of the row)``."""
    org_id, key, sandbox_id = await sandbox_in(app, client)
    sessions = f"{BASE}/{sandbox_id}/toolbox/process/sessions"
    created = await client.post(sessions, headers=auth(key), json={})
    assert created.status_code == 201, created.text
    session_id = created.json()["data"]["id"]
    ran = await client.post(
        f"{sessions}/{session_id}/commands", headers=auth(key), json={"command": SESSION_COMMAND}
    )
    assert ran.status_code == 200, ran.text
    return org_id, await newest(app, org_id, SESSION_EXEC)


async def context_run(
    app: FastAPI, client: httpx.AsyncClient, route: str
) -> tuple[str, dict[str, Any]]:
    """POST ``SECRET_CODE`` to a code context's ``route``: ``(org_id, details of the row)``.

    The row is written before the kernel is reached, so the run's own answer does not matter.
    """
    org_id, key, sandbox_id = await sandbox_in(app, client)
    path = f"{BASE}/{sandbox_id}/toolbox/code-contexts/ctx_b199/{route}"
    response = await client.post(path, headers=auth(key), json={"code": SECRET_CODE})
    assert response.status_code not in (401, 403, 422), response.text
    return org_id, await newest(app, org_id, CONTEXT_RUNS[route])


# --- with the chain key every digested key is keyed per org and per field ---------------------


async def test_an_execute_command_is_a_keyed_digest(
    app: FastAPI, client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(CHAIN_KEY_ENV, KEY)

    org_id, details = await process_call(app, client, "execute", {"command": SECRET_COMMAND})

    assert_keyed(details, "command", SECRET_COMMAND, org_id)
    assert details["args"] is None


async def test_execute_args_are_a_keyed_digest(
    app: FastAPI, client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(CHAIN_KEY_ENV, KEY)

    org_id, details = await process_call(app, client, "execute", {"argv": SECRET_ARGV})

    assert_keyed(details, "args", SECRET_ARGV, org_id)


async def test_an_unlisted_code_run_keys_its_code_and_args(
    app: FastAPI, client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(CHAIN_KEY_ENV, KEY)
    body = {"language": "python", "code": SECRET_CODE, "argv": SECRET_ARGV}

    org_id, details = await process_call(app, client, "code-run", body)

    assert_keyed(details, "code", SECRET_CODE, org_id)
    assert_keyed(details, "args", SECRET_ARGV, org_id)


async def test_a_session_exec_command_is_a_keyed_digest(
    app: FastAPI, client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(CHAIN_KEY_ENV, KEY)

    org_id, details = await session_exec(app, client)

    assert_keyed(details, "command", SESSION_COMMAND, org_id)


@pytest.mark.parametrize("route", sorted(CONTEXT_RUNS))
async def test_a_code_context_run_keys_its_code(
    route: str, app: FastAPI, client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(CHAIN_KEY_ENV, KEY)

    org_id, details = await context_run(app, client, route)

    assert_keyed(details, "code", SECRET_CODE, org_id)


async def test_the_same_command_in_two_orgs_gives_two_digests(
    app: FastAPI, client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(CHAIN_KEY_ENV, KEY)
    body = {"command": SECRET_COMMAND}

    org_a, first = await process_call(app, client, "execute", body)
    org_b, second = await process_call(app, client, "execute", body)

    assert first["command"] == expected_keyed(SECRET_COMMAND, org_a, ["command"])
    assert second["command"] == expected_keyed(SECRET_COMMAND, org_b, ["command"])
    assert first["command"][KEYED_FIELD] != second["command"][KEYED_FIELD]


@pytest.mark.parametrize("name", ["stdin", "code", "command", "args", "cmd", "token"])
def test_every_digested_key_is_keyed_with_its_place(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(CHAIN_KEY_ENV, KEY)
    org_id = new_org_id()

    details = {name: SECRET_COMMAND, "items": [{name: SECRET_COMMAND}]}

    result = redact_details(details, org_id=org_id)

    assert result == {
        name: expected_keyed(SECRET_COMMAND, org_id, [name]),
        "items": [{name: expected_keyed(SECRET_COMMAND, org_id, ["items", None, name])}],
    }


# --- no digest of a caller-named field, or of another field, equals an exec input -------------


async def test_a_label_named_like_an_exec_input_never_gives_its_digest(
    app: FastAPI, client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A caller who can set labels cannot use them to confirm a guess of another row's stdin."""
    monkeypatch.setenv(CHAIN_KEY_ENV, KEY)
    labels = {"stdin": SECRET_COMMAND, "command": SECRET_COMMAND}
    org_id, key, sandbox_id = await sandbox_in(app, client, {"labels": labels})
    body = {"command": SECRET_COMMAND, "stdin": SECRET_COMMAND}
    ran = await client.post(
        f"{BASE}/{sandbox_id}/toolbox/process/execute", headers=auth(key), json=body
    )
    assert ran.status_code == 200, ran.text

    created = (await newest(app, org_id, "sandbox.create"))["labels"]
    executed = await newest(app, org_id, EXECUTE)

    assert created["stdin"] == expected_keyed(SECRET_COMMAND, org_id, ["labels", "stdin"])
    exec_digests = {executed["stdin"][KEYED_FIELD], executed["command"][KEYED_FIELD]}
    assert created["stdin"][KEYED_FIELD] not in exec_digests
    assert created["command"][KEYED_FIELD] not in exec_digests
    assert executed["stdin"][KEYED_FIELD] != executed["command"][KEYED_FIELD]


def test_a_nested_value_never_equals_a_keyed_input_of_the_same_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(CHAIN_KEY_ENV, KEY)
    org_id = new_org_id()

    stdin = redact_details({"stdin": KeyedInput(SECRET_COMMAND)}, org_id=org_id)["stdin"]
    label = redact_details({"labels": {"Stdin": SECRET_COMMAND}}, org_id=org_id)["labels"]["Stdin"]

    assert label[KEYED_FIELD] != stdin[KEYED_FIELD]


def test_a_list_and_its_json_text_give_different_digests(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(CHAIN_KEY_ENV, KEY)
    org_id = new_org_id()

    as_list = redact_details({"args": ["a"]}, org_id=org_id)["args"]
    as_text = redact_details({"args": '["a"]'}, org_id=org_id)["args"]
    as_bytes = redact_details({"args": b'["a"]'}, org_id=org_id)["args"]

    assert len({as_list[KEYED_FIELD], as_text[KEYED_FIELD], as_bytes[KEYED_FIELD]}) == 3
    assert as_text == expected_keyed('["a"]', org_id, ["args"])


# --- without the chain key, or without the org, only the length -------------------------------


async def test_without_the_chain_key_every_route_keeps_only_the_length(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    _, execute = await process_call(app, client, "execute", {"command": SECRET_COMMAND})
    _, with_argv = await process_call(app, client, "execute", {"argv": SECRET_ARGV})
    body = {"language": "python", "code": SECRET_CODE, "argv": SECRET_ARGV}
    _, code_run = await process_call(app, client, "code-run", body)
    _, session = await session_exec(app, client)
    _, context = await context_run(app, client, "run")
    _, streamed = await context_run(app, client, "run/stream")

    assert_length_only(execute, "command", SECRET_COMMAND)
    assert_length_only(with_argv, "args", SECRET_ARGV)
    assert_length_only(code_run, "code", SECRET_CODE)
    assert_length_only(code_run, "args", SECRET_ARGV)
    assert_length_only(session, "command", SESSION_COMMAND)
    assert_length_only(context, "code", SECRET_CODE)
    assert_length_only(streamed, "code", SECRET_CODE)


def test_without_the_rows_org_a_digested_key_keeps_only_the_length(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No production caller omits the org, but even then no unsalted digest is written."""
    monkeypatch.setenv(CHAIN_KEY_ENV, KEY)

    result = redact_details({"command": "x"})

    assert result == {"command": {"length": 1}}

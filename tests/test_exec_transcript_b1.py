"""Round 116 (B1): the exec audit row carries the redacted command text for an opted-in org.

For an org the operator lists in ``SANDFORT_EXEC_TRANSCRIPT_ORG_IDS``, the audit row that
``/process/execute`` and ``/process/code-run`` write before the driver runs also carries
``command_text`` (the command or code, redacted, at most 512 characters) and
``command_truncated``. For a listed org the digest under ``command``, ``args`` or ``code`` is
taken over the stored text, so a reader cannot test guesses for a redacted secret against it. The
row of an org that is not listed is the same as before B1. Most rows here are written without
``SANDFORT_AUDIT_CHAIN_KEY``, so each digested key keeps only its byte length (B192, B199). The
guess tests set the key and check the field digest is of the stored text, not of what ran.
FakeDriver, temp SQLite, httpx.
"""

import base64
import hashlib
import hmac
import json
import shlex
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
from sandfort.domain.org import ApiKey, Org, Scope
from sandfort.drivers.base import ExecRequest, ExecResult
from sandfort.drivers.fake import FakeDriver
from sandfort.ids import new_api_key_id, new_org_id
from sandfort.services.exec_transcript_audit import (
    COMMAND_REDACTED_KEY,
    COMMAND_TEXT_KEY,
    COMMAND_TRUNCATED_KEY,
    command_text,
    with_command_text,
)

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
PEPPER = "test-pepper"
BASE = "/v1/sandboxes"
FULL_ACCESS = frozenset({Scope.SANDBOXES_READ, Scope.SANDBOXES_WRITE, Scope.TOOLBOX})
MARKER = "[redacted]"
LIMIT = 512
BEARER_COMMAND = "curl -H 'Authorization: Bearer abc123' https://x"
API_KEY_SECRET = "sf_ABCDEFGHIJKLMNOPQRSTUV0123.sigpart"
EXECUTE_ACTION = "toolbox.process.execute"
CODE_RUN_ACTION = "toolbox.process.code_run"
TODAY_EXECUTE_KEYS = {"command", "args", "cwd", "env", "stdin", "timeout_s"}
TODAY_CODE_RUN_KEYS = {"language", "code", "args", "cwd", "env", "timeout_s"}

LISTED = new_org_id()
OTHER = new_org_id()
CHAIN_KEY = "chain-key-" + "t" * 32  # built from parts so no line reads like a real key
FIELD_LABEL = b"sandfort/audit/field-digest/v1"  # the published B199 label


def length_of(text: str) -> dict[str, Any]:
    """A digested key with no chain key keeps only the byte length, never a sha256 (B199)."""
    return {"length": len(text.encode())}


@pytest.fixture
async def app(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[FastAPI]:
    monkeypatch.delenv("SANDFORT_AUDIT_CHAIN_KEY", raising=False)  # rows below assume none (B192)
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'transcript.db'}"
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


async def call(
    client: httpx.AsyncClient, key: str, path: str, body: Mapping[str, Any], status: int = 200
) -> dict[str, Any]:
    response = await client.post(path, headers={"Authorization": f"Bearer {key}"}, json=body)
    assert response.status_code == status, response.text
    data: dict[str, Any] = response.json()
    return data


async def run(
    app: FastAPI, client: httpx.AsyncClient, org_id: str, action: str, body: Mapping[str, Any]
) -> dict[str, Any]:
    """Create a sandbox in ``org_id``, run ``body`` there and return the row's details."""
    key = await org_key(app, org_id)
    created = await call(client, key, BASE, {}, status=201)
    sandbox_id = created["data"]["id"]
    route = "execute" if action == EXECUTE_ACTION else "code-run"
    await call(client, key, f"{BASE}/{sandbox_id}/toolbox/process/{route}", body)
    async with UnitOfWork(app.state.session_factory) as uow:
        rows = list(await uow.audit.list(org_id, action=action, limit=10))
    [row] = rows
    return dict(row.details)


# --- the pure helpers ------------------------------------------------------------


def test_command_text_redacts_a_bearer_token() -> None:
    text, truncated, _ = command_text(BEARER_COMMAND)

    assert "abc123" not in text
    assert MARKER in text
    assert text.startswith("curl -H 'Authorization: ")
    assert truncated is False


def test_command_text_of_exactly_the_limit_is_kept_whole() -> None:
    assert command_text("a" * LIMIT) == ("a" * LIMIT, False, False)


def test_command_text_one_over_the_limit_is_cut() -> None:
    assert command_text("a" * (LIMIT + 1)) == ("a" * LIMIT, True, False)


def test_a_secret_across_the_cut_is_redacted_before_the_cut() -> None:
    # Cutting first would keep "sf_ABCDEFGH", too short for the key pattern to match.
    text, truncated, _ = command_text("a" * (LIMIT - 12) + " " + API_KEY_SECRET)

    # Redacted first, the line is 500 + 1 + len(MARKER) = 511 characters, so nothing is cut.
    assert "ABCDEFGH" not in text
    assert text == "a" * (LIMIT - 12) + " " + MARKER
    assert truncated is False


def test_argv_is_joined_as_a_shell_line_then_redacted() -> None:
    argv = ["curl", "-H", "Authorization: Bearer abc123", "https://x"]

    text, truncated, _ = command_text(argv)

    assert "abc123" not in text
    assert text == shlex.join(["curl", "-H", f"Authorization: {MARKER}", "https://x"])
    assert truncated is False


def test_with_command_text_leaves_an_org_that_is_not_listed_alone() -> None:
    details = {"command": "ls", "stdin": None}

    result = with_command_text(details, "command", org_id=OTHER, enabled_orgs=frozenset({LISTED}))

    assert result == {"command": "ls", "stdin": None}
    assert COMMAND_TEXT_KEY not in result


def test_with_command_text_puts_the_stored_text_under_the_source_key() -> None:
    details = {"command": BEARER_COMMAND}

    result = with_command_text(details, "command", org_id=LISTED, enabled_orgs=frozenset({LISTED}))

    assert details == {"command": BEARER_COMMAND}
    assert "abc123" not in result[COMMAND_TEXT_KEY]
    assert result["command"] == result[COMMAND_TEXT_KEY]
    assert result[COMMAND_TRUNCATED_KEY] is False
    assert result[COMMAND_REDACTED_KEY] is True


def test_the_key_names_are_not_digested_by_the_recorder() -> None:
    from sandfort.services.audit import DIGESTED_KEYS

    assert COMMAND_TEXT_KEY == "command_text"
    assert COMMAND_TRUNCATED_KEY == "command_truncated"
    assert COMMAND_TEXT_KEY not in DIGESTED_KEYS
    assert COMMAND_REDACTED_KEY == "command_redacted"


# --- execute ---------------------------------------------------------------------


async def test_execute_for_a_listed_org_stores_the_redacted_command(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    details = await run(
        app, client, LISTED, EXECUTE_ACTION, {"command": BEARER_COMMAND, "stdin": "in-secret"}
    )

    assert MARKER in details[COMMAND_TEXT_KEY]
    assert "abc123" not in str(details)
    assert details[COMMAND_TEXT_KEY] == "curl -H 'Authorization: [redacted]' https://x"
    assert details[COMMAND_TRUNCATED_KEY] is False
    assert details[COMMAND_REDACTED_KEY] is True
    assert details["command"] == length_of(details[COMMAND_TEXT_KEY])
    assert details["stdin"] == {"length": len(b"in-secret")}  # no chain key: length only (B192)
    assert "in-secret" not in str(details)


async def test_execute_cuts_a_long_command_to_512_characters(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    long_command = "echo " + "x" * 595

    details = await run(app, client, LISTED, EXECUTE_ACTION, {"command": long_command})

    assert len(long_command) == 600
    assert details[COMMAND_TEXT_KEY] == long_command[:LIMIT]
    assert details[COMMAND_TRUNCATED_KEY] is True
    assert details[COMMAND_REDACTED_KEY] is False
    assert details["command"] == length_of(long_command[:LIMIT])


async def test_execute_with_argv_stores_the_joined_line(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    argv = ["echo", "two words", "Bearer abc123"]

    details = await run(app, client, LISTED, EXECUTE_ACTION, {"argv": argv})

    assert details[COMMAND_TEXT_KEY] == shlex.join(["echo", "two words", MARKER])
    assert "abc123" not in str(details)


async def test_execute_for_an_org_not_listed_writes_todays_row(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    details = await run(
        app, client, OTHER, EXECUTE_ACTION, {"command": BEARER_COMMAND, "stdin": "in-secret"}
    )

    assert set(details) == TODAY_EXECUTE_KEYS
    assert details == {
        "command": length_of(BEARER_COMMAND),
        "args": None,
        "cwd": None,
        "env": {"keys": [], "value_count": 0},  # the schema's default env is {}
        "stdin": {"length": len(b"in-secret")},  # B192: no chain key, no digest
        "timeout_s": 60,
    }


# --- code-run --------------------------------------------------------------------


async def test_code_run_for_a_listed_org_stores_the_redacted_code(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    code = f"token = '{API_KEY_SECRET}'\nprint(token)"

    details = await run(app, client, LISTED, CODE_RUN_ACTION, {"language": "python", "code": code})

    assert details[COMMAND_TEXT_KEY] == f"token = '{MARKER}'\nprint(token)"
    assert details[COMMAND_TRUNCATED_KEY] is False
    assert "ABCDEFGHIJKLMNOP" not in str(details)
    assert details["code"] == length_of(details[COMMAND_TEXT_KEY])
    assert details["code"] != length_of(code)


async def test_code_run_cuts_long_code_to_512_characters(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    code = "print(1)\n" + "#" * 591

    details = await run(app, client, LISTED, CODE_RUN_ACTION, {"language": "python", "code": code})

    assert len(code) == 600
    assert details[COMMAND_TEXT_KEY] == code[:LIMIT]
    assert details[COMMAND_TRUNCATED_KEY] is True


async def test_code_run_for_an_org_not_listed_writes_todays_row(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    code = f"token = '{API_KEY_SECRET}'"

    details = await run(app, client, OTHER, CODE_RUN_ACTION, {"language": "python", "code": code})

    assert set(details) == TODAY_CODE_RUN_KEYS
    assert details["code"] == length_of(code)
    assert details["language"] == "python"
    assert details["args"] == length_of("[]")  # args too, an empty list as "[]"


async def test_a_driver_exec_request_is_unchanged_by_the_transcript(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    seen: list[ExecRequest] = []
    fake = app.state.driver
    assert isinstance(fake, FakeDriver)

    def handler(env: Mapping[str, str], request: ExecRequest) -> ExecResult:
        seen.append(request)
        return ExecResult(exit_code=0)

    fake.exec_handler = handler
    await run(app, client, LISTED, EXECUTE_ACTION, {"command": BEARER_COMMAND})

    assert [list(request.argv) for request in seen][-1] == ["sh", "-c", BEARER_COMMAND]


# --- the digest cannot confirm a guess for a redacted secret ---------------------

BASIC_SECRET = base64.b64encode(b"deploy:hunter2").decode()
BASIC_COMMAND = f"curl -sf -H 'Authorization: Basic {BASIC_SECRET}' https://registry.internal/v2/"
USERINFO_ARGV = ["git", "clone", "https://deploy:hunter2@git.internal/team/app.git"]


def field_mac(value: Any, key: str) -> str:
    """The B199 field digest of top-level ``key`` in ``LISTED``, from the published spec."""
    root = hmac.new(CHAIN_KEY.encode(), FIELD_LABEL, hashlib.sha256).digest()
    org = hmac.new(root, b"org:" + LISTED.encode(), hashlib.sha256).digest()
    text = isinstance(value, str)
    raw = value.encode() if text else json.dumps(value, separators=(",", ":")).encode()
    message = json.dumps([key]).encode() + b"\x00" + (b"s" if text else b"j") + raw
    return "redacted-hmac-sha256:" + hmac.new(org, message, hashlib.sha256).hexdigest()


def guess_matches(details: Mapping[str, Any], key: str, secret: str, original: Any) -> bool:
    """Put ``secret`` back for the marker and test the guess as the chain key's holder could."""
    guess = details[COMMAND_TEXT_KEY].replace(MARKER, secret)
    assert details[key]["hmac_sha256"] == field_mac(details[COMMAND_TEXT_KEY], key)
    return details[key]["hmac_sha256"] in {field_mac(guess, key), field_mac(original, key)}


async def test_a_basic_credential_cannot_be_recovered_from_the_command_digest(
    app: FastAPI, client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SANDFORT_AUDIT_CHAIN_KEY", CHAIN_KEY)
    details = await run(app, client, LISTED, EXECUTE_ACTION, {"command": BASIC_COMMAND})

    assert BASIC_SECRET not in str(details)
    assert details[COMMAND_REDACTED_KEY] is True
    assert not guess_matches(details, "command", f"Basic {BASIC_SECRET}", BASIC_COMMAND)
    assert details["command"]["length"] != len(BASIC_COMMAND.encode())
    assert details["command"]["length"] == len(details[COMMAND_TEXT_KEY].encode())


async def test_a_userinfo_password_cannot_be_recovered_from_the_args_digest(
    app: FastAPI, client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SANDFORT_AUDIT_CHAIN_KEY", CHAIN_KEY)
    details = await run(app, client, LISTED, EXECUTE_ACTION, {"argv": USERINFO_ARGV})

    assert "hunter2" not in str(details)
    assert not guess_matches(details, "args", "deploy:hunter2", USERINFO_ARGV)
    assert details["args"]["length"] == len(details[COMMAND_TEXT_KEY].encode())
    assert details["command"] is None


async def test_an_unlisted_row_keeps_the_length_of_what_ran(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    details = await run(app, client, OTHER, EXECUTE_ACTION, {"argv": USERINFO_ARGV})

    assert details["args"] == length_of(json.dumps(USERINFO_ARGV, separators=(",", ":")))
    assert COMMAND_REDACTED_KEY not in details

"""B71 part 3: ``sandfort-admin create-key --scope`` narrows the scopes of the minted key.

Without ``--scope`` the key still holds every scope. An unknown scope is refused before any
write, with the wording of the API error. Sync tests: the admin CLI runs its own event loop.
"""

import json
import re
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from typer.testing import CliRunner, Result

from sandfort import admin_cli
from sandfort.domain.org import Scope

ROOT = Path(__file__).resolve().parents[1]
PEPPER = "test-pepper"
KEY_PATTERN = re.compile(r"sf_live_[a-z0-9]{8}_[A-Za-z0-9_-]{43}")
KEY_CREATED = "api_key.created"
RUNNER = CliRunner()
CREATE_ACME = ["create-org", "--org-name", "Acme", "--org-slug", "acme"]
ALL_SCOPE_VALUES = sorted(scope.value for scope in Scope)


@pytest.fixture
def db_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    path = tmp_path / "create-key-scopes.db"
    url = f"sqlite+aiosqlite:///{path}"
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    monkeypatch.setenv("SANDFORT_DATABASE_URL", url)
    monkeypatch.setenv("SANDFORT_API_KEY_PEPPER", PEPPER)
    assert RUNNER.invoke(admin_cli.app, CREATE_ACME).exit_code == 0
    return path


def _rows(db_path: Path, sql: str, *params: Any) -> list[sqlite3.Row]:
    with closing(sqlite3.connect(db_path)) as connection:
        connection.row_factory = sqlite3.Row
        return list(connection.execute(sql, params))


def _create_key(*args: str) -> Result:
    return RUNNER.invoke(admin_cli.app, ["create-key", "--org-slug", "acme", *args])


def _stored(db_path: Path, name: str) -> tuple[sqlite3.Row, dict[str, Any]]:
    [key] = _rows(db_path, "SELECT * FROM api_keys WHERE name = ?", name)
    [event] = _rows(
        db_path,
        "SELECT details FROM audit_events WHERE action = ? AND target_id = ?",
        KEY_CREATED,
        key["id"],
    )
    return key, json.loads(event["details"])


def test_scope_audit_read_gives_exactly_audit_read(db_path: Path) -> None:
    result = _create_key("--name", "operator-audit-follow", "--scope", "audit:read")

    assert result.exit_code == 0, result.output
    assert len(KEY_PATTERN.findall(result.stdout)) == 1
    key, details = _stored(db_path, "operator-audit-follow")
    assert json.loads(key["scopes"]) == ["audit:read"]
    assert key["is_platform_admin"] == 0
    assert details["scopes"] == ["audit:read"]


def test_repeated_scope_flags_are_all_kept_and_deduplicated(db_path: Path) -> None:
    result = _create_key(
        "--name", "narrow", "--scope", "org:read", "--scope", "usage:read", "--scope", "org:read"
    )

    assert result.exit_code == 0, result.output
    key, details = _stored(db_path, "narrow")
    assert sorted(json.loads(key["scopes"])) == ["org:read", "usage:read"]
    assert details["scopes"] == ["org:read", "usage:read"]


def test_no_scope_flag_keeps_every_scope(db_path: Path) -> None:
    result = _create_key("--name", "wide")

    assert result.exit_code == 0, result.output
    key, details = _stored(db_path, "wide")
    assert sorted(json.loads(key["scopes"])) == ALL_SCOPE_VALUES
    assert details["scopes"] == ALL_SCOPE_VALUES


def test_unknown_scope_exits_1_names_it_and_writes_nothing(db_path: Path) -> None:
    keys_before = len(_rows(db_path, "SELECT id FROM api_keys"))
    events_before = len(_rows(db_path, "SELECT id FROM audit_events"))

    result = _create_key("--name", "bad", "--scope", "audit:write")

    assert result.exit_code == 1
    assert "unknown scope 'audit:write'" in result.stderr
    assert "audit:read" in result.stderr
    assert KEY_PATTERN.findall(result.stdout) == []
    assert len(_rows(db_path, "SELECT id FROM api_keys")) == keys_before
    assert len(_rows(db_path, "SELECT id FROM audit_events")) == events_before

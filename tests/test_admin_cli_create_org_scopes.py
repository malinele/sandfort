"""B80 parts 3 and 4: ``create-org`` takes ``--scope`` and mints a tenant key by default.

A platform-admin key passes the platform check on ``PUT /v1/org/quota``, so ``create-org`` now
opts in with ``--platform-admin``. ``bootstrap`` is unchanged. Sync tests: the admin CLI runs
its own event loop.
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
CREATE_TENANT = ["create-org", "--org-name", "Tenant", "--org-slug", "tenant"]
BOOTSTRAP = ["bootstrap", "--org-name", "First", "--org-slug", "first"]
ALL_SCOPE_VALUES = sorted(scope.value for scope in Scope)


@pytest.fixture
def db_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    path = tmp_path / "create-org-scopes.db"
    url = f"sqlite+aiosqlite:///{path}"
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    monkeypatch.setenv("SANDFORT_DATABASE_URL", url)
    monkeypatch.setenv("SANDFORT_API_KEY_PEPPER", PEPPER)
    return path


def _rows(db_path: Path, sql: str, *params: Any) -> list[sqlite3.Row]:
    with closing(sqlite3.connect(db_path)) as connection:
        connection.row_factory = sqlite3.Row
        return list(connection.execute(sql, params))


def _admin(*args: str) -> Result:
    return RUNNER.invoke(admin_cli.app, list(args))


def _first_key(db_path: Path, slug: str) -> tuple[sqlite3.Row, dict[str, Any]]:
    [key] = _rows(
        db_path,
        "SELECT k.* FROM api_keys k JOIN organizations o ON o.id = k.org_id WHERE o.slug = ?",
        slug,
    )
    [event] = _rows(
        db_path,
        "SELECT details FROM audit_events WHERE action = ? AND target_id = ?",
        KEY_CREATED,
        key["id"],
    )
    return key, json.loads(event["details"])


def test_scope_flags_mint_a_first_key_with_exactly_those_scopes(db_path: Path) -> None:
    result = _admin(*CREATE_TENANT, "--scope", "sandboxes:write", "--scope", "toolbox:use")

    assert result.exit_code == 0, result.output
    assert len(KEY_PATTERN.findall(result.stdout)) == 1
    key, details = _first_key(db_path, "tenant")
    assert key["name"] == "bootstrap-admin"
    assert sorted(json.loads(key["scopes"])) == ["sandboxes:write", "toolbox:use"]
    assert details["scopes"] == ["sandboxes:write", "toolbox:use"]


def test_create_org_with_no_flag_mints_a_non_platform_admin_key(db_path: Path) -> None:
    result = _admin(*CREATE_TENANT)

    assert result.exit_code == 0, result.output
    key, details = _first_key(db_path, "tenant")
    assert key["is_platform_admin"] == 0
    assert sorted(json.loads(key["scopes"])) == ALL_SCOPE_VALUES
    assert details["is_platform_admin"] is False


def test_platform_admin_flag_still_opts_in(db_path: Path) -> None:
    result = _admin(*CREATE_TENANT, "--platform-admin")

    assert result.exit_code == 0, result.output
    key, details = _first_key(db_path, "tenant")
    assert key["is_platform_admin"] == 1
    assert details["is_platform_admin"] is True


def test_bootstrap_still_mints_a_platform_admin_key_with_every_scope(db_path: Path) -> None:
    result = _admin(*BOOTSTRAP)

    assert result.exit_code == 0, result.output
    key, _ = _first_key(db_path, "first")
    assert key["is_platform_admin"] == 1
    assert sorted(json.loads(key["scopes"])) == ALL_SCOPE_VALUES


def test_unknown_scope_exits_1_and_creates_no_org(db_path: Path) -> None:
    result = _admin(*CREATE_TENANT, "--scope", "everything")

    assert result.exit_code == 1
    assert "unknown scope 'everything'" in result.stderr
    assert KEY_PATTERN.findall(result.stdout) == []
    assert _rows(db_path, "SELECT id FROM organizations") == []
    assert _rows(db_path, "SELECT id FROM audit_events") == []

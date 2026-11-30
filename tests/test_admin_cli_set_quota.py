"""B71 part 3: ``sandfort-admin set-quota`` replaces an org's quota limits from the host.

The host operator needs no standing platform-admin key in a tenant org. The command writes the
limits with the ``PUT /v1/org/quota`` bounds and exactly one ``quota.updated`` audit row as the
``platform_admin`` ``sandfort-admin``. Sync tests: the admin CLI runs its own event loop.
"""

import asyncio
import json
import re
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

import httpx
import pytest
from alembic import command
from alembic.config import Config
from typer.testing import CliRunner, Result

from sandfort import admin_cli
from sandfort.api.app import create_app
from sandfort.config import Settings

ROOT = Path(__file__).resolve().parents[1]
PEPPER = "test-pepper"
KEY_PATTERN = re.compile(r"sf_live_[a-z0-9]{8}_[A-Za-z0-9_-]{43}")
QUOTA = "/v1/org/quota"
QUOTA_UPDATED = "quota.updated"
RUNNER = CliRunner()
CREATE_TENANT = ["create-org", "--org-name", "Tenant", "--org-slug", "tenant"]
CREATE_OTHER = ["create-org", "--org-name", "Other", "--org-slug", "other"]


@pytest.fixture
def db_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    path = tmp_path / "set-quota.db"
    url = f"sqlite+aiosqlite:///{path}"
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    monkeypatch.setenv("SANDFORT_DATABASE_URL", url)
    monkeypatch.setenv("SANDFORT_API_KEY_PEPPER", PEPPER)
    monkeypatch.delenv("SANDFORT_DEFAULT_ORG_MAX_VCPUS", raising=False)
    return path


def _rows(db_path: Path, sql: str, *params: Any) -> list[sqlite3.Row]:
    with closing(sqlite3.connect(db_path)) as connection:
        connection.row_factory = sqlite3.Row
        return list(connection.execute(sql, params))


def _admin(*args: str) -> Result:
    return RUNNER.invoke(admin_cli.app, list(args))


def _create(args: list[str]) -> str:
    result = _admin(*args)
    assert result.exit_code == 0, result.output
    [key] = KEY_PATTERN.findall(result.stdout)
    return key


def _org_id(db_path: Path, slug: str) -> str:
    [row] = _rows(db_path, "SELECT id FROM organizations WHERE slug = ?", slug)
    return str(row["id"])


def _quota_events(db_path: Path) -> list[sqlite3.Row]:
    return _rows(db_path, "SELECT * FROM audit_events WHERE action = ?", QUOTA_UPDATED)


def _audit_count(db_path: Path) -> int:
    return len(_rows(db_path, "SELECT id FROM audit_events"))


def _get_quota(db_path: Path, key: str) -> httpx.Response:
    async def call() -> httpx.Response:
        settings = Settings(
            driver="fake", database_url=f"sqlite+aiosqlite:///{db_path}", api_key_pepper=PEPPER
        )
        app = create_app(settings)
        try:
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
                return await http.get(QUOTA, headers={"Authorization": f"Bearer {key}"})
        finally:
            await app.state.engine.dispose()

    return asyncio.run(call())


def test_set_quota_writes_limits_and_one_platform_admin_row(db_path: Path) -> None:
    key = _create(CREATE_TENANT)

    result = _admin("set-quota", "--org-slug", "tenant", "--max-vcpus", "4", "--max-sandboxes", "3")

    limits = {"max_vcpus": 4.0, "max_memory_mib": None, "max_disk_gib": None, "max_sandboxes": 3}
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == limits
    assert _get_quota(db_path, key).json()["data"]["limits"] == limits
    [event] = _quota_events(db_path)
    org_id = _org_id(db_path, "tenant")
    assert event["org_id"] == org_id
    assert event["actor_type"] == "platform_admin"
    assert event["actor_id"] == "sandfort-admin"
    assert event["target_type"] == "org"
    assert event["target_id"] == org_id
    assert event["outcome"] == "success"
    assert json.loads(event["details"]) == {"limits": limits}


def test_set_quota_by_org_id_touches_only_that_org(db_path: Path) -> None:
    _create(CREATE_TENANT)
    _create(CREATE_OTHER)
    other_id = _org_id(db_path, "other")

    result = _admin("set-quota", "--org-id", other_id, "--max-memory-mib", "2048")

    assert result.exit_code == 0, result.output
    [quota] = _rows(db_path, "SELECT * FROM quotas")
    assert quota["org_id"] == other_id
    assert quota["max_memory_mib"] == 2048
    [event] = _quota_events(db_path)
    assert event["org_id"] == other_id


def test_set_quota_keeps_the_org_chain_valid(db_path: Path) -> None:
    _create(CREATE_TENANT)
    assert _admin("set-quota", "--org-slug", "tenant", "--max-vcpus", "2").exit_code == 0

    result = _admin("audit-verify")

    assert result.exit_code == 0, result.output
    assert result.stdout.startswith("ok: 3 audit rows verified")


def test_unknown_org_exits_1_and_writes_nothing(db_path: Path) -> None:
    _create(CREATE_TENANT)
    before = _audit_count(db_path)

    result = _admin("set-quota", "--org-slug", "ghost", "--max-vcpus", "1")

    assert result.exit_code == 1
    assert "error: unknown organisation ghost" in result.stderr
    assert _rows(db_path, "SELECT * FROM quotas") == []
    assert _audit_count(db_path) == before


@pytest.mark.parametrize(
    "selectors", [[], ["--org-slug", "tenant", "--org-id", "org_x"]], ids=["none", "both"]
)
def test_exactly_one_org_selector_is_required(db_path: Path, selectors: list[str]) -> None:
    _create(CREATE_TENANT)

    result = _admin("set-quota", *selectors, "--max-vcpus", "1")

    assert result.exit_code == 1
    assert "exactly one of --org-slug and --org-id" in result.stderr
    assert _quota_events(db_path) == []


def test_no_limit_option_is_a_usage_error(db_path: Path) -> None:
    _create(CREATE_TENANT)

    result = _admin("set-quota", "--org-slug", "tenant")

    assert result.exit_code == 2
    assert "at least one --max-" in result.stderr
    assert _quota_events(db_path) == []


@pytest.mark.parametrize(
    "limit",
    [["--max-vcpus", "-1"], ["--max-vcpus", "inf"], ["--max-sandboxes", "1000001"]],
    ids=["negative", "infinite", "too-many-sandboxes"],
)
def test_out_of_range_limit_exits_1_and_writes_nothing(db_path: Path, limit: list[str]) -> None:
    _create(CREATE_TENANT)

    result = _admin("set-quota", "--org-slug", "tenant", *limit)

    assert result.exit_code == 1
    assert result.stderr.startswith("error:")
    assert _rows(db_path, "SELECT * FROM quotas") == []
    assert _quota_events(db_path) == []

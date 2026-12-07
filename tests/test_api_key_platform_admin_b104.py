"""B104: key metadata says whether the key is a platform admin.

``GET /v1/api-keys`` and the create and revoke answers carry ``platform_admin``. A key minted
by the host with ``sandfort-admin create-org --platform-admin`` shows true, an ordinary key
shows false, and the same key id answers ``GET /v1/auth/whoami``. There is no
``GET /v1/api-keys/{id}`` route, so the list row stands for the single-key view.
"""

import asyncio
import re
from pathlib import Path
from typing import Any

import httpx
import pytest
from alembic import command
from alembic.config import Config
from typer.testing import CliRunner

from sandfort import admin_cli
from sandfort.api.app import create_app
from sandfort.config import Settings

ROOT = Path(__file__).resolve().parents[1]
PEPPER = "test-pepper"
KEY_PATTERN = re.compile(r"sf_live_[a-z0-9]{8}_[A-Za-z0-9_-]{43}")
KEYS = "/v1/api-keys"
WHOAMI = "/v1/auth/whoami"
RUNNER = CliRunner()


@pytest.fixture
def db_url(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'b104.db'}"
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    monkeypatch.setenv("SANDFORT_DATABASE_URL", url)
    monkeypatch.setenv("SANDFORT_API_KEY_PEPPER", PEPPER)
    return url


def _mint(slug: str, *flags: str) -> str:
    args = ["create-org", "--org-name", slug, "--org-slug", slug, *flags]
    result = RUNNER.invoke(admin_cli.app, args)
    assert result.exit_code == 0, result.output
    return KEY_PATTERN.findall(result.stdout)[0]


def _calls(url: str, key: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    async def run() -> tuple[list[dict[str, Any]], dict[str, Any]]:
        app = create_app(Settings(driver="fake", database_url=url, api_key_pepper=PEPPER))
        try:
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
                headers = {"Authorization": f"Bearer {key}"}
                listed = await http.get(KEYS, headers=headers)
                who = await http.get(WHOAMI, headers=headers)
        finally:
            await app.state.engine.dispose()
        assert listed.status_code == 200 and who.status_code == 200
        return listed.json()["data"], who.json()["data"]

    return asyncio.run(run())


def test_a_platform_admin_key_shows_true_and_agrees_with_whoami(db_url: str) -> None:
    key = _mint("root", "--platform-admin")

    rows, who = _calls(db_url, key)

    [row] = [r for r in rows if r["id"] == who["key_id"]]
    assert row["platform_admin"] is True


def test_an_ordinary_key_shows_false_and_agrees_with_whoami(db_url: str) -> None:
    key = _mint("plain")

    rows, who = _calls(db_url, key)

    [row] = [r for r in rows if r["id"] == who["key_id"]]
    assert row["platform_admin"] is False


def test_every_listed_row_carries_the_field(db_url: str) -> None:
    key = _mint("rows", "--platform-admin")

    rows, _ = _calls(db_url, key)

    assert rows and all(isinstance(r["platform_admin"], bool) for r in rows)


def test_the_field_description_names_every_way_to_mint_a_platform_admin_key() -> None:
    from sandfort.api.schemas.api_keys import ApiKeyResponse

    description = ApiKeyResponse.model_fields["platform_admin"].description or ""

    assert "bootstrap" in description
    assert "create-org" in description
    assert "create-key" in description
    assert "--platform-admin" in description

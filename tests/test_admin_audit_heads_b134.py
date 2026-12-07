"""Admin ``audit-heads`` prints or appends one signed head line per org (B134, round 116).

Through the admin CLI on a temp SQLite database with the chain key set. The lines are the same
``audit_head`` trailers ``audit-export`` writes, so ``audit-verify --head FILE`` accepts them. A
file kept off the database host then anchors the chain: rows deleted and a new chain written
afterwards fail that check with exit 3.
"""

import asyncio
import base64
import json
import stat
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml
from alembic import command
from alembic.config import Config
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import delete, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from typer.testing import CliRunner

from sandfort import admin_audit_heads, admin_cli
from sandfort.clock import FrozenClock
from sandfort.config import Settings
from sandfort.db.engine import create_engine, create_session_factory
from sandfort.db.models.audit import AuditRow
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.events import ActorType
from sandfort.domain.org import Org
from sandfort.ids import new_org_id
from sandfort.services.audit import AuditRecorder

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 2, 9, 0, tzinfo=UTC)
CHAIN_ENV = "SANDFORT_AUDIT_CHAIN_KEY"
SIGN_ENV = "SANDFORT_AUDIT_SIGNING_KEY"
CHAIN_KEY = "c" * 40
ROWS = 3
EXIT_MISMATCH = 3
EXIT_NO_KEY = 2
OWNER_ONLY = 0o600
RUNNER = CliRunner()


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode()


@asynccontextmanager
async def open_factory(url: str) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = create_engine(Settings(database_url=url))
    try:
        yield create_session_factory(engine)
    finally:
        await engine.dispose()


async def _record(url: str, org_id: str, count: int, start: int = 0) -> None:
    recorder = AuditRecorder(FrozenClock(NOW))
    async with open_factory(url) as factory:
        for index in range(start, start + count):
            async with UnitOfWork(factory) as uow:
                await recorder.record(
                    uow,
                    org_id=org_id,
                    actor_type=ActorType.SYSTEM,
                    actor_id=None,
                    action=f"test.step{index}",
                    target_type="thing",
                    target_id=f"thing-{index}",
                    details={"n": index},
                )
                await uow.commit()


async def _add_org(url: str, slug: str) -> str:
    org = Org(id=new_org_id(), name=slug, slug=slug, created_at=NOW)
    async with open_factory(url) as factory, UnitOfWork(factory) as uow:
        await uow.orgs.add(org)
        await uow.commit()
    return org.id


async def _wipe(url: str, org_id: str) -> None:
    async with open_factory(url) as factory, factory.begin() as session:
        await session.execute(delete(AuditRow).where(AuditRow.org_id == org_id))


async def _blank_hashes(url: str, org_id: str) -> None:
    async with open_factory(url) as factory, factory.begin() as session:
        await session.execute(update(AuditRow).where(AuditRow.org_id == org_id).values(hash=None))


class Seed:
    def __init__(self, url: str, first: str, second: str) -> None:
        self.url = url
        self.first = first
        self.second = second


@pytest.fixture
def database(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Seed:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'heads.db'}"
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    monkeypatch.setenv("SANDFORT_DATABASE_URL", url)
    monkeypatch.setenv(CHAIN_ENV, CHAIN_KEY)
    monkeypatch.delenv(SIGN_ENV, raising=False)
    first = asyncio.run(_add_org(url, "school"))
    second = asyncio.run(_add_org(url, "campus"))
    asyncio.run(_record(url, first, ROWS))
    asyncio.run(_record(url, second, ROWS))
    return Seed(url, first, second)


def heads(*args: str) -> tuple[int, str]:
    result = RUNNER.invoke(admin_cli.app, ["audit-heads", *args])
    return result.exit_code, result.output


def verify(*args: str) -> tuple[int, str]:
    result = RUNNER.invoke(admin_cli.app, ["audit-verify", *args])
    return result.exit_code, result.output


def head_lines(path: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def test_two_orgs_give_two_head_lines_that_audit_verify_accepts(
    database: Seed, tmp_path: Path
) -> None:
    anchor = tmp_path / "heads.ndjson"

    code, output = heads("--append", str(anchor))

    assert code == 0, output
    lines = head_lines(anchor)
    assert len(lines) == 2
    assert {line["org_id"] for line in lines} == {database.first, database.second}
    assert all(line["type"] == "audit_head" for line in lines)
    code, output = verify("--head", str(anchor))
    assert code == 0, output
    assert f"ok: {2 * ROWS} audit rows verified" in output


def test_without_append_the_lines_go_to_stdout_in_the_export_format(
    database: Seed, tmp_path: Path
) -> None:
    code, output = heads()

    assert code == 0, output
    printed = [line for line in output.splitlines() if line.startswith("{")]
    assert len(printed) == 2
    export = tmp_path / "export.ndjson"
    assert RUNNER.invoke(admin_cli.app, ["audit-export", "--output", str(export)]).exit_code == 0
    exported = [json.loads(line) for line in export.read_text().splitlines()]
    trailers = [row for row in exported if row.get("type") == "audit_head"]
    assert sorted((t["org_id"], t["row_id"], t["hash"], t["export_sha256"]) for t in trailers) == (
        sorted(
            (h["org_id"], h["row_id"], h["hash"], h["export_sha256"])
            for h in map(json.loads, printed)
        )
    )


def test_signed_heads_verify_with_the_public_key(
    database: Seed, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = Ed25519PrivateKey.generate()
    raw = key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    monkeypatch.setenv(SIGN_ENV, b64(raw))
    public = b64(
        key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )
    anchor = tmp_path / "heads.ndjson"

    assert heads("--append", str(anchor))[0] == 0

    assert all(line["public_key"] == public for line in head_lines(anchor))
    code, output = verify("--head", str(anchor), "--public-key", public)
    assert code == 0, output


def test_append_twice_without_new_rows_keeps_one_line_per_org(
    database: Seed, tmp_path: Path
) -> None:
    anchor = tmp_path / "heads.ndjson"

    assert heads("--append", str(anchor))[0] == 0
    code, output = heads("--append", str(anchor))

    assert code == 0, output
    assert len(head_lines(anchor)) == 2


def test_a_new_row_appends_a_new_head_for_that_org_only(database: Seed, tmp_path: Path) -> None:
    anchor = tmp_path / "heads.ndjson"
    assert heads("--append", str(anchor))[0] == 0

    asyncio.run(_record(database.url, database.first, 1, start=ROWS))
    assert heads("--append", str(anchor))[0] == 0

    lines = head_lines(anchor)
    assert len(lines) == 3
    assert [line["org_id"] for line in lines].count(database.first) == 2
    assert [line["org_id"] for line in lines].count(database.second) == 1
    assert verify("--head", str(anchor))[0] == 0


def test_the_file_is_created_with_mode_0600(database: Seed, tmp_path: Path) -> None:
    anchor = tmp_path / "heads.ndjson"

    assert heads("--append", str(anchor))[0] == 0

    assert stat.S_IMODE(anchor.stat().st_mode) == OWNER_ONLY


def test_deleted_rows_and_a_new_chain_fail_the_anchor(database: Seed, tmp_path: Path) -> None:
    anchor = tmp_path / "heads.ndjson"
    assert heads("--append", str(anchor))[0] == 0

    asyncio.run(_wipe(database.url, database.first))
    asyncio.run(_record(database.url, database.first, ROWS, start=100))

    code, output = verify("--head", str(anchor))
    assert code == EXIT_MISMATCH, output
    assert "head_missing" in output


def test_a_symlinked_target_is_refused(database: Seed, tmp_path: Path) -> None:
    target = tmp_path / "real.ndjson"
    target.write_text("")
    link = tmp_path / "link.ndjson"
    link.symlink_to(target)

    code, output = heads("--append", str(link))

    assert code == 1
    assert output.count("error:") == 1
    assert target.read_text() == ""


def test_a_symlink_to_a_file_that_is_already_current_is_still_refused(
    database: Seed, tmp_path: Path
) -> None:
    target = tmp_path / "real.ndjson"
    assert heads("--append", str(target))[0] == 0
    link = tmp_path / "link.ndjson"
    link.symlink_to(target)

    code, output = heads("--append", str(link))

    assert code == 1
    assert output.count("error:") == 1


def test_an_org_whose_newest_row_holds_no_hash_has_no_head(database: Seed) -> None:
    legacy = asyncio.run(_add_org(database.url, "plain"))
    asyncio.run(_record(database.url, legacy, 1))
    asyncio.run(_blank_hashes(database.url, legacy))

    code, output = heads()

    assert code == 0, output
    printed = [json.loads(line) for line in output.splitlines() if line.startswith("{")]
    assert {line["type"] for line in printed} == {"audit_head"}
    assert legacy not in {line["org_id"] for line in printed}
    assert len(printed) == 2


def test_a_file_that_is_not_head_lines_is_an_error_and_is_left_alone(
    database: Seed, tmp_path: Path
) -> None:
    anchor = tmp_path / "heads.ndjson"
    anchor.write_text("not json\n")

    code, output = heads("--append", str(anchor))

    assert code == 1
    assert output.count("error:") == 1
    assert anchor.read_text() == "not json\n"


def test_without_the_chain_key_it_exits_2_with_one_error_line(
    database: Seed, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(CHAIN_ENV, raising=False)
    anchor = tmp_path / "heads.ndjson"

    code, output = heads("--append", str(anchor))

    assert code == EXIT_NO_KEY
    assert [line for line in output.splitlines() if line.strip()] == [
        "error: SANDFORT_AUDIT_CHAIN_KEY is not set, so no head can be signed"
    ]
    assert not anchor.exists()


def test_the_module_never_touches_the_network() -> None:
    source = Path(admin_audit_heads.__file__).read_text()

    for name in ("socket", "httpx", "requests", "urllib", "aiohttp", "smtplib"):
        assert f"import {name}" not in source
        assert f"from {name}" not in source


def test_cronjob_example_is_a_hardened_cronjob_on_the_kit_image() -> None:
    cron = yaml.safe_load((ROOT / "deploy/k8s/audit-heads-cronjob.yaml").read_text())
    pod = cron["spec"]["jobTemplate"]["spec"]["template"]["spec"]
    container = pod["containers"][0]
    api = next(
        doc
        for doc in yaml.safe_load_all((ROOT / "deploy/k8s/api.yaml").read_text())
        if doc and doc["kind"] == "Deployment"
    )

    assert cron["kind"] == "CronJob"
    assert pod["securityContext"]["runAsNonRoot"] is True
    assert container["resources"]["limits"]["cpu"]
    assert container["resources"]["limits"]["memory"]
    assert container["image"] == api["spec"]["template"]["spec"]["containers"][0]["image"]
    assert "audit-heads" in container["command"] + container.get("args", [])
    assert pod["restartPolicy"] in {"Never", "OnFailure"}


def test_the_cronjob_is_not_part_of_the_kustomization() -> None:
    kustomization = (ROOT / "deploy/k8s/kustomization.yaml").read_text()

    assert "audit-heads-cronjob" not in kustomization


def test_docs_describe_the_command_and_the_design_note() -> None:
    reviewers = (ROOT / "docs/audit-for-reviewers.md").read_text()
    operations = (ROOT / "docs/operations.md").read_text()

    assert "## Keeping the head outside the database" in reviewers
    assert "audit-heads" in reviewers
    assert "audit-heads" in operations
    assert "audit-heads-cronjob.yaml" in operations

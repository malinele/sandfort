"""B111: both quota limit writers take the quota lock before they write the quota row."""

from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from sandfort import admin_keys_cli
from sandfort.clock import FrozenClock
from sandfort.config import Settings
from sandfort.db.engine import create_engine, create_session_factory
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.org import Org
from sandfort.domain.quota import OrgQuota
from sandfort.ids import new_org_id
from sandfort.services.quota import QuotaService

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
NEW_LIMITS = OrgQuota(max_vcpus=4)


class RecordingLock:
    """Satisfies the runtime-checkable ``QuotaLock`` protocol and records the call."""

    def __init__(self, calls: list[tuple[str, str]]) -> None:
        self._calls = calls

    async def lock_quota(self, org_id: str) -> None:
        self._calls.append(("lock", org_id))


class RecordingUnitOfWork(UnitOfWork):
    """The real unit of work with a recording quota lock and a recording ``upsert_limits``."""

    calls: list[tuple[str, str]] = []  # shared: the CLI builds its own unit of work

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        super().__init__(session_factory)
        self.quota_lock = RecordingLock(RecordingUnitOfWork.calls)
        upsert = self.quotas.upsert_limits

        async def recording_upsert(org_id: str, quota: OrgQuota, at: datetime) -> OrgQuota:
            RecordingUnitOfWork.calls.append(("upsert", org_id))
            return await upsert(org_id, quota, at)

        self.quotas.upsert_limits = recording_upsert  # type: ignore[method-assign]


@pytest.fixture(autouse=True)
def reset_calls() -> Iterator[None]:
    RecordingUnitOfWork.calls.clear()
    yield


@pytest.fixture
def database_url(tmp_path: Path) -> str:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'quota-lock.db'}"
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    return url


async def add_org(factory: async_sessionmaker[AsyncSession], slug: str) -> str:
    org = Org(id=new_org_id(), name=slug.title(), slug=slug, created_at=NOW)
    async with UnitOfWork(factory) as uow:
        await uow.orgs.add(org)
        await uow.commit()
    return org.id


async def test_set_limits_takes_the_quota_lock_before_the_upsert(database_url: str) -> None:
    engine = create_engine(Settings(database_url=database_url))
    try:
        factory = create_session_factory(engine)
        org_id = await add_org(factory, "quota-lock-api")
        service = QuotaService(
            lambda: RecordingUnitOfWork(factory),
            Settings(database_url=database_url),
            FrozenClock(NOW),
        )
        await service.set_limits(org_id, None, NEW_LIMITS)
    finally:
        await engine.dispose()
    assert RecordingUnitOfWork.calls == [("lock", org_id), ("upsert", org_id)]


@pytest.mark.parametrize("by_slug", [True, False], ids=["org-slug", "org-id"])
async def test_set_quota_command_takes_the_quota_lock_before_the_upsert(
    database_url: str, monkeypatch: pytest.MonkeyPatch, by_slug: bool
) -> None:
    slug = "quota-lock-cli"
    engine = create_engine(Settings(database_url=database_url))
    try:
        org_id = await add_org(create_session_factory(engine), slug)
    finally:
        await engine.dispose()
    monkeypatch.setattr(admin_keys_cli, "UnitOfWork", RecordingUnitOfWork)
    # The operator passes either the slug or the id: the lock must name the resolved org id.
    saved = await admin_keys_cli._set_quota_async(
        Settings(database_url=database_url),
        slug if by_slug else None,
        None if by_slug else org_id,
        NEW_LIMITS,
    )
    assert saved == NEW_LIMITS
    assert RecordingUnitOfWork.calls == [("lock", org_id), ("upsert", org_id)]

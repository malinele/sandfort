# ruff: noqa: F401, F811  (the fixture imported from test_db is used by name)
"""B5 phases 2b to 4 (R120-W3-H): the egress summary closer is wired into the app.

``sandfort.api.egress_wiring`` builds the closer and holds ``node_egress_ready``, which
``sandfort.api.wiring`` still exports. ``wiring`` puts the closer on ``app.state`` and
``app._start_workers`` starts it in every process that runs workers (roles all and worker) and
never in the api role. ``httpx.ASGITransport`` does not run the lifespan, so these tests enter
``app.router.lifespan_context`` the way ``test_app_wiring.py`` does.
"""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from sandfort.api import egress_wiring, wiring
from sandfort.api.app import create_app, create_worker_app
from sandfort.api.egress_wiring import build_egress_summary_closer, node_egress_ready
from sandfort.api.wiring import EGRESS_SUMMARY_CLOSER_ATTR
from sandfort.clock import FrozenClock, SystemClock
from sandfort.config import Settings
from sandfort.db.repositories.egress_summary import BucketAdd, egress_summary
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.egress_summary import closed_through_for
from sandfort.workers.egress_summary import ClosePass, EgressSummaryCloser
from test_db import factory, make_org

Factory = async_sessionmaker[AsyncSession]
ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "sandfort" / "api"
APP_LINE_CEILING = 461
WIRING_LINE_CEILING = 585
MODULE_LINE_CEILING = 400
T0 = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)  # a multiple of 3600 s
DEADLINE = timedelta(seconds=605)


def _settings(tmp_path: Path, role: str) -> Settings:
    url = f"sqlite+aiosqlite:///{tmp_path / 'closer-wiring.db'}"
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    return Settings(
        driver="fake",
        database_url=url,
        api_key_pepper="test-pepper",
        role=role,
        egress_summary_window_s=900,
    )


def _closer(app: FastAPI) -> EgressSummaryCloser:
    closer = getattr(app.state, EGRESS_SUMMARY_CLOSER_ATTR)
    assert isinstance(closer, EgressSummaryCloser)
    return closer


# --- the moved function ---------------------------------------------------------------------


def test_node_egress_ready_is_the_same_function_in_both_modules() -> None:
    assert wiring.node_egress_ready is egress_wiring.node_egress_ready


@pytest.mark.parametrize(
    ("proxy", "secret", "environ", "expected"),
    [
        ("10.0.0.1:3128", "s" * 40, {"SANDFORT_EGRESS_POLICY_URL": "http://api"}, True),
        ("", "s" * 40, {"SANDFORT_EGRESS_POLICY_URL": "http://api"}, False),
        ("10.0.0.1:3128", "", {"SANDFORT_EGRESS_POLICY_URL": "http://api"}, False),
        ("10.0.0.1:3128", "s" * 40, {}, False),
    ],
)
def test_node_egress_ready_needs_proxy_secret_and_policy_url(
    proxy: str, secret: str, environ: dict[str, str], expected: bool
) -> None:
    settings = Settings(egress_proxy_address=proxy, egress_secret=secret)

    assert node_egress_ready(settings, environ) is expected


# --- the closer on the app --------------------------------------------------------------------


async def test_every_app_carries_a_closer_that_is_not_running_before_the_lifespan(
    tmp_path: Path,
) -> None:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    api = create_app(_settings(tmp_path, "api"))
    worker = create_worker_app(_settings(tmp_path, "worker"))
    try:
        assert not _closer(api).running
        assert not _closer(worker).running
    finally:
        await api.state.engine.dispose()
        await worker.state.engine.dispose()


async def test_the_api_role_starts_no_closer(tmp_path: Path) -> None:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    app = create_app(_settings(tmp_path, "api"))

    async with app.router.lifespan_context(app):
        during = _closer(app).running

    assert during is False


async def test_the_all_role_starts_the_closer_and_stops_it_on_shutdown(tmp_path: Path) -> None:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    app = create_app(_settings(tmp_path, "all"))

    async with app.router.lifespan_context(app):
        during = _closer(app).running
    after = _closer(app).running

    assert during is True
    assert after is False


async def test_the_worker_role_starts_the_closer_and_stops_it_on_shutdown(tmp_path: Path) -> None:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    app = create_worker_app(_settings(tmp_path, "worker"))

    async with app.router.lifespan_context(app):
        during = _closer(app).running
    after = _closer(app).running

    assert during is True
    assert after is False


# --- the builder ------------------------------------------------------------------------------


async def _closed_rows(made: Factory, window_s: int) -> int:
    org = make_org("closer-window")
    async with UnitOfWork(made) as uow:
        await uow.orgs.add(org)
        await egress_summary(uow).change_buckets(
            [BucketAdd("sbx_w", org.id, T0, T0 + timedelta(seconds=900), allowed=1)], []
        )
        await uow.commit()
    clock = FrozenClock(T0 + timedelta(seconds=900) + DEADLINE)
    settings = Settings(egress_summary_window_s=window_s)
    closer = build_egress_summary_closer(lambda: UnitOfWork(made), clock, settings)
    return (await closer.close_once()).rows


async def test_the_builder_takes_the_window_size_from_the_settings(factory: Factory) -> None:
    # A bucket of a 900 s window closes at end + 605 s only for a closer that uses 900 s: a
    # closer on the default 3600 s windows has not closed through that end yet.
    assert await _closed_rows(factory, 900) == 1


async def test_a_closer_on_hour_windows_has_not_closed_a_quarter_hour_window(
    factory: Factory,
) -> None:
    assert await _closed_rows(factory, 3600) == 0


# --- the closer of app.state is built from the app's own parts ----------------------------------


async def test_the_closer_of_app_state_closes_through_the_apps_database_and_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    now = T0 + timedelta(minutes=40)  # 900 s windows close through 12:15, 3600 s ones through 12:00
    monkeypatch.setattr(SystemClock, "now", lambda self: now)
    app = create_app(_settings(tmp_path, "api"))
    expected = closed_through_for(now, 900)
    assert expected != closed_through_for(now, 3600)
    try:
        done = await _closer(app).close_once()
        async with UnitOfWork(app.state.session_factory) as uow:
            closed, written = await egress_summary(uow).read_watermarks()
        async with UnitOfWork(app.state.session_factory) as uow:
            again = await egress_summary(uow).read_watermarks()
    finally:
        await app.state.engine.dispose()

    assert isinstance(done, ClosePass)
    assert done.closed_through == closed == expected  # the app's clock, window and database
    assert (closed, written) == again  # committed, not a value of this session only
    assert written <= closed


# --- sizes ------------------------------------------------------------------------------------


def _lines(name: str) -> int:
    return len((SRC / name).read_text().splitlines())


def test_app_and_wiring_stay_inside_their_recorded_sizes() -> None:
    assert _lines("app.py") <= APP_LINE_CEILING
    assert _lines("wiring.py") <= WIRING_LINE_CEILING


def test_the_new_module_stays_small() -> None:
    assert _lines("egress_wiring.py") < MODULE_LINE_CEILING

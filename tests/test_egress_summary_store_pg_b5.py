# ruff: noqa: F401, F811  (the fixtures imported from test_postgres are used by name)
"""B5 phase 2b on Postgres: the window lock, lock timeouts and the bucket lock order."""

import asyncio
import re
import time
import uuid
from collections.abc import AsyncIterator, Sequence
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import event, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from sandfort.config import Settings
from sandfort.db.engine import create_engine, create_session_factory
from sandfort.db.repositories.egress_reporters import egress_reporters
from sandfort.db.repositories.egress_summary import BucketAdd, BucketMark, egress_summary
from sandfort.db.repositories.egress_watermarks import EgressLockTimeout
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.db.urls import to_async_url
from test_db import make_org
from test_postgres import client, database_url, factory, postgres_url, upgrade_to_head

pytestmark = pytest.mark.docker

Factory = async_sessionmaker[AsyncSession]
HOUR = timedelta(hours=1)
T0 = datetime(2026, 12, 7, 10, 0, tzinfo=UTC)
W0, W1 = (T0, T0 + HOUR), (T0 + HOUR, T0 + 2 * HOUR)
WAIT_S = 30
SHORT_TIMEOUT_S = 0.5
SHARED_RUN_S = 10.0
EXCLUSIVE_GRANT_S = 5.0
SHARED_HOLD_S = 0.3
SHARED_HOLDERS = 4


async def seed_org(made: Factory) -> str:
    org = make_org(f"pg-b5-{uuid.uuid4().hex[:8]}")
    async with UnitOfWork(made) as uow:
        await uow.orgs.add(org)
        await uow.commit()
    return org.id


async def change(made: Factory, adds: list[BucketAdd], marks: Sequence[BucketMark] = ()) -> None:
    async with UnitOfWork(made) as uow:
        await egress_summary(uow).change_buckets(adds, marks)
        await uow.commit()


async def locked_by_another(made: Factory, org: str, sandbox: str) -> bool:
    """True when ``FOR UPDATE NOWAIT`` on the bucket of ``sandbox`` in W0 fails."""
    statement = text(
        "SELECT 1 FROM egress_summary_buckets WHERE org_id = :o AND sandbox_id = :s "
        "FOR UPDATE NOWAIT"
    )
    async with made() as session:
        try:
            await session.execute(statement, {"o": org, "s": sandbox})
        except DBAPIError:
            return True
        finally:
            await session.rollback()
    return False


async def lock_waiters(url: str) -> int:
    engine = create_async_engine(url, poolclass=NullPool)
    query = text(
        "SELECT count(*) FROM pg_stat_activity "
        "WHERE wait_event_type = 'Lock' AND datname = current_database()"
    )
    try:
        async with engine.connect() as connection:
            return int((await connection.execute(query)).scalar_one())
    finally:
        await engine.dispose()


async def wait_for_waiter(url: str) -> None:
    deadline = time.monotonic() + WAIT_S
    while await lock_waiters(url) < 1:
        if time.monotonic() > deadline:
            pytest.fail("nothing queued on a lock")
        await asyncio.sleep(0.05)


async def test_advance_waits_for_a_shared_holder_and_returns_after_it_ended(
    factory: Factory, database_url: str
) -> None:
    async with UnitOfWork(factory) as reader:
        await egress_summary(reader).read_watermarks_shared()

        async def closer() -> bool:
            async with UnitOfWork(factory) as uow:
                moved = await egress_summary(uow).advance_watermarks(W0[1], WAIT_S)
                await uow.commit()
                return moved

        task = asyncio.ensure_future(closer())
        await wait_for_waiter(database_url)
        assert not task.done()
        await reader.commit()
    assert await asyncio.wait_for(task, timeout=WAIT_S) is True


async def test_advance_returns_false_after_its_lock_timeout_and_the_caller_can_commit(
    factory: Factory,
) -> None:
    org = make_org(f"pg-after-{uuid.uuid4().hex[:8]}")
    async with UnitOfWork(factory) as reader:
        before = await egress_summary(reader).read_watermarks_shared()
        async with UnitOfWork(factory) as uow:
            assert await egress_summary(uow).advance_watermarks(W1[1], SHORT_TIMEOUT_S) is False
            await uow.orgs.add(org)  # fails on an aborted transaction that was not rolled back
            await uow.commit()
    async with UnitOfWork(factory) as uow:
        assert await egress_summary(uow).read_watermarks_shared() == before
        assert await uow.orgs.get(org.id) is not None


async def test_two_shared_holders_hold_the_window_lock_at_once(factory: Factory) -> None:
    async with UnitOfWork(factory) as first:
        await egress_summary(first).read_watermarks_shared()
        async with UnitOfWork(factory) as second:
            repo = egress_summary(second)
            await repo.set_lock_timeout(SHORT_TIMEOUT_S)  # an exclusive lock would time out here
            await repo.read_watermarks_shared()
            granted = await second.session.execute(text(
                "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND mode = 'ShareLock'"
                " AND granted AND database = (SELECT oid FROM pg_database"
                " WHERE datname = current_database())"
            ))
            assert granted.scalar_one() == 2


async def test_the_lock_timeout_ends_with_its_transaction(database_url: str) -> None:
    engine = create_async_engine(to_async_url(database_url), pool_size=1, max_overflow=0)
    made = create_session_factory(engine)
    show = text("SHOW lock_timeout")
    try:
        async with made() as session:  # the one pooled connection, before and after
            default = (await session.execute(show)).scalar_one()
        async with UnitOfWork(made) as uow:
            await egress_summary(uow).set_lock_timeout(SHORT_TIMEOUT_S)
            assert (await uow.session.execute(show)).scalar_one() == "500ms" != default
            await uow.commit()
        async with made() as session:
            assert (await session.execute(show)).scalar_one() == default
    finally:
        await engine.dispose()


async def test_a_shared_read_raises_the_named_error_after_its_lock_timeout(
    factory: Factory,
) -> None:
    async with UnitOfWork(factory) as closer:
        assert await egress_summary(closer).advance_watermarks(W0[1], WAIT_S)
        async with UnitOfWork(factory) as uow:
            repo = egress_summary(uow)
            await repo.set_lock_timeout(SHORT_TIMEOUT_S)
            started = time.monotonic()
            with pytest.raises(EgressLockTimeout):
                await repo.read_watermarks_shared()
            assert time.monotonic() - started < WAIT_S


async def test_a_stream_of_shared_holders_cannot_starve_the_closer(factory: Factory) -> None:
    stop_at = time.monotonic() + SHARED_RUN_S

    async def shared_loop(delay: float) -> int:
        await asyncio.sleep(delay)
        rounds = 0
        while time.monotonic() < stop_at:
            async with UnitOfWork(factory) as uow:
                await egress_summary(uow).read_watermarks_shared()
                await asyncio.sleep(SHARED_HOLD_S)
                await uow.commit()
            rounds += 1
        return rounds

    loops = [
        asyncio.ensure_future(shared_loop(n * SHARED_HOLD_S / SHARED_HOLDERS))
        for n in range(SHARED_HOLDERS)
    ]
    await asyncio.sleep(1)
    started = time.monotonic()
    async with UnitOfWork(factory) as uow:
        assert await egress_summary(uow).advance_watermarks(W1[1], WAIT_S)
        granted = time.monotonic() - started
        await uow.commit()
    rounds = await asyncio.gather(*loops)

    assert granted < EXCLUSIVE_GRANT_S
    assert min(rounds) > 1


async def test_two_writers_with_reversed_input_never_deadlock(factory: Factory) -> None:
    org = await seed_org(factory)
    sandboxes = [f"sbx_rev_{n:03d}" for n in range(60)]
    await change(factory, [BucketAdd(s, org, *W0, allowed=1) for s in sandboxes[::2]])

    async def writer(order: list[str], marks: bool) -> None:
        for _ in range(5):
            adds = [BucketAdd(s, org, *W0, allowed=1, instance_id="i1") for s in order]
            mark = [BucketMark(s, T0 - HOUR, T0) for s in order[:10]] if marks else []
            await change(factory, adds, mark)

    await asyncio.wait_for(
        asyncio.gather(
            writer(sandboxes, False), writer(sandboxes[::-1], True),
            writer(sandboxes[::-1], False), writer(sandboxes, True),
        ),
        timeout=WAIT_S * 2,
    )
    async with UnitOfWork(factory) as uow:
        rows = await egress_summary(uow).lock_buckets(org, W0, 100)
    assert {row.allowed for row in rows if row.sandbox_id in sandboxes[1::2]} == {20}


async def test_adds_and_marks_lock_in_key_order_together(
    factory: Factory, database_url: str
) -> None:
    org = await seed_org(factory)
    await change(factory, [BucketAdd(s, org, *W0, allowed=1) for s in ("sbx_ord_a", "sbx_ord_b")])
    async with UnitOfWork(factory) as closer:
        held = await egress_summary(closer).lock_buckets(org, W0, 1)
        assert [row.sandbox_id for row in held] == ["sbx_ord_a"]

        writer = asyncio.ensure_future(
            change(factory, [BucketAdd("sbx_ord_b", org, *W0, allowed=1)],
                   [BucketMark("sbx_ord_a", T0 - HOUR, T0 - HOUR)])
        )
        await wait_for_waiter(database_url)
        assert not await locked_by_another(factory, org, "sbx_ord_b")
        await closer.commit()
    await asyncio.wait_for(writer, timeout=WAIT_S)


async def test_a_writer_marking_a_bucket_the_closer_holds_waits_without_deadlock(
    factory: Factory, database_url: str
) -> None:
    org = await seed_org(factory)
    await change(factory, [BucketAdd("sbx_old", org, *W0, allowed=1)])
    async with UnitOfWork(factory) as closer:
        repo = egress_summary(closer)
        held = await repo.lock_buckets(org, W0, 50)
        writer = asyncio.ensure_future(
            change(factory, [BucketAdd("sbx_old", org, *W1, lost=1)],
                   [BucketMark("sbx_old", T0, T0)])
        )
        await wait_for_waiter(database_url)
        assert not writer.done()
        await repo.delete_buckets([row.key for row in held])
        await closer.commit()
    await asyncio.wait_for(writer, timeout=WAIT_S)
    async with UnitOfWork(factory) as uow:
        assert await egress_summary(uow).lock_buckets(org, W0, 10) == []
        later = await egress_summary(uow).lock_buckets(org, W1, 10)
    assert [(row.lost, row.lossy) for row in later] == [(1, True)]


async def test_both_lock_statements_order_by_the_full_key_in_the_database(
    factory: Factory,
) -> None:
    org = await seed_org(factory)
    await change(factory, [BucketAdd("sbx_shape", org, *W0, allowed=1)])
    seen: list[str] = []

    def capture(_conn: object, _cursor: object, statement: str, *_rest: object) -> None:
        if "FOR UPDATE" in statement and "egress_summary_buckets" in statement:
            seen.append(statement)

    engine = factory.kw["bind"].sync_engine
    event.listen(engine, "before_cursor_execute", capture)
    try:
        await change(factory, [BucketAdd("sbx_shape", org, *W0, allowed=1)],
                     [BucketMark("sbx_shape", T0 - HOUR, T0 - HOUR)])
        async with UnitOfWork(factory) as uow:
            await egress_summary(uow).lock_buckets(org, W0, 10)
    finally:
        event.remove(engine, "before_cursor_execute", capture)

    order = "ORDER BY egress_summary_buckets.sandbox_id, egress_summary_buckets.window_start, "
    order += "egress_summary_buckets.window_end"
    tails = {
        " ".join(re.sub(r"\s+LIMIT\s+\$\d+(::\w+)?", "", s[s.index("ORDER BY"):]).split())
        for s in seen
        if "ORDER BY" in s
    }
    assert len(seen) == 2
    assert tails == {order + " FOR UPDATE"}


async def test_overlapping_creates_of_one_instance_run_in_turn_and_make_one_row(
    factory: Factory, database_url: str
) -> None:
    instance = f"pg-inst-{uuid.uuid4().hex[:8]}"
    async with UnitOfWork(factory) as holder:
        assert (await egress_reporters(holder).lock_or_create(instance, T0))[1] is True

        async def second() -> bool:
            async with UnitOfWork(factory) as uow:
                made = (await egress_reporters(uow).lock_or_create(instance, T0 + HOUR))[1]
                await uow.commit()
                return made

        task = asyncio.ensure_future(second())
        await wait_for_waiter(database_url)
        assert not task.done()
        await holder.commit()
    assert await asyncio.wait_for(task, timeout=WAIT_S) is False
    async with UnitOfWork(factory) as uow:
        assert list(await egress_reporters(uow).get_many([instance])) == [instance]


@pytest.mark.parametrize("committed", [True, False], ids=["existing-row", "new-row"])
async def test_a_wait_for_a_held_reporter_row_ends_with_the_named_error(
    factory: Factory, committed: bool
) -> None:
    instance = f"pg-wait-{uuid.uuid4().hex[:8]}"
    if committed:
        async with UnitOfWork(factory) as uow:
            await egress_reporters(uow).lock_or_create(instance, T0)
            await uow.commit()
    async with UnitOfWork(factory) as holder:
        await egress_reporters(holder).lock_or_create(instance, T0)
        async with UnitOfWork(factory) as uow:
            await egress_summary(uow).set_lock_timeout(SHORT_TIMEOUT_S)
            started = time.monotonic()
            with pytest.raises(EgressLockTimeout):
                await egress_reporters(uow).lock_or_create(instance, T0)
            assert time.monotonic() - started < WAIT_S


@pytest.fixture
async def icu_factory(postgres_url: str) -> AsyncIterator[Factory]:
    name = f"b5icu_{uuid.uuid4().hex[:8]}"
    admin = create_async_engine(postgres_url, poolclass=NullPool, isolation_level="AUTOCOMMIT")
    try:
        async with admin.connect() as connection:
            await connection.execute(text(
                f"CREATE DATABASE {name} TEMPLATE template0 LOCALE_PROVIDER icu ICU_LOCALE 'und'"
            ))
    except DBAPIError as exc:
        await admin.dispose()
        pytest.skip(f"no ICU collation in this server: {exc}")
    url = postgres_url.rsplit("/", 1)[0] + f"/{name}"
    migrate = create_async_engine(url, poolclass=NullPool)
    async with migrate.connect() as connection:
        await connection.run_sync(upgrade_to_head)
        await connection.commit()
    await migrate.dispose()
    engine = create_engine(Settings(database_url=url))
    try:
        yield create_session_factory(engine)
    finally:
        await engine.dispose()
        async with admin.connect() as connection:
            await connection.execute(text(f"DROP DATABASE {name} WITH (FORCE)"))
        await admin.dispose()


async def test_the_closer_and_a_writer_lock_in_the_same_order_under_icu(
    icu_factory: Factory, postgres_url: str
) -> None:
    made = icu_factory
    org = await seed_org(made)
    ids = ["sbx_B", "sbx_a"]  # Python sorts "sbx_B" first, ICU sorts "sbx_a" first
    async with made() as session:
        ordered = await session.execute(
            text("SELECT unnest(CAST(:ids AS text[])) AS id ORDER BY id"), {"ids": ids}
        )
        assert [row[0] for row in ordered] == ["sbx_a", "sbx_B"] != sorted(ids)
    await change(made, [BucketAdd(s, org, *W0, allowed=1) for s in ids])
    async with UnitOfWork(made) as closer:
        held = await egress_summary(closer).lock_buckets(org, W0, 1)
        assert [row.sandbox_id for row in held] == ["sbx_a"]
        writer = asyncio.ensure_future(
            change(made, [BucketAdd(s, org, *W0, allowed=1) for s in sorted(ids)])
        )
        url = postgres_url.rsplit("/", 1)[0] + "/" + made.kw["bind"].url.database
        await wait_for_waiter(url)
        assert not await locked_by_another(made, org, "sbx_B")
        await closer.commit()
    await asyncio.wait_for(writer, timeout=WAIT_S)

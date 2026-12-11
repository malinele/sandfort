# ruff: noqa: F401, F811  (the fixtures imported from test_db and test_postgres are used by name)
"""B251: a stored loss interval list that does not parse is read as one covering interval.

The covering read marks every window of that reporter incomplete (a loss is never hidden) and
nothing raises: the closer pass closes the other buckets and the affected windows as
``complete: false``, and a report applied to the row or ``clear_losses`` never shrinks what the
unreadable list could have meant. The error log names the reporter, never the stored value.
"""

import logging
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from sandfort.db.models.egress_summary import EgressReporterRow
from sandfort.db.repositories.egress_reporters import Reporter, egress_reporters
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain import loss_intervals as li
from test_db import factory
from test_egress_summary_worker_b5 import (
    HOUR,
    LOGGER,
    T0,
    W0,
    W1,
    add,
    at,
    bucket_count,
    closer,
    live,
    orgs,
    reporter,
    rows,
    seed,
)
from test_postgres import client, database_url, postgres_url
from test_postgres import factory as pg

Factory = async_sessionmaker[AsyncSession]
MINUTE = timedelta(minutes=1)
LONG_AGO = T0 - 24 * HOUR
RAW = "RAW-STORED-VALUE-MUST-NOT-BE-LOGGED"


def _pair(since: datetime, until: datetime) -> list[str]:
    return [since.isoformat(), until.isoformat()]


NINE = [_pair(T0 + n * HOUR, T0 + n * HOUR + MINUTE) for n in range(li.MAX_LOSS_INTERVALS + 1)]
MALFORMED: dict[str, Any] = {
    "not a list": RAW,
    "object": {"a": RAW},
    "wrong shape": [[RAW]],
    "triple": [[RAW, RAW, RAW]],
    "non number": [[1, 2]],
    "bad text": [[T0.isoformat(), RAW]],
    "more than eight": NINE,
    "inverted": [_pair(T0 + MINUTE, T0)],
}
CASES = list(MALFORMED.values())
IDS = list(MALFORMED)


async def _corrupt(made: Factory, instance: str, value: Any) -> None:
    async with made() as session:
        await session.execute(
            update(EgressReporterRow)
            .where(EgressReporterRow.instance_id == instance)
            .values(loss_intervals=value)
        )
        await session.commit()


async def _stored(made: Factory, instance: str) -> Any:
    async with made() as session:
        row = await session.get(EgressReporterRow, instance)
        assert row is not None
        return row.loss_intervals


async def _get(made: Factory, instance: str) -> Reporter:
    async with UnitOfWork(made) as uow:
        return (await egress_reporters(uow).get_many([instance]))[instance]


async def _corrupt_reporter(made: Factory, instance: str, value: Any, now: datetime) -> None:
    await reporter(made, instance, first_seen=T0 - HOUR, acked_until=now)
    await _corrupt(made, instance, value)


# --- the domain read ---------------------------------------------------------------------


@pytest.mark.parametrize("value", CASES, ids=IDS)
def test_from_json_refuses_the_value_and_read_stored_gives_the_covering_interval(
    value: Any,
) -> None:
    with pytest.raises(ValueError):
        li.from_json(value)

    intervals, reason = li.read_stored(value)

    assert intervals == li.UNREADABLE and reason
    assert RAW not in reason and T0.isoformat() not in reason


def test_a_readable_value_is_read_as_before_and_the_covering_interval_covers_every_window() -> None:
    value = li.to_json([li.LossInterval(T0, T0 + MINUTE)])
    assert li.read_stored(value) == ((li.LossInterval(T0, T0 + MINUTE),), None)
    assert li.read_stored(None) == ((), None) and li.read_stored([]) == ((), None)
    far = datetime(2100, 1, 1, tzinfo=UTC)
    assert li.touching(li.UNREADABLE, T0, T0 + HOUR) and li.touching(li.UNREADABLE, far, far)
    assert li.without_written(li.UNREADABLE, far + HOUR * 24 * 365) == li.UNREADABLE


# --- the repository ----------------------------------------------------------------------


@pytest.mark.parametrize("value", CASES, ids=IDS)
async def test_a_malformed_list_is_read_as_the_covering_interval_by_every_read(
    factory: Factory, value: Any
) -> None:
    await _corrupt_reporter(factory, "bad", value, T0 + 5 * HOUR)

    assert (await _get(factory, "bad")).loss_intervals == li.UNREADABLE
    assert (await _get(factory, "bad")).loss_unreadable
    async with UnitOfWork(factory) as uow:
        repo = egress_reporters(uow)
        locked = await repo.lock_existing("bad")
        assert locked is not None and locked.loss_intervals == li.UNREADABLE
        again, created = await repo.lock_or_create("bad", T0)
        assert created is False and again.loss_intervals == li.UNREADABLE


async def test_a_readable_reporter_has_no_unreadable_reason(factory: Factory) -> None:
    await reporter(factory, "fine", first_seen=T0 - HOUR, acked_until=T0 + HOUR)
    assert (await _get(factory, "fine")).loss_unreadable is None


@pytest.mark.parametrize("value", CASES, ids=IDS)
async def test_a_report_applied_to_a_malformed_row_succeeds_and_keeps_the_coverage(
    factory: Factory, value: Any
) -> None:
    await _corrupt_reporter(factory, "bad", value, T0 + 5 * HOUR)
    async with UnitOfWork(factory) as uow:
        repo = egress_reporters(uow)
        assert await repo.lock_existing("bad") is not None
        assert await repo.store_loss("bad", T0 + 3 * HOUR, T0 + 3 * HOUR, 2, 1, LONG_AGO) is True
        await uow.commit()

    after = await _get(factory, "bad")

    assert after.loss_intervals == li.UNREADABLE  # never less than the list could have meant
    assert (after.loss_unattributed, after.loss_events) == (2, 1)  # the counts are still added


async def test_clear_losses_skips_a_malformed_row_and_still_clears_the_others(
    factory: Factory,
) -> None:
    await _corrupt_reporter(factory, "bad", "not a list", T0 + 5 * HOUR)
    await reporter(factory, "ok", first_seen=T0 - HOUR, acked_until=T0 + 5 * HOUR, loss=W0)
    async with UnitOfWork(factory) as uow:
        assert await egress_reporters(uow).clear_losses(T0 + 100 * HOUR) == 1
        await uow.commit()

    assert (await _get(factory, "ok")).loss_intervals == ()
    assert (await _get(factory, "bad")).loss_intervals == li.UNREADABLE
    assert await _stored(factory, "bad") == "not a list"


# --- the closer --------------------------------------------------------------------------


@pytest.mark.parametrize("value", CASES, ids=IDS)
async def test_the_pass_closes_other_buckets_and_marks_the_malformed_reporters_windows(
    factory: Factory, value: Any, caplog: pytest.LogCaptureFixture
) -> None:
    (org,) = await orgs(factory, "b251")
    clock = at(W1)
    await live(factory, clock.now())
    await _corrupt_reporter(factory, "bad", value, clock.now())
    await seed(factory, [
        add(org, "sbx_bad0", W0, allowed=1, instance_id="bad"),
        add(org, "sbx_bad1", W1, allowed=1, instance_id="bad"),
        add(org, "sbx_ok0", W0, allowed=1),
        add(org, "sbx_ok1", W1, allowed=1),
    ])

    with caplog.at_level(logging.INFO, logger=LOGGER):
        result = await closer(factory, clock).close_once()

    assert result.failed == () and result.rows == 4
    got = {row.target_id: row.details for row in await rows(factory, org)}
    assert {k: v["complete"] for k, v in got.items()} == {
        "sbx_bad0": False, "sbx_bad1": False, "sbx_ok0": True, "sbx_ok1": True}
    assert all(v["carried_from"] is None for v in got.values())
    assert await bucket_count(factory, org, W0) == await bucket_count(factory, org, W1) == 0
    errors = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 1 and "bad" in errors[0].getMessage()
    assert RAW not in caplog.text and "RAW-STORED" not in caplog.text


async def test_the_error_is_logged_once_per_pass_and_reporter_across_windows_and_orgs(
    factory: Factory, caplog: pytest.LogCaptureFixture
) -> None:
    first, second = await orgs(factory, "b251-a", "b251-b")
    clock = at(W1)
    await _corrupt_reporter(factory, "bad", "not a list", clock.now())
    await _corrupt_reporter(factory, "worse", {"a": 1}, clock.now())
    await seed(factory, [
        add(org, f"sbx_{org[-3:]}_{n}", window, allowed=1, instance_id=instance)
        for org in (first, second)
        for n, window in enumerate((W0, W1))
        for instance in ("bad", "worse")
    ])

    with caplog.at_level(logging.INFO, logger=LOGGER):
        await closer(factory, clock).close_once()
        errors = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
        await closer(factory, clock).close_once()  # nothing left to close: no second line
        assert len([r for r in caplog.records if r.levelno == logging.ERROR]) == len(errors)

    assert len(errors) == 2
    assert sum("bad" in m and "worse" not in m for m in errors) == 1
    assert sum("worse" in m for m in errors) == 1


async def test_the_next_pass_logs_the_error_again_while_the_row_stays_malformed(
    factory: Factory, caplog: pytest.LogCaptureFixture
) -> None:
    (org,) = await orgs(factory, "b251-again")
    clock = at(W0)
    await _corrupt_reporter(factory, "bad", "not a list", clock.now())

    for sandbox in ("sbx_one", "sbx_two"):
        await seed(factory, [add(org, sandbox, W0, allowed=1, instance_id="bad")])
        await closer(factory, clock).close_once()

    assert len([r for r in caplog.records if r.levelno == logging.ERROR]) == 2
    assert all(row.details["complete"] is False for row in await rows(factory, org))


# --- SQLite: text in the column that is not JSON at all ------------------------------------

NOT_JSON = ["garbage[", "", "[1,", "{'a': 1}"]


async def _write_text(made: Factory, instance: str, value: str) -> None:
    async with made() as session:
        await session.execute(
            text("UPDATE egress_reporters SET loss_intervals = :v WHERE instance_id = :i"),
            {"v": value, "i": instance},
        )
        await session.commit()


async def _raw_text(made: Factory, instance: str) -> Any:
    async with made() as session:
        row = await session.execute(
            text("SELECT loss_intervals FROM egress_reporters WHERE instance_id = :i"),
            {"i": instance},
        )
        return row.scalar_one()


@pytest.mark.parametrize("value", NOT_JSON)
async def test_text_that_is_not_json_is_read_as_the_covering_interval(
    factory: Factory, value: str
) -> None:
    await reporter(factory, "bad", first_seen=T0 - HOUR, acked_until=T0 + 5 * HOUR)
    await _write_text(factory, "bad", value)

    got = await _get(factory, "bad")
    assert got.loss_intervals == li.UNREADABLE and got.loss_unreadable
    assert not value or value not in (got.loss_unreadable or "")
    async with UnitOfWork(factory) as uow:
        repo = egress_reporters(uow)
        locked = await repo.lock_existing("bad")
        assert locked is not None and locked.loss_intervals == li.UNREADABLE
        assert await repo.store_loss("bad", T0, T0, 3, 1, LONG_AGO) is True
        await uow.commit()
    assert await _raw_text(factory, "bad") == value  # not repaired and not overwritten
    assert (await _get(factory, "bad")).loss_events == 1


@pytest.mark.parametrize("value", NOT_JSON)
async def test_clear_losses_skips_text_that_is_not_json_and_clears_the_others(
    factory: Factory, value: str
) -> None:
    await reporter(factory, "bad", first_seen=T0 - HOUR, acked_until=T0 + 5 * HOUR)
    await _write_text(factory, "bad", value)
    await reporter(factory, "ok", first_seen=T0 - HOUR, acked_until=T0 + 5 * HOUR, loss=W0)
    async with UnitOfWork(factory) as uow:
        assert await egress_reporters(uow).clear_losses(T0 + 100 * HOUR) == 1
        await uow.commit()

    assert (await _get(factory, "ok")).loss_intervals == ()
    assert await _raw_text(factory, "bad") == value


@pytest.mark.parametrize("value", NOT_JSON)
async def test_the_pass_survives_text_that_is_not_json(
    factory: Factory, value: str, caplog: pytest.LogCaptureFixture
) -> None:
    (org,) = await orgs(factory, "b251-text")
    clock = at(W1)
    await live(factory, clock.now())
    await reporter(factory, "bad", first_seen=T0 - HOUR, acked_until=clock.now())
    await _write_text(factory, "bad", value)
    await seed(factory, [
        add(org, "sbx_bad0", W0, allowed=1, instance_id="bad"),
        add(org, "sbx_ok0", W0, allowed=1),
    ])

    with caplog.at_level(logging.INFO, logger=LOGGER):
        result = await closer(factory, clock).close_once()

    assert result.failed == () and result.rows == 2
    got = {row.target_id: row.details["complete"] for row in await rows(factory, org)}
    assert got == {"sbx_bad0": False, "sbx_ok0": True}
    errors = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 1 and "bad" in errors[0].getMessage()


# --- Postgres: json_array_length does not fail on a value that is not a list ---------------


@pytest.mark.docker
@pytest.mark.parametrize("value", ["not a list", {"a": 1}, 7], ids=["string", "object", "number"])
async def test_pg_clear_losses_survives_a_value_that_is_not_a_list(pg: Factory, value: Any) -> None:
    name = f"pg-bad-{type(value).__name__}"
    await reporter(pg, name, first_seen=T0 - HOUR, acked_until=T0 + 5 * HOUR)
    await _corrupt(pg, name, value)
    await reporter(pg, f"{name}-ok", first_seen=T0 - HOUR, acked_until=T0 + 5 * HOUR, loss=W0)

    async with UnitOfWork(pg) as uow:
        assert await egress_reporters(uow).clear_losses(T0 + 100 * HOUR) >= 1
        await uow.commit()

    assert (await _get(pg, f"{name}-ok")).loss_intervals == ()
    assert (await _get(pg, name)).loss_intervals == li.UNREADABLE
    assert await _stored(pg, name) == value

"""Egress reporter rows (B5 phase 2b), one per proxy process, reached through ``egress_reporters``.

* ``lock_or_create`` inserts the row with ``ON CONFLICT DO NOTHING`` and then locks it ``FOR
  UPDATE``, so two reports of one new instance make one row and run one after the other.
  ``lock_existing`` locks a row without creating one (the refused-body path).
* ``update`` never moves ``acked_until`` back and never clears ``ended_at``. It answers False
  when no row has that id, so a caller that locked with ``lock_existing`` sees a missing row.
* ``store_loss`` adds ``[since, until]`` to the row's list of loss intervals
  (``sandfort.domain.loss_intervals``): overlapping or touching intervals merge, and past
  ``MAX_LOSS_INTERVALS`` the two closest merge, so the covered time only grows (B210). A stored
  interval whose ``until`` is strictly before ``written_through`` touches no bucket that
  exists, so it is dropped first. It reads the list with ``SELECT ... FOR UPDATE``, merges in
  Python and writes it back under that lock. ``loss_unattributed`` and ``loss_events`` are
  lifetime totals of the row and saturate at 2**53 - 1.
* ``clear_losses`` drops every interval with ``until`` strictly before ``written_through``
  and keeps the others. It reads the non-empty lists without a lock first and then locks only
  the rows with such an interval, so a report of a reporter whose intervals are all current
  never waits on the closer; under the lock it reads the list again and recomputes. It and
  ``prune`` lock their rows in one order, ``instance_id``, through ``ORDER BY instance_id FOR
  UPDATE`` in the database, and then change them by id, so two closers running both never wait
  on each other crosswise.
* A stored list that does not parse (B251) never raises, text that is not JSON on SQLite
  included (the column is read as text and parsed in Python). It is read as ``UNREADABLE``, one
  interval that covers every window, and ``Reporter.loss_unreadable`` holds the reason (never
  the stored value), so the closer marks every window of that reporter incomplete and logs the
  reporter. The row is not repaired: ``store_loss`` leaves its list as it is and only adds the
  two counts, and ``clear_losses`` skips it (the covering interval ends at the end of time), so
  nothing written ever covers less than the unreadable list could have meant. The row goes
  with ``prune`` 7 days after its last report.
* ``successor_floor`` is one aggregate query narrowed by the index on (``ended_at``,
  ``last_seen_at``, ``acked_until``), with one table read per row the index lets through for
  the ``instance_id`` filter. No method loads the unended reporters, and ``prune`` deletes by
  age only, never by count.

A lock wait that ends at the transaction's lock timeout raises ``EgressLockTimeout``.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import partial
from typing import Any

from sqlalchemy import ColumnElement, Text, case, cast, delete, func, literal, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from sandfort.db.models.egress_summary import EgressReporterRow
from sandfort.db.repositories.egress_summary import MAX_STORED_COUNT, saturating_add
from sandfort.db.repositories.egress_watermarks import (
    dialect_insert,
    is_postgres,
    translate_lock_timeout,
)
from sandfort.db.repositories.ports import UnitOfWorkPort
from sandfort.db.support import as_utc, opt_utc, rowcount
from sandfort.domain.loss_intervals import (
    Intervals,
    read_stored_text,
    to_json,
    with_loss,
    without_written,
)
from sandfort.errors import InternalError

__all__ = ["MAX_STORED_COUNT", "Reporter", "SqlEgressReporterRepository", "egress_reporters"]

_ROW = EgressReporterRow
# The list is read as text and parsed in Python: SQLite keeps any text in a JSON column, and
# the JSON result processor would raise on it before ``read_stored`` could see it (B251).
_LOSS_TEXT = cast(_ROW.loss_intervals, Text).label("loss_text")
_COLUMNS = (
    _ROW.instance_id,
    _ROW.last_seq,
    _ROW.last_digest,
    _ROW.acked_until,
    _ROW.first_seen_at,
    _ROW.last_seen_at,
    _ROW.ended_at,
    _ROW.loss_unattributed,
    _ROW.loss_events,
    _LOSS_TEXT,
)


@dataclass(frozen=True, slots=True)
class Reporter:
    instance_id: str
    last_seq: int
    last_digest: str | None
    acked_until: datetime
    first_seen_at: datetime
    last_seen_at: datetime
    ended_at: datetime | None
    loss_intervals: Intervals
    loss_unattributed: int
    loss_events: int
    loss_unreadable: str | None = None  # why the stored list was read as UNREADABLE


def _reporter(row: Any) -> Reporter:
    intervals, unreadable = read_stored_text(row.loss_text)
    return Reporter(
        instance_id=row.instance_id,
        last_seq=row.last_seq,
        last_digest=row.last_digest,
        acked_until=as_utc(row.acked_until),
        first_seen_at=as_utc(row.first_seen_at),
        last_seen_at=as_utc(row.last_seen_at),
        ended_at=opt_utc(row.ended_at),
        loss_intervals=intervals,
        loss_unattributed=row.loss_unattributed,
        loss_events=row.loss_events,
        loss_unreadable=unreadable,
    )


def _has_stale(intervals: Intervals, written_through: datetime) -> bool:
    return without_written(intervals, written_through) != intervals


def _saturated(column: Any, added: int) -> ColumnElement[int]:
    """``column + added`` clamped at ``MAX_STORED_COUNT`` in SQL, never past the integer type."""
    amount = saturating_add(0, added)
    return case(
        (column > MAX_STORED_COUNT - amount, literal(MAX_STORED_COUNT)),
        else_=column + amount,
    )


def _moment(value: datetime) -> ColumnElement[datetime]:
    return literal(as_utc(value), _ROW.ended_at.type)


class SqlEgressReporterRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def lock_or_create(
        self, instance_id: str, now: datetime, *, first_seen_at: datetime | None = None
    ) -> tuple[Reporter, bool]:
        """Lock the reporter row ``FOR UPDATE``, creating it first; True when it was created.

        A new row is seeded at ``now``, and its ``first_seen_at`` at ``first_seen_at`` when given.
        An existing row is never changed here.
        """
        at = as_utc(now)
        values = {
            "instance_id": instance_id,
            "last_seq": 0,
            "acked_until": at,
            "first_seen_at": at if first_seen_at is None else as_utc(first_seen_at),
            "last_seen_at": at,
            "loss_unattributed": 0,
            "loss_events": 0,
        }
        insert = (
            dialect_insert(self._session, _ROW)
            .values(values)
            .on_conflict_do_nothing()
            .returning(_ROW.instance_id)
        )
        inserted = await translate_lock_timeout(partial(self._session.execute, insert))
        created = inserted.scalar_one_or_none() is not None
        row = await self.lock_existing(instance_id)
        if row is None:  # pragma: no cover - the row was inserted or already existed
            raise InternalError("egress reporter row vanished")
        return row, created

    async def lock_existing(self, instance_id: str) -> Reporter | None:
        """Lock an existing reporter row ``FOR UPDATE``; None (and no row made) when unknown."""
        stmt = select(*_COLUMNS).where(_ROW.instance_id == instance_id).with_for_update()
        result = await translate_lock_timeout(partial(self._session.execute, stmt))
        row = result.one_or_none()
        return None if row is None else _reporter(row)

    async def update(
        self,
        instance_id: str,
        *,
        last_seen_at: datetime,
        last_seq: int | None = None,
        last_digest: str | None = None,
        acked_until: datetime | None = None,
        ended_at: datetime | None = None,
    ) -> bool:
        """Write the given columns; ``None`` keeps a column. ``acked_until`` never moves back.

        False when no row has ``instance_id``.
        """
        values: dict[str, Any] = {"last_seen_at": as_utc(last_seen_at)}
        if last_seq is not None:
            values["last_seq"] = last_seq
        if last_digest is not None:
            values["last_digest"] = last_digest
        if acked_until is not None:
            given = literal(as_utc(acked_until), _ROW.acked_until.type)
            values["acked_until"] = case(
                (_ROW.acked_until > given, _ROW.acked_until), else_=given
            )
        if ended_at is not None:
            values["ended_at"] = func.coalesce(_ROW.ended_at, _moment(ended_at))
        result = await self._session.execute(
            update(_ROW)
            .where(_ROW.instance_id == instance_id)
            .values(values)
            .execution_options(synchronize_session=False)
        )
        return rowcount(result) > 0

    async def get_many(self, instance_ids: Iterable[str]) -> dict[str, Reporter]:
        wanted = sorted(set(instance_ids))
        if not wanted:
            return {}
        rows = await self._session.execute(select(*_COLUMNS).where(_ROW.instance_id.in_(wanted)))
        return {row.instance_id: _reporter(row) for row in rows.all()}

    async def successor_floor(
        self, instance_id: str, first_seen_at: datetime, lookback_s: int
    ) -> datetime | None:
        """Smallest ``acked_until`` of another live reporter seen within the lookback and
        behind ``first_seen_at``; None when there is none (rule e of the closer)."""
        first = as_utc(first_seen_at)
        stmt = select(func.min(_ROW.acked_until)).where(
            _ROW.ended_at.is_(None),
            _ROW.last_seen_at >= first - timedelta(seconds=lookback_s),
            _ROW.acked_until < first,
            _ROW.instance_id != instance_id,
        )
        return opt_utc((await self._session.execute(stmt)).scalar_one_or_none())

    async def store_loss(
        self,
        instance_id: str,
        since: datetime,
        until: datetime,
        unattributed: int,
        events: int,
        written_through: datetime,
    ) -> bool:
        """Add ``[since, until]`` to the locked row's loss intervals (behind ``written_through``
        dropped first, merged, bounded); False when no row has ``instance_id``."""
        locked = await self._lock_losses(_ROW.instance_id == instance_id)
        if not locked:
            return False
        stored, unreadable = read_stored_text(locked[0][1])
        values: dict[str, Any] = {
            "loss_unattributed": _saturated(_ROW.loss_unattributed, unattributed),
            "loss_events": _saturated(_ROW.loss_events, events),
        }
        if unreadable is None:  # an unreadable list stays as it is: it already covers everything
            intervals = with_loss(stored, since, until, as_utc(written_through))
            values["loss_intervals"] = to_json(intervals)
        result = await self._session.execute(
            update(_ROW)
            .where(_ROW.instance_id == instance_id)
            .values(values)
            .execution_options(synchronize_session=False)
        )
        return rowcount(result) > 0

    async def clear_losses(self, written_through: datetime) -> int:
        """Drop every loss interval with ``until`` strictly before ``written_through``; the
        number of rows that lost at least one interval."""
        written = as_utc(written_through)
        pending = select(_ROW.instance_id, _LOSS_TEXT).where(self._not_an_empty_list())
        stale = [
            instance_id
            for instance_id, raw in (await self._session.execute(pending)).all()
            if _has_stale(read_stored_text(raw)[0], written)
        ]
        if not stale:
            return 0
        changed = 0
        for instance_id, raw in await self._lock_losses(_ROW.instance_id.in_(stale)):
            stored, unreadable = read_stored_text(raw)
            if unreadable is not None:
                continue
            kept = without_written(stored, written)
            if kept == stored:
                continue
            await self._session.execute(
                update(_ROW)
                .where(_ROW.instance_id == instance_id)
                .values(loss_intervals=to_json(kept))
                .execution_options(synchronize_session=False)
            )
            changed += 1
        return changed

    def _not_an_empty_list(self) -> ColumnElement[bool]:
        """True for a stored value that may hold an interval. A value that is not a list counts
        as such (it is read as UNREADABLE later), and ``json_array_length`` is asked only of a
        list: Postgres raises on any other JSON value."""
        column = _ROW.loss_intervals
        if is_postgres(self._session):
            length = case(
                (func.json_typeof(column) == "array", func.json_array_length(column)), else_=1
            )
        else:  # SQLite: text that is not JSON makes json_type raise, so it counts as a value
            length = case(
                (func.json_valid(column) == 0, 1),
                (func.json_type(column) == "array", func.json_array_length(column)),
                else_=1,
            )
        return length > 0

    async def prune(self, before: datetime) -> int:
        """Delete the reporters last seen strictly before ``before``; never by count."""
        ids = await self._lock_ids_in_order(_ROW.last_seen_at < as_utc(before))
        if not ids:
            return 0
        result = await self._session.execute(
            delete(_ROW)
            .where(_ROW.instance_id.in_(ids))
            .execution_options(synchronize_session=False)
        )
        return rowcount(result)

    async def _lock_ids_in_order(self, *where: ColumnElement[bool]) -> list[str]:
        """Lock the matching rows ``ORDER BY instance_id FOR UPDATE`` in the database."""
        stmt = select(_ROW.instance_id).where(*where).order_by(_ROW.instance_id).with_for_update()
        result = await translate_lock_timeout(partial(self._session.execute, stmt))
        return list(result.scalars().all())

    async def _lock_losses(self, *where: ColumnElement[bool]) -> list[tuple[str, Any]]:
        """Lock the matching rows in ``instance_id`` order; their ids and stored intervals."""
        stmt = (
            select(_ROW.instance_id, _LOSS_TEXT)
            .where(*where)
            .order_by(_ROW.instance_id)
            .with_for_update()
        )
        result = await translate_lock_timeout(partial(self._session.execute, stmt))
        return [(row[0], row[1]) for row in result.all()]

    async def count(self) -> int:
        return int((await self._session.execute(select(func.count(_ROW.instance_id)))).scalar_one())


def egress_reporters(uow: UnitOfWorkPort | object) -> SqlEgressReporterRepository:
    """The egress reporter repository of the concrete unit of work (the frozen port lacks it)."""
    repository = getattr(uow, "egress_reporters", None)
    if not isinstance(repository, SqlEgressReporterRepository):
        raise InternalError("unit of work has no egress reporter repository")
    return repository

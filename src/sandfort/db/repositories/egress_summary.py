"""Open egress summary buckets (B5 phase 2b), reached through ``egress_summary(uow)``.

The repository holds no window math: callers pass ``window_start`` and ``window_end``, and the
closer uses the stored ``window_end``.

* ``change_buckets(adds, marks)`` is the report path's one write. It inserts the missing add
  targets (``INSERT ... ON CONFLICT DO NOTHING``, in one order every writer shares), then locks
  the add targets and every existing bucket a mark names in one ``SELECT ... ORDER BY`` the full
  primary key ``FOR UPDATE``, then adds. A mark ``(sandbox_id, origin, origin_window_start)``
  names every existing bucket of that sandbox whose ``window_end`` is after ``origin``. It sets
  ``lossy`` and lowers ``carried_from`` to ``origin_window_start``, never raising it.
* ``lock_buckets`` is the closer's lock, through the same statement shape, so a database whose
  collation orders ids unlike Python takes both locks in one order (no sort in Python).
* Every count saturates at ``MAX_STORED_COUNT`` (2**53 - 1): the TypeScript SDK's canonical JSON
  refuses a larger number in an audit row. A ninth instance id sets ``lossy`` instead of growing
  the list of ``MAX_INSTANCES`` (8).
"""

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from functools import partial
from typing import Any

from sqlalchemy import ColumnElement, and_, delete, or_, select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from sandfort.db.models.egress_summary import EgressSummaryBucketRow
from sandfort.db.repositories.egress_watermarks import (
    WindowQueries,
    dialect_insert,
    translate_lock_timeout,
)
from sandfort.db.repositories.ports import UnitOfWorkPort
from sandfort.db.support import as_utc, opt_utc, rowcount
from sandfort.domain.egress_summary import MAX_STORED_COUNT as MAX_STORED_COUNT
from sandfort.errors import InternalError

MAX_INSTANCES = 8
_ROW = EgressSummaryBucketRow
_KEY = (_ROW.sandbox_id, _ROW.window_start, _ROW.window_end)
_COUNTS = ("allowed", "dropped", "unknown", "carried", "lost")

Window = tuple[datetime, datetime]


def saturating_add(stored: int, added: int) -> int:
    """``stored + added`` clamped to 0 .. ``MAX_STORED_COUNT``."""
    return min(MAX_STORED_COUNT, max(0, stored) + min(MAX_STORED_COUNT, max(0, added)))


def _earlier(first: datetime | None, second: datetime | None) -> datetime | None:
    if first is None or second is None:
        return first if second is None else as_utc(second)
    return min(as_utc(first), as_utc(second))


@dataclass(frozen=True, slots=True)
class BucketKey:
    sandbox_id: str
    window_start: datetime
    window_end: datetime

    def normalised(self) -> tuple[str, datetime, datetime]:
        return (self.sandbox_id, as_utc(self.window_start), as_utc(self.window_end))


@dataclass(frozen=True, slots=True)
class BucketAdd:
    """What one report adds to one bucket; the org is copied from the sandbox row."""

    sandbox_id: str
    org_id: str
    window_start: datetime
    window_end: datetime
    allowed: int = 0
    dropped: int = 0
    unknown: int = 0
    carried: int = 0
    lost: int = 0
    denied: Mapping[str, int] = field(default_factory=dict)
    instance_id: str | None = None
    carried_from: datetime | None = None
    lossy: bool = False

    @property
    def key(self) -> BucketKey:
        return BucketKey(self.sandbox_id, self.window_start, self.window_end)


@dataclass(frozen=True, slots=True)
class BucketMark:
    """A per-sandbox loss: every bucket of ``sandbox_id`` ending after ``origin`` is marked."""

    sandbox_id: str
    origin: datetime
    origin_window_start: datetime


@dataclass(frozen=True, slots=True)
class Bucket:
    sandbox_id: str
    window_start: datetime
    window_end: datetime
    org_id: str
    allowed: int
    dropped: int
    unknown: int
    carried: int
    lost: int
    denied: Mapping[str, int]
    instances: tuple[str, ...]
    carried_from: datetime | None
    lossy: bool

    @property
    def key(self) -> BucketKey:
        return BucketKey(self.sandbox_id, self.window_start, self.window_end)


@dataclass(frozen=True, slots=True)
class ClosedWindow:
    """One org's buckets of one window (``closed_windows``, ``oldest_bucket``)."""

    org_id: str
    window_start: datetime
    window_end: datetime


def _bucket(row: EgressSummaryBucketRow) -> Bucket:
    return Bucket(
        sandbox_id=row.sandbox_id,
        window_start=as_utc(row.window_start),
        window_end=as_utc(row.window_end),
        org_id=row.org_id,
        allowed=row.allowed,
        dropped=row.dropped,
        unknown=row.unknown,
        carried=row.carried,
        lost=row.lost,
        denied=dict(row.denied),
        instances=tuple(row.instances),
        carried_from=opt_utc(row.carried_from),
        lossy=row.lossy,
    )


def _locked_in_key_order(*where: ColumnElement[bool]) -> Any:
    """The one lock statement of the report path and the closer: key order in the database."""
    return (
        select(_ROW)
        .where(*where)
        .order_by(*_KEY)
        .with_for_update()
        .execution_options(populate_existing=True)
    )


def _apply_add(row: EgressSummaryBucketRow, change: BucketAdd) -> None:
    for name in _COUNTS:
        setattr(row, name, saturating_add(getattr(row, name), getattr(change, name)))
    if change.denied:
        denied = dict(row.denied)
        for name, count in change.denied.items():
            denied[name] = saturating_add(denied.get(name, 0), count)
        row.denied = denied
    instances = list(row.instances)
    if change.instance_id is not None and change.instance_id not in instances:
        if len(instances) < MAX_INSTANCES:
            row.instances = [*instances, change.instance_id]
        else:
            row.lossy = True
    row.carried_from = _earlier(row.carried_from, change.carried_from)
    row.lossy = row.lossy or change.lossy


def _apply_marks(row: EgressSummaryBucketRow, marks: Sequence[BucketMark]) -> None:
    end = as_utc(row.window_end)
    for mark in marks:
        if as_utc(mark.origin) < end:
            row.lossy = True
            row.carried_from = _earlier(row.carried_from, mark.origin_window_start)


class SqlEgressSummaryRepository(WindowQueries):
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def change_buckets(self, adds: Sequence[BucketAdd], marks: Sequence[BucketMark]) -> None:
        """Insert the missing add targets, lock targets and marked buckets in key order, add."""
        by_key: dict[tuple[str, datetime, datetime], list[BucketAdd]] = {}
        for change in adds:
            by_key.setdefault(change.key.normalised(), []).append(change)
        if not by_key and not marks:
            return
        await self._insert_missing(by_key)
        conditions: list[ColumnElement[bool]] = []
        if by_key:
            conditions.append(tuple_(*_KEY).in_(list(by_key)))
        for sandbox_id, origin in _earliest_origin(marks).items():
            conditions.append(and_(_ROW.sandbox_id == sandbox_id, _ROW.window_end > origin))
        result = await translate_lock_timeout(
            lambda: self._session.execute(_locked_in_key_order(or_(*conditions)))
        )
        marks_of: dict[str, list[BucketMark]] = {}
        for mark in marks:
            marks_of.setdefault(mark.sandbox_id, []).append(mark)
        for row in result.scalars().all():
            key = (row.sandbox_id, as_utc(row.window_start), as_utc(row.window_end))
            for change in by_key.get(key, ()):
                _apply_add(row, change)
            _apply_marks(row, marks_of.get(row.sandbox_id, ()))
        await translate_lock_timeout(self._session.flush)

    async def _insert_missing(
        self, by_key: Mapping[tuple[str, datetime, datetime], list[BucketAdd]]
    ) -> None:
        # One insert order for every writer, so two writers never wait on each other's new rows
        # crosswise. Row locks are taken afterwards through ORDER BY in the database.
        for key in sorted(by_key):
            sandbox_id, start, end = key
            values = {
                "sandbox_id": sandbox_id,
                "window_start": start,
                "window_end": end,
                "org_id": by_key[key][0].org_id,
                "denied": {},
                "instances": [],
            }
            insert = dialect_insert(self._session, _ROW).values(values).on_conflict_do_nothing()
            await translate_lock_timeout(partial(self._session.execute, insert))

    async def closed_windows(
        self, closed_through: datetime, limit: int, *, after: ClosedWindow | None = None
    ) -> list[ClosedWindow]:
        """Distinct (org, window) of buckets whose ``window_end`` is at or before the mark, in
        (``window_start``, ``window_end``, ``org_id``) order. ``after`` is a keyset: only groups
        that sort strictly after it are listed."""
        stmt = select(_ROW.org_id, _ROW.window_start, _ROW.window_end).where(
            _ROW.window_end <= as_utc(closed_through)
        )
        if after is not None:
            stmt = stmt.where(
                tuple_(_ROW.window_start, _ROW.window_end, _ROW.org_id)
                > tuple_(as_utc(after.window_start), as_utc(after.window_end), after.org_id)
            )
        stmt = (
            stmt.distinct()
            .order_by(_ROW.window_start, _ROW.window_end, _ROW.org_id)
            .limit(limit)
        )
        rows = (await self._session.execute(stmt)).all()
        return [ClosedWindow(row[0], as_utc(row[1]), as_utc(row[2])) for row in rows]

    async def lock_buckets(self, org_id: str, window: Window, limit: int) -> list[Bucket]:
        """Lock up to ``limit`` buckets of one org and window ``FOR UPDATE``, in key order."""
        stmt = _locked_in_key_order(
            _ROW.org_id == org_id,
            _ROW.window_start == as_utc(window[0]),
            _ROW.window_end == as_utc(window[1]),
        ).limit(limit)
        result = await translate_lock_timeout(lambda: self._session.execute(stmt))
        return [_bucket(row) for row in result.scalars().all()]

    async def delete_buckets(self, keys: Iterable[BucketKey]) -> int:
        wanted = [key.normalised() for key in keys]
        if not wanted:
            return 0
        result = await self._session.execute(
            delete(_ROW)
            .where(tuple_(*_KEY).in_(wanted))
            .execution_options(synchronize_session=False)
        )
        return rowcount(result)

    async def oldest_bucket(self) -> ClosedWindow | None:
        """The org and window of the bucket with the smallest ``window_start``."""
        stmt = (
            select(_ROW.org_id, _ROW.window_start, _ROW.window_end)
            .order_by(*_KEY[1:], _ROW.org_id)
            .limit(1)
        )
        row = (await self._session.execute(stmt)).one_or_none()
        return None if row is None else ClosedWindow(row[0], as_utc(row[1]), as_utc(row[2]))


def _earliest_origin(marks: Iterable[BucketMark]) -> dict[str, datetime]:
    earliest: dict[str, datetime] = {}
    for mark in marks:
        origin = as_utc(mark.origin)
        if mark.sandbox_id not in earliest or origin < earliest[mark.sandbox_id]:
            earliest[mark.sandbox_id] = origin
    return earliest


def egress_summary(uow: UnitOfWorkPort | object) -> SqlEgressSummaryRepository:
    """The egress summary repository of the concrete unit of work (the frozen port lacks it)."""
    repository = getattr(uow, "egress_summary", None)
    if not isinstance(repository, SqlEgressSummaryRepository):
        raise InternalError("unit of work has no egress summary repository")
    return repository

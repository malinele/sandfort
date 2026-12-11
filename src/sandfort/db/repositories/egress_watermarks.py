"""The egress summary window lock, the two watermarks and the database clock (B5 phase 2b).

``SqlEgressSummaryRepository`` mixes ``WindowQueries`` in. Callers reach the methods through
``egress_summary(uow)``.

* The window lock is a transaction advisory lock with one fixed key, ``WINDOW_LOCK_KEY``, on
  Postgres. Reports take it shared (``read_watermarks_shared``), the closer's step 0 takes it
  exclusive (``advance_watermarks``). Postgres queues a new shared request behind a waiting
  exclusive one, so a stream of reports cannot starve the closer. On SQLite every transaction
  begins ``BEGIN IMMEDIATE`` and writers already run one at a time, so nothing is added.
* ``closed_through`` alone decides whether a window is closed, ``written_through`` alone whether
  a stored loss interval may be replaced or cleared. Neither ever moves back, and
  ``written_through`` never passes the smallest ``window_start`` of a bucket in the table.
* ``set_lock_timeout`` is the first statement of a report transaction on Postgres, so every
  lock wait of it (the reporter row, the window lock, the buckets) ends after that time with
  ``EgressLockTimeout``. The timeout is transaction-scoped (``set_config(..., true)``) and is
  gone once the transaction ends. It does nothing on SQLite, where a writer that waits past
  ``busy_timeout`` for ``BEGIN IMMEDIATE`` also ends with ``EgressLockTimeout``.
* The state row is seeded by migration 0032. A database built with ``create_all`` gets it here,
  after the window lock is taken.
"""

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, NoReturn

from sqlalchemy import Table, func, select, text, update
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.exc import DBAPIError, OperationalError
from sqlalchemy.ext.asyncio import AsyncSession

from sandfort.db.models.egress_summary import (
    STATE_ROW_ID,
    EgressSummaryBucketRow,
    EgressSummaryStateRow,
)
from sandfort.db.support import as_utc

WINDOW_LOCK_KEY = 0x534645475253554D  # "SFEGRSUM" as a bigint, not HOST_ADMISSION_LOCK_KEY
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
POSTGRESQL = "postgresql"
LOCK_NOT_AVAILABLE = "55P03"  # SQLSTATE of a lock_timeout (and of NOWAIT)
SQLITE_BUSY_WORDS = ("database is locked", "database is busy")
MS_PER_S = 1000

_SHARED = text("SELECT pg_advisory_xact_lock_shared(:key)")
_EXCLUSIVE = text("SELECT pg_advisory_xact_lock(:key)")
_LOCK_TIMEOUT = text("SELECT set_config('lock_timeout', :value, true)")


class EgressLockTimeout(Exception):
    """A lock wait of the egress summary path ended at the transaction's lock timeout.

    The transaction is aborted: the caller rolls it back (the report route answers 503).
    """


def is_postgres(session: AsyncSession) -> bool:
    return session.get_bind().dialect.name == POSTGRESQL


def dialect_insert(session: AsyncSession, table: type[Any] | Table) -> Any:
    """``INSERT`` of the session's dialect, which has ``on_conflict_do_nothing``."""
    if is_postgres(session):
        return postgresql.insert(table)
    return sqlite.insert(table)


def _sqlstate(exc: BaseException) -> str | None:
    seen: BaseException | None = exc
    for _ in range(4):  # DBAPIError -> adapter error -> driver error
        if seen is None:
            return None
        code = getattr(seen, "sqlstate", None) or getattr(seen, "pgcode", None)
        if isinstance(code, str):
            return code
        seen = getattr(seen, "orig", None) or seen.__cause__
    return None


def is_lock_timeout(exc: BaseException) -> bool:
    return isinstance(exc, DBAPIError) and _sqlstate(exc) == LOCK_NOT_AVAILABLE


def is_sqlite_busy(exc: BaseException) -> bool:
    message = str(getattr(exc, "orig", exc)).lower()
    return isinstance(exc, OperationalError) and any(w in message for w in SQLITE_BUSY_WORDS)


def raise_lock_timeout(exc: DBAPIError) -> NoReturn:
    """Re-raise a lock wait that ended (Postgres lock timeout, SQLite busy) as
    ``EgressLockTimeout``, anything else unchanged."""
    if is_lock_timeout(exc) or is_sqlite_busy(exc):
        raise EgressLockTimeout("egress summary lock wait timed out") from exc
    raise exc


async def translate_lock_timeout(call: Callable[[], Any]) -> Any:
    """Await ``call()`` and turn a Postgres lock timeout into ``EgressLockTimeout``."""
    try:
        return await call()
    except DBAPIError as exc:
        raise_lock_timeout(exc)


class WindowQueries:
    _session: AsyncSession

    async def database_now(self, fallback: datetime) -> datetime:
        """``clock_timestamp()`` on Postgres, ``fallback`` (the caller's clock) on SQLite."""
        if not is_postgres(self._session):
            return as_utc(fallback)
        result = await self._session.execute(select(func.clock_timestamp()))
        return as_utc(result.scalar_one())

    async def set_lock_timeout(self, seconds: float) -> None:
        """``SET LOCAL lock_timeout`` for the rest of this transaction (Postgres only)."""
        milliseconds = int(seconds * MS_PER_S)
        if milliseconds <= 0:
            raise ValueError("lock timeout must be positive")
        if is_postgres(self._session):
            await self._session.execute(_LOCK_TIMEOUT, {"value": f"{milliseconds}ms"})

    async def read_watermarks_shared(self) -> tuple[datetime, datetime]:
        """Take the window lock shared and return (``closed_through``, ``written_through``).

        Raises ``EgressLockTimeout`` when the lock wait ends at the transaction's lock timeout.
        """
        if is_postgres(self._session):
            await translate_lock_timeout(
                lambda: self._session.execute(_SHARED, {"key": WINDOW_LOCK_KEY})
            )
        state: tuple[datetime, datetime] = await translate_lock_timeout(self._state)
        return state

    async def read_watermarks(self) -> tuple[datetime, datetime]:
        """The stored (``closed_through``, ``written_through``) without the window lock, as
        aware UTC; the epoch pair when no state row exists. Nothing is written.

        Raises ``EgressLockTimeout`` when the read waits past the lock timeout (Postgres) or
        the database is busy (SQLite, where every transaction begins ``BEGIN IMMEDIATE``).
        """
        row: tuple[datetime, datetime] | None = await translate_lock_timeout(self._read_state)
        return (EPOCH, EPOCH) if row is None else row

    async def advance_watermarks(self, closed_value: datetime, lock_timeout_s: float) -> bool:
        """Move both watermarks under the exclusive window lock; False when the lock was busy.

        ``closed_through`` becomes the later of its stored value and ``closed_value``.
        ``written_through`` becomes the smaller of that and the smallest ``window_start`` of any
        bucket, and never moves back. On a lock timeout (Postgres) or a busy database (SQLite)
        the session is rolled back, nothing changes and the answer is False. That rollback
        discards any earlier work of the same unit of work, so this must be the only work in
        its unit of work. After False the caller may go on in the same unit of work.
        """
        try:
            if is_postgres(self._session):
                await self.set_lock_timeout(lock_timeout_s)
                await self._session.execute(_EXCLUSIVE, {"key": WINDOW_LOCK_KEY})
            closed_stored, written_stored = await self._state()
            closed = max(closed_stored, as_utc(closed_value))
            smallest = await self._session.execute(
                select(func.min(EgressSummaryBucketRow.window_start))
            )
            start = smallest.scalar_one_or_none()
            reachable = closed if start is None else min(closed, as_utc(start))
            await self._session.execute(
                update(EgressSummaryStateRow)
                .where(EgressSummaryStateRow.id == STATE_ROW_ID)
                .values(closed_through=closed, written_through=max(written_stored, reachable))
                .execution_options(synchronize_session=False)
            )
        except DBAPIError as exc:
            if not (is_lock_timeout(exc) or is_sqlite_busy(exc)):
                raise
            await self._session.rollback()
            return False
        return True

    async def _state(self) -> tuple[datetime, datetime]:
        row = await self._read_state()
        if row is None:
            seed = {"id": STATE_ROW_ID, "closed_through": EPOCH, "written_through": EPOCH}
            insert = dialect_insert(self._session, EgressSummaryStateRow).values(seed)
            await self._session.execute(insert.on_conflict_do_nothing())
            row = await self._read_state()
        if row is None:  # pragma: no cover - the insert above makes it exist
            raise RuntimeError("egress summary state row is missing")
        return row

    async def _read_state(self) -> tuple[datetime, datetime] | None:
        result = await self._session.execute(
            select(
                EgressSummaryStateRow.closed_through, EgressSummaryStateRow.written_through
            ).where(EgressSummaryStateRow.id == STATE_ROW_ID)
        )
        row = result.one_or_none()
        return None if row is None else (as_utc(row[0]), as_utc(row[1]))

"""Egress summary closer (B5 phase 3): one ``sandbox.egress_summary`` audit row per bucket.

A ``PassLoop`` runs ``close_once`` every 60 s in every process that runs workers. A pass:

* Step 0 moves both watermarks under the exclusive window lock, in a unit of work of its own
  with a 5 s lock timeout (``advance_watermarks``). ``closed_through`` becomes the latest window
  end with ``end + DEADLINE_S <= database_now``. A busy lock leaves both values as they are: a
  warning names the lag, and steps 1 to 3 still run with the stored values. A warning also
  names the org of the oldest bucket while ``written_through`` lags ``closed_through`` by more
  than two windows, because a batch that keeps failing holds every loss interval in place.
  The stored values are then read without the window lock (``read_watermarks``): they are
  committed, and a closed window takes no more counts once the move that closed it is
  committed. When that read finds the database busy (SQLite), a warning says so with the lag
  unknown and the pass ends there, without raising: the next pass reads again.
* Step 1 writes, per closed window and org, batches of at most ``CLOSE_BATCH`` buckets, each in
  one unit of work that holds the org's audit lock: lock the buckets in key order, read the
  reporters of their instances by id, ask the successor floor of each instance first seen at or
  after the window start (once per pass, window and instance, never a loaded reporter set),
  write one row per bucket with any decision or ``lost`` through ``AuditRecorder.record``,
  delete the batch (a delete that removes another number of rows than were locked fails the
  batch before its commit), commit. The stored ``window_end`` is used, never the configured size. A
  batch that fails is logged and its (org, window) group is left for the next pass, so one bad
  org stops no other org and no later window. Its buckets stay and the next pass writes each row
  once. The groups are listed once each, by keyset on (``window_start``, ``window_end``,
  ``org_id``), and each is closed batch by batch before the walk moves on. One log line per pass,
  window and instance gives the rows written that
  list the instance.
  A reporter whose stored loss interval list does not parse (B251) is read as one interval
  that covers every window, so its windows close as incomplete and the pass goes on. One error
  line per pass and reporter names it and the reason, never the stored value.
* Step 2 drops every reporter loss interval whose ``until`` is strictly before
  ``written_through``, locking only the reporter rows that hold one. Step 3 deletes reporters
  last seen more than 7 days ago (never by count) and warns while more than
  ``REPORTER_WARN_COUNT`` rows exist.

No driver call. The closer never holds the window lock together with a bucket or reporter lock.
"""

import logging
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sandfort.clock import Clock
from sandfort.db.repositories.egress_reporters import Reporter, egress_reporters
from sandfort.db.repositories.egress_summary import Bucket, ClosedWindow, egress_summary
from sandfort.db.repositories.egress_watermarks import EgressLockTimeout
from sandfort.db.repositories.ports import UnitOfWorkPort
from sandfort.domain.egress_summary import (
    CLOSE_BATCH,
    REPORTER_RETAIN_S,
    REPORTER_WARN_COUNT,
    SUCCESSOR_LOOKBACK_S,
    Window,
    closed_through_for,
    summary_details,
)
from sandfort.domain.egress_summary_rules import carried_from_for, is_complete
from sandfort.domain.events import ActorType
from sandfort.errors import InternalError
from sandfort.services.audit import AuditRecorder
from sandfort.workers.reconciler import PassLoop

logger = logging.getLogger(__name__)

ACTION = "sandbox.egress_summary"
TARGET_TYPE = "sandbox"
CLOSE_INTERVAL_S = 60.0
STEP0_LOCK_TIMEOUT_S = 5.0
LAG_WINDOWS = 2  # warn while written_through lags closed_through by more than this

FloorKey = tuple[Window, str]
Watermarks = tuple[datetime, datetime]  # (closed_through, written_through)


@dataclass(frozen=True, slots=True)
class ClosePass:
    """What one pass did (for tests and logs). The watermarks are None when they could not be
    read, and the pass then ended after step 0."""

    moved: bool
    closed_through: datetime | None
    written_through: datetime | None
    rows: int
    buckets: int
    failed: tuple[ClosedWindow, ...]
    cleared: int
    pruned: int
    reporters: int


@dataclass(slots=True)
class _PassState:
    floors: dict[FloorKey, datetime | None] = field(default_factory=dict)
    per_instance: Counter[FloorKey] = field(default_factory=Counter)
    failed: list[ClosedWindow] = field(default_factory=list)
    unreadable_logged: set[str] = field(default_factory=set)
    rows: int = 0
    buckets: int = 0


def _group_key(group: ClosedWindow) -> tuple[datetime, datetime, str]:
    return (group.window_start, group.window_end, group.org_id)


def _has_traffic(bucket: Bucket) -> bool:
    decisions = bucket.allowed + bucket.dropped + bucket.unknown + bucket.carried
    return decisions + sum(bucket.denied.values()) + bucket.lost > 0


def _details(
    bucket: Bucket,
    window: Window,
    reporters: Mapping[str, Reporter],
    floors: Mapping[str, datetime | None],
) -> dict[str, object]:
    return summary_details(
        window_start=window.start,
        window_end=window.end,
        allowed=bucket.allowed,
        denied=bucket.denied,
        unknown=bucket.unknown,
        dropped=bucket.dropped,
        carried=bucket.carried,
        carried_from=carried_from_for(bucket, window, reporters, floors),
        lost=bucket.lost,
        complete=is_complete(bucket, window, reporters, floors),
    )


class EgressSummaryCloser:
    def __init__(
        self,
        uow_factory: Callable[[], UnitOfWorkPort],
        audit: AuditRecorder,
        clock: Clock,
        *,
        window_s: int,
        interval_s: float = CLOSE_INTERVAL_S,
        lock_timeout_s: float = STEP0_LOCK_TIMEOUT_S,
    ) -> None:
        self._uow_factory = uow_factory
        self._audit = audit
        self._clock = clock
        self._window_s = window_s
        self._lock_timeout_s = lock_timeout_s
        self._loop = PassLoop("egress-summary-closer", self.close_once, interval_s)

    @property
    def running(self) -> bool:
        return self._loop.running

    def start(self) -> None:
        self._loop.start()

    async def stop(self) -> None:
        await self._loop.stop()

    async def close_once(self) -> ClosePass:
        now, moved, watermarks = await self._step0()
        if watermarks is None:
            return ClosePass(moved, None, None, 0, 0, (), 0, 0, 0)
        closed, written = watermarks
        state = _PassState()
        await self._close_windows(closed, state)
        self._log_instances(state)
        cleared = await self._clear_losses(written)
        pruned, count = await self._prune(now)
        return ClosePass(
            moved=moved,
            closed_through=closed,
            written_through=written,
            rows=state.rows,
            buckets=state.buckets,
            failed=tuple(state.failed),
            cleared=cleared,
            pruned=pruned,
            reporters=count,
        )

    # --- step 0 --------------------------------------------------------------------------

    async def _step0(self) -> tuple[datetime, bool, Watermarks | None]:
        async with self._uow_factory() as uow:
            now = await egress_summary(uow).database_now(self._clock.now())
        target = closed_through_for(now, self._window_s)
        async with self._uow_factory() as uow:
            # advance_watermarks is the only work of this unit of work: on a busy lock it rolls
            # the session back and answers False.
            moved = await egress_summary(uow).advance_watermarks(target, self._lock_timeout_s)
            await uow.commit()
            try:
                closed, written = await egress_summary(uow).read_watermarks()
            except EgressLockTimeout:
                logger.warning(
                    "egress summary watermarks %s and not read (database busy): closed_through "
                    "unknown, lag behind %s unknown; this pass ends and the next one reads again",
                    "moved" if moved else "not moved (window lock busy)",
                    target.isoformat(),
                )
                return now, moved, None
            if not moved:
                logger.warning(
                    "egress summary watermarks not moved (window lock busy): closed_through "
                    "%s lags %s by %d s, closing with the stored values",
                    closed.isoformat(),
                    target.isoformat(),
                    max(0, int((target - closed).total_seconds())),
                )
            if closed - written > timedelta(seconds=LAG_WINDOWS * self._window_s):
                await self._warn_lag(uow, closed, written)
        return now, moved, (closed, written)

    async def _warn_lag(self, uow: UnitOfWorkPort, closed: datetime, written: datetime) -> None:
        oldest = await egress_summary(uow).oldest_bucket()
        logger.warning(
            "egress summary written_through %s lags closed_through %s by %d s; oldest bucket "
            "org %s window %s: a batch that keeps failing holds every loss interval in place",
            written.isoformat(),
            closed.isoformat(),
            int((closed - written).total_seconds()),
            None if oldest is None else oldest.org_id,
            None if oldest is None else oldest.window_start.isoformat(),
        )

    # --- step 1 --------------------------------------------------------------------------

    async def _close_windows(self, closed: datetime, state: _PassState) -> None:
        """Walk the closed groups once, oldest first, by keyset: each group is closed batch by
        batch until it is empty or a batch fails, then the walk moves past it. A group that
        fails stays for the next pass and hides no later group. A listing that returns a group not
        after the previous one ends the pass, so a broken keyset cannot loop."""
        after: ClosedWindow | None = None
        while True:
            group = await self._next_group(closed, after)
            if group is None:
                return
            if after is not None and _group_key(group) <= _group_key(after):
                logger.error(
                    "egress summary listing did not advance past org %s window %s; the pass ends",
                    after.org_id,
                    after.window_start.isoformat(),
                )
                return
            await self._close_group(group, state)
            after = group

    async def _next_group(
        self, closed: datetime, after: ClosedWindow | None
    ) -> ClosedWindow | None:
        async with self._uow_factory() as uow:
            groups = await egress_summary(uow).closed_windows(closed, 1, after=after)
        return groups[0] if groups else None

    async def _close_group(self, group: ClosedWindow, state: _PassState) -> None:
        while True:
            try:
                written = await self._close_batch(group, state)
            except Exception:
                logger.exception(
                    "egress summary batch failed for org %s window %s; its buckets stay",
                    group.org_id,
                    group.window_start.isoformat(),
                )
                state.failed.append(group)
                return
            if written == 0:
                return

    async def _close_batch(self, group: ClosedWindow, state: _PassState) -> int:
        window = Window(group.window_start, group.window_end)
        async with self._uow_factory() as uow:
            summary = egress_summary(uow)
            batch = await summary.lock_buckets(group.org_id, window, CLOSE_BATCH)
            if not batch:
                return 0
            instances = {instance for bucket in batch for instance in bucket.instances}
            reporters = await egress_reporters(uow).get_many(instances)
            self._log_unreadable(reporters, state)
            floors = await self._floors(uow, window, reporters, state)
            written = [bucket for bucket in batch if _has_traffic(bucket)]
            for bucket in written:
                await self._audit.record(
                    uow,
                    org_id=bucket.org_id,
                    actor_type=ActorType.SYSTEM,
                    actor_id=None,
                    action=ACTION,
                    target_type=TARGET_TYPE,
                    target_id=bucket.sandbox_id,
                    details=_details(bucket, window, reporters, floors),
                )
            deleted = await summary.delete_buckets(bucket.key for bucket in batch)
            if deleted != len(batch):  # never commit rows for buckets that would stay
                raise InternalError(f"deleted {deleted} of {len(batch)} locked buckets")
            await uow.commit()
        state.rows += len(written)
        state.buckets += len(batch)
        state.per_instance.update(
            (window, instance) for bucket in written for instance in bucket.instances
        )
        return len(batch)

    def _log_unreadable(self, reporters: Mapping[str, Reporter], state: _PassState) -> None:
        """One error line per pass and reporter whose loss interval list is unreadable (B251)."""
        for instance, reporter in sorted(reporters.items()):
            if reporter.loss_unreadable is None or instance in state.unreadable_logged:
                continue
            state.unreadable_logged.add(instance)
            logger.error(
                "egress reporter %s has unreadable loss intervals (%s): read as a loss over "
                "every window, so its windows close as incomplete until the row is fixed or "
                "pruned",
                instance,
                reporter.loss_unreadable,
            )

    async def _floors(
        self,
        uow: UnitOfWorkPort,
        window: Window,
        reporters: Mapping[str, Reporter],
        state: _PassState,
    ) -> dict[str, datetime | None]:
        """Successor floors of the instances first seen at or after the window start, asked
        once per pass, window and instance (one proxy process appears in many orgs)."""
        repository = egress_reporters(uow)
        floors: dict[str, datetime | None] = {}
        for instance, reporter in sorted(reporters.items()):
            if reporter.first_seen_at < window.start:
                continue
            key = (window, instance)
            if key not in state.floors:
                state.floors[key] = await repository.successor_floor(
                    instance, reporter.first_seen_at, SUCCESSOR_LOOKBACK_S
                )
            floors[instance] = state.floors[key]
        return floors

    def _log_instances(self, state: _PassState) -> None:
        for (window, instance), count in sorted(state.per_instance.items()):
            logger.info(
                "egress summary window %s..%s instance %s rows=%d",
                window.start.isoformat(),
                window.end.isoformat(),
                instance,
                count,
            )

    # --- steps 2 and 3 -------------------------------------------------------------------

    async def _clear_losses(self, written: datetime) -> int:
        try:
            async with self._uow_factory() as uow:
                cleared = await egress_reporters(uow).clear_losses(written)
                await uow.commit()
        except Exception:
            logger.exception("egress summary: clearing loss intervals failed")
            return 0
        return cleared

    async def _prune(self, now: datetime) -> tuple[int, int]:
        cutoff = now - timedelta(seconds=REPORTER_RETAIN_S)
        try:
            async with self._uow_factory() as uow:
                repository = egress_reporters(uow)
                pruned = await repository.prune(cutoff)
                count = await repository.count()
                await uow.commit()
        except Exception:
            logger.exception("egress summary: pruning reporters failed")
            return 0, 0
        if count > REPORTER_WARN_COUNT:
            logger.warning(
                "egress summary: %d reporter rows exist (more than %d); every proxy start "
                "makes one and they go 7 days after their last report",
                count,
                REPORTER_WARN_COUNT,
            )
        return pruned, count

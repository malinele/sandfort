"""Apply one MAC-verified egress report in one unit of work (B5 phase 2b, design note 4.3).

Lock order, the same in both methods: ``lock_timeout`` first (Postgres), then the reporter row,
then the shared window lock that reads ``closed_through`` and ``written_through``, then the
buckets in key order inside ``change_buckets``. A wait that ends at the lock timeout (or a busy
SQLite database) leaves the transaction aborted: the unit of work is left and the route gets
``ReportApplyBusy``, which it answers with an unsigned 503 the proxy resends.

The service makes no driver call and keeps no cap on reporters: a verified body is never refused
for the number of proxy instances.
"""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from sandfort.db.repositories.egress_reporters import (
    Reporter,
    SqlEgressReporterRepository,
    egress_reporters,
)
from sandfort.db.repositories.egress_summary import BucketAdd, BucketMark, egress_summary
from sandfort.db.repositories.egress_watermarks import EgressLockTimeout
from sandfort.db.support import as_utc
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.egress_summary import (
    DESTROYED_ACCEPT_S,
    MAX_ORIGIN_AGE_S,
    REPORT_LOCK_TIMEOUT_S,
    RESEND_TALLY_TOLERANCE_S,
    Classification,
    Outcome,
    Placement,
    SeqState,
    classify,
    loss_origin,
    place,
    saturating_add,
    split_denied,
    window_of,
)
from sandfort.egress.report_ack import report_content_digest
from sandfort.egress.report_wire import Report, ReportEntry
from sandfort.errors import InternalError

_BUCKET_OUTCOMES = frozenset({Outcome.COUNT, Outcome.LOST_ONLY})


class ReportApplyBusy(Exception):
    """The report's unit of work waited past its lock timeout; nothing of it was kept."""


@dataclass(frozen=True, slots=True)
class StoredLoss:
    """A loss interval the apply stored, for the route's once-a-minute log line."""

    instance: str
    since: datetime
    until: datetime
    lost: int
    unattributed: int


@dataclass(frozen=True, slots=True)
class ApplyResult:
    """``applied``: counted or lost-only. ``conflict``: rule 4 or 5. Both false: a resend."""

    seq: int
    applied: bool
    conflict: bool
    ignored: tuple[str, ...] = ()
    stored_loss: StoredLoss | None = None


def _decisions(item: ReportEntry) -> int:
    return saturating_add(item.allowed + item.dropped, sum(item.denied.values()))


def _reports_loss(report: Report) -> bool:
    return report.unattributed_lost > 0 or any(item.lost > 0 for item in report.sandboxes)


def _lost_amount(report: Report, outcome: Outcome) -> int:
    """What the body reports as lost: per-entry ``lost``, plus every decision when lost-only."""
    total = 0
    for item in report.sandboxes:
        added = item.lost + (_decisions(item) if outcome is Outcome.LOST_ONLY else 0)
        total = saturating_add(total, added)
    return total


def _state(reporter: Reporter, created: bool) -> SeqState | None:
    if created:
        return None  # the row was made just now: rule 1 or rule 2, never a stored state
    return SeqState(
        last_seq=reporter.last_seq,
        last_digest=reporter.last_digest,
        acked_until=reporter.acked_until,
        ended=reporter.ended_at is not None,
    )


def _bucket_add(
    item: ReportEntry, org_id: str, outcome: Outcome, placement: Placement, instance: str
) -> BucketAdd | None:
    """Step 6: what one entry adds to its bucket; None when it adds nothing."""
    window = placement.window
    if outcome is Outcome.LOST_ONLY:
        lost = saturating_add(_decisions(item), item.lost)
        if lost == 0:
            return None
        carried_from = placement.origin_start if placement.carried else None
        return BucketAdd(item.sandbox_id, org_id, window.start, window.end, lost=lost,
                         carried_from=carried_from, lossy=placement.carried)
    if placement.carried:
        carried = _decisions(item)
        if carried == 0 and item.lost == 0:
            return None
        return BucketAdd(item.sandbox_id, org_id, window.start, window.end, carried=carried,
                         lost=item.lost, carried_from=placement.origin_start, lossy=True)
    known, unknown = split_denied(item.denied)
    return BucketAdd(
        item.sandbox_id, org_id, window.start, window.end,
        allowed=item.allowed, dropped=item.dropped, unknown=unknown, lost=item.lost,
        denied=known, instance_id=instance,
    )


def bucket_changes(
    report: Report,
    outcome: Outcome,
    placement: Placement,
    orgs: Mapping[str, str],
    origin: datetime | None,
    window_s: int,
) -> tuple[list[BucketAdd], list[BucketMark]]:
    """Steps 6 and 6b for the kept entries (``orgs`` maps a kept sandbox id to its org)."""
    adds: list[BucketAdd] = []
    marks: list[BucketMark] = []
    for item in report.sandboxes:
        org_id = orgs.get(item.sandbox_id)
        if org_id is None:
            continue
        add = _bucket_add(item, org_id, outcome, placement, report.instance)
        if add is None:
            continue
        adds.append(add)
        if add.lost > 0 and origin is not None:
            marks.append(BucketMark(item.sandbox_id, origin, window_of(origin, window_s).start))
    return adds, marks


async def kept_sandboxes(
    uow: UnitOfWork, ids: Sequence[str], received_at: datetime
) -> tuple[dict[str, str], tuple[str, ...]]:
    """Step 5: the kept ids with their org, and the ignored ids in body order."""
    found = await uow.sandboxes.list_for_egress_policy(list(ids)) if ids else []
    cutoff = received_at - timedelta(seconds=DESTROYED_ACCEPT_S)
    kept = {
        box.id: box.org_id
        for box in found
        if box.egress_allowlist is not None
        and (box.deleted_at is None or as_utc(box.deleted_at) >= cutoff)
    }
    return kept, tuple(sandbox_id for sandbox_id in ids if sandbox_id not in kept)


def clamped(placement: Placement, received_at: datetime, window_s: int) -> Placement:
    """``origin_start`` (the ``carried_from`` of a carried or lost-only bucket) reaches back at
    most ``MAX_ORIGIN_AGE_S``, like every loss origin (decision 18)."""
    floor = window_of(received_at - timedelta(seconds=MAX_ORIGIN_AGE_S), window_s).start
    return placement._replace(origin_start=max(placement.origin_start, floor))


def refused_origin(acked_until: datetime, received_at: datetime) -> datetime:
    """Where a refused body's loss starts: the stored ``acked_until``, taken 65 s earlier like
    every other origin and clamped to ``[received_at - 7 days, received_at]``."""
    origin = acked_until - timedelta(seconds=RESEND_TALLY_TOLERANCE_S)
    floor = received_at - timedelta(seconds=MAX_ORIGIN_AGE_S)
    return min(max(origin, floor), received_at)


class ReportApplier:
    def __init__(self, uow_factory: Callable[[], UnitOfWork], window_s: int) -> None:
        self._uow_factory = uow_factory
        self._window_s = window_s

    async def apply(self, report: Report, received_at: datetime) -> ApplyResult:
        """Design note 4.3 steps 1 to 8, then commit. Raises ``ReportApplyBusy`` on a lock wait."""
        try:
            async with self._uow_factory() as uow:
                result = await self._apply(uow, report, as_utc(received_at))
                await uow.commit()
                return result
        except EgressLockTimeout as exc:
            raise ReportApplyBusy(str(exc)) from exc

    async def record_refused(self, instance: str, received_at: datetime) -> bool:
        """Extend a known reporter's loss interval for a verified body the parse refused.

        True when the reporter exists; an unknown instance gets no row.
        """
        at = as_utc(received_at)
        try:
            async with self._uow_factory() as uow:
                summary, reporters = egress_summary(uow), egress_reporters(uow)
                await summary.set_lock_timeout(REPORT_LOCK_TIMEOUT_S)
                stored = await reporters.lock_existing(instance)
                if stored is None:
                    return False
                _, written_through = await summary.read_watermarks_shared()
                origin = refused_origin(stored.acked_until, at)
                await reporters.store_loss(instance, origin, at, 0, 1, as_utc(written_through))
                await uow.commit()
                return True
        except EgressLockTimeout as exc:
            raise ReportApplyBusy(str(exc)) from exc

    async def _apply(self, uow: UnitOfWork, report: Report, at: datetime) -> ApplyResult:
        summary, reporters = egress_summary(uow), egress_reporters(uow)
        await summary.set_lock_timeout(REPORT_LOCK_TIMEOUT_S)
        tally_end = at - timedelta(seconds=report.age_s)
        # A new row: acked_until starts at the tally end (it never moves back), first_seen_at at
        # the time the api first saw the reporter, which rule e compares with other reporters.
        stored, created = await reporters.lock_or_create(
            report.instance, tally_end, first_seen_at=at
        )
        closed_through, written_through = await summary.read_watermarks_shared()
        database_now = await summary.database_now(at)
        digest = report_content_digest(report)
        reports_loss = _reports_loss(report)
        verdict = classify(
            _state(stored, created), report.seq, digest, tally_end, at, reports_loss=reports_loss
        )
        origin = None
        if verdict.writes_loss:
            origin = loss_origin(
                verdict.outcome, None if created else stored.acked_until, tally_end,
                report.span_s, at, report.lost_age_s, reports_loss,
            )
        ignored: tuple[str, ...] = ()
        if verdict.outcome in _BUCKET_OUTCOMES:
            placement = clamped(
                place(tally_end, as_utc(closed_through), database_now, self._window_s),
                at, self._window_s,
            )
            ids = [item.sandbox_id for item in report.sandboxes]
            orgs, ignored = await kept_sandboxes(uow, ids, at)
            adds, marks = bucket_changes(
                report, verdict.outcome, placement, orgs, origin, self._window_s
            )
            if adds or marks:
                await summary.change_buckets(adds, marks)
        loss = None
        if origin is not None:
            await reporters.store_loss(
                report.instance, origin, at, report.unattributed_lost, 1, as_utc(written_through)
            )
            loss = StoredLoss(report.instance, origin, at,
                              _lost_amount(report, verdict.outcome), report.unattributed_lost)
        await self._record(reporters, report, verdict, digest, tally_end, at)
        return ApplyResult(
            seq=report.seq,
            applied=verdict.outcome in _BUCKET_OUTCOMES,
            conflict=verdict.outcome is Outcome.CONFLICT,
            ignored=ignored,
            stored_loss=loss,
        )

    @staticmethod
    async def _record(
        reporters: SqlEgressReporterRepository,
        report: Report,
        verdict: Classification,
        digest: str,
        tally_end: datetime,
        at: datetime,
    ) -> None:
        """Step 8. A conflict or a resend changes only ``last_seen_at`` here."""
        if verdict.records_body:
            updated = await reporters.update(
                report.instance, last_seen_at=at, last_seq=report.seq, last_digest=digest,
                acked_until=tally_end, ended_at=at if report.final else None,
            )
        else:
            updated = await reporters.update(report.instance, last_seen_at=at)
        if not updated:
            raise InternalError("egress reporter row vanished inside its own unit of work")

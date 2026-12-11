"""Window math, sequence rules and loss intervals of the B5 egress summary (standard library only).

The proxy reports per-sandbox decision tallies (``egress/report_wire.py``). The api adds them to
buckets of fixed UTC windows of ``W`` seconds, and the closer writes one ``sandbox.egress_summary``
audit row per bucket once the window is closed (round 120, design note 4.3 to 4.5). This module
holds the pure parts: which window a tally belongs to, whether a body counts, where a loss starts
and how a stored loss interval grows. The completeness rules of a row are in
``egress_summary_rules``. Every time is timezone aware, every count saturates at
``MAX_STORED_COUNT``.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Final, NamedTuple

ALLOWED_WINDOWS_S: Final = (900, 1800, 3600)
MAX_REPORT_S: Final = 300  # the largest report interval F a proxy may use
DEADLINE_S: Final = 2 * MAX_REPORT_S + 5  # 605: a window closes at window_end + DEADLINE_S
CLOSE_BATCH: Final = 50  # buckets per closer unit of work (each holds the org's audit lock)
MAX_BUCKET_INSTANCES: Final = 8  # a ninth instance id sets lossy instead of growing the list
REPORTER_RETAIN_S: Final = 7 * 86400  # reporters unseen this long are deleted
MAX_APPLY_AGE_S: Final = 6 * 86400  # a counted body older than this becomes lost-only
MAX_ORIGIN_AGE_S: Final = 7 * 86400  # a loss origin reaches back at most this far
SUCCESSOR_LOOKBACK_S: Final = 86400  # rule e looks for an unclean stop this far back
DESTROYED_ACCEPT_S: Final = 86400  # reports for a deleted sandbox are taken this long
RESEND_TALLY_TOLERANCE_S: Final = 65  # 2 x 30 s MAC window + 5 s of whole-second rounding
SEEN_HEADER_S: Final = 65  # how long a verified request header is remembered
SEEN_HEADER_MAX: Final = 65536  # LRU size of the remembered headers
STOP_HANDLER_WAIT_S: Final = 2  # proxy stop: wait for handlers that have not counted yet
REPORTER_WARN_COUNT: Final = 4096  # the closer warns above this many reporter rows
BODY_READ_LIMIT: Final = 16  # body reads in progress per api process
VERIFIED_LIMIT: Final = 4  # applies in progress per api process
REPORT_LOCK_TIMEOUT_S: Final = 2  # lock_timeout of the report transaction on Postgres
MAX_STORED_COUNT: Final = 2**53 - 1  # the TypeScript SDK's canonical JSON refuses larger numbers

# metrics.REASON_CLASSES minus summary.NODE_LEVEL_CLASSES minus "allowed" (a test pins it).
PER_SANDBOX_CLASSES: Final = frozenset(
    {
        "connection_error",
        "malformed",
        "credential_stale",
        "policy_missing",
        "port",
        "allowlist",
        "blocked_address",
        "cap_sandbox",
        "policy_unavailable",
        "resolve",
        "upstream",
        "tls_bridge",
        "other",
    }
)
CAP_SANDBOX_CLASS: Final = "cap_sandbox"

_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)


class Window(NamedTuple):
    """A half-open window ``[start, end)``."""

    start: datetime
    end: datetime


class Placement(NamedTuple):
    """Where a body's counts go. ``origin_start`` is the start of the body's own window."""

    window: Window
    carried: bool
    origin_start: datetime


class Outcome(StrEnum):
    COUNT = "count"
    RESEND = "resend"
    CONFLICT = "conflict"
    LOST_ONLY = "lost_only"


@dataclass(frozen=True, slots=True)
class SeqState:
    """The sequence part of a reporter row."""

    last_seq: int
    last_digest: str | None
    acked_until: datetime
    ended: bool


@dataclass(frozen=True, slots=True)
class Classification:
    """``writes_loss``: the reporter's loss interval is extended. ``records_body``: the row takes
    the body's seq, digest and tally end (rule 1, rule 2, rule 4 and the age rule)."""

    outcome: Outcome
    writes_loss: bool
    records_body: bool


def saturating_add(a: int, b: int) -> int:
    return min(a + b, MAX_STORED_COUNT)


def _aware(t: datetime) -> datetime:
    if t.tzinfo is None or t.utcoffset() is None:
        raise ValueError("egress summary times must be timezone aware")
    return t.astimezone(UTC)


def window_of(t: datetime, window_s: int) -> Window:
    """The window that holds ``t``. A time on a boundary belongs to the window it starts."""
    if window_s not in ALLOWED_WINDOWS_S:
        raise ValueError(f"window size must be one of {ALLOWED_WINDOWS_S}")
    size = timedelta(seconds=window_s)
    start = _EPOCH + ((_aware(t) - _EPOCH) // size) * size
    return Window(start, start + size)


def closed_through_for(database_now: datetime, window_s: int) -> datetime:
    """The latest window end with ``end + DEADLINE_S <= database_now``."""
    return window_of(database_now - timedelta(seconds=DEADLINE_S), window_s).start


def place(
    tally_end: datetime, closed_through: datetime, database_now: datetime, window_s: int
) -> Placement:
    """Target window T holds ``tally_end``. It is open when its end is after ``closed_through``.
    A body for a closed T is carried into the window of the database clock, or into the first
    open window when the database clock is behind ``closed_through``."""
    target = window_of(tally_end, window_s)
    if target.end > closed_through:
        return Placement(target, False, target.start)
    now_window = window_of(database_now, window_s)
    if now_window.end <= closed_through:
        now_window = window_of(closed_through, window_s)
    return Placement(now_window, True, target.start)


def _too_old(tally_end: datetime, now: datetime) -> bool:
    return now - tally_end > timedelta(seconds=MAX_APPLY_AGE_S)


def _counted(tally_end: datetime, now: datetime, reports_loss: bool) -> Classification:
    if _too_old(tally_end, now):
        return Classification(Outcome.LOST_ONLY, True, True)
    return Classification(Outcome.COUNT, reports_loss, True)


def classify(
    reporter: SeqState | None,
    seq: int,
    digest: str,
    tally_end: datetime,
    now: datetime,
    *,
    reports_loss: bool = False,
) -> Classification:
    """Design note 4.4, rules 1 to 5 in order, then the age rule on outcome count.

    ``reports_loss`` is true when the body has a per-entry ``lost`` or ``unattributed_lost`` above
    0. It decides ``writes_loss`` for outcome count only: lost-only always writes the interval, a
    resend and a lower seq never do, any other conflict always does.
    """
    if reporter is None:
        if seq == 1:
            return _counted(tally_end, now, reports_loss)
        if seq > 1:
            return Classification(Outcome.LOST_ONLY, True, True)
        return Classification(Outcome.CONFLICT, False, False)  # no row to mark
    tolerance = timedelta(seconds=RESEND_TALLY_TOLERANCE_S)
    if (
        seq == reporter.last_seq
        and reporter.last_digest is not None
        and digest == reporter.last_digest
        and abs(tally_end - reporter.acked_until) <= tolerance
    ):
        return Classification(Outcome.RESEND, False, False)
    if seq == reporter.last_seq + 1 and not reporter.ended:
        return _counted(tally_end, now, reports_loss)
    return Classification(Outcome.CONFLICT, seq >= reporter.last_seq, False)


def later(a: datetime | None, b: datetime | None) -> datetime | None:
    if a is None:
        return b
    if b is None:
        return a
    return max(a, b)


def next_state(
    reporter: SeqState | None,
    classification: Classification,
    seq: int,
    digest: str,
    tally_end: datetime,
    *,
    final: bool,
) -> SeqState | None:
    """The sequence part of the reporter row after the body. ``acked_until`` never moves back."""
    if not classification.records_body:
        return reporter
    acked = tally_end if reporter is None else max(reporter.acked_until, tally_end)
    ended = final or (reporter is not None and reporter.ended)
    return SeqState(last_seq=seq, last_digest=digest, acked_until=acked, ended=ended)


def loss_origin(
    outcome: Outcome,
    stored_acked_until: datetime | None,
    tally_end: datetime,
    span_s: int,
    received_at: datetime,
    lost_age_s: int,
    reports_loss: bool,
) -> datetime:
    """Where a stored loss starts (design note 4.3 step 7), also for the per-sandbox mark.

    Count: ``received_at - lost_age_s``. Conflict: the earliest of the stored ``acked_until``,
    ``tally_end - span_s`` and, when the body reports a loss, ``received_at - lost_age_s``.
    Lost-only: the earlier of ``tally_end - span_s`` and that reported start. The origin is then
    taken ``RESEND_TALLY_TOLERANCE_S`` earlier and clamped to ``[received_at - 7 days,
    received_at]``.
    """
    reported = received_at - timedelta(seconds=lost_age_s)
    tally_start = tally_end - timedelta(seconds=span_s)
    if outcome is Outcome.COUNT:
        candidates = [reported]
    elif outcome is Outcome.CONFLICT:
        candidates = [tally_start]
        if stored_acked_until is not None:
            candidates.append(stored_acked_until)
        if reports_loss:
            candidates.append(reported)
    elif outcome is Outcome.LOST_ONLY:
        candidates = [tally_start, reported] if reports_loss else [tally_start]
    else:
        raise ValueError("a resend stores no loss")
    origin = min(candidates) - timedelta(seconds=RESEND_TALLY_TOLERANCE_S)
    floor = received_at - timedelta(seconds=MAX_ORIGIN_AGE_S)
    return min(max(origin, floor), received_at)


def split_denied(denied: Mapping[str, int]) -> tuple[dict[str, int], int]:
    """Per-sandbox classes with a count above 0, and the total of every other class name."""
    known: dict[str, int] = {}
    unknown = 0
    for name, count in denied.items():
        if name in PER_SANDBOX_CLASSES:
            if count > 0:
                known[name] = saturating_add(known.get(name, 0), count)
        else:
            unknown = saturating_add(unknown, count)
    return known, unknown


def _cap(n: int) -> int:
    return min(n, MAX_STORED_COUNT)


def summary_details(
    *,
    window_start: datetime,
    window_end: datetime,
    allowed: int,
    denied: Mapping[str, int],
    unknown: int,
    dropped: int,
    carried: int,
    carried_from: datetime | None,
    lost: int,
    complete: bool,
) -> dict[str, object]:
    """The details of one ``sandbox.egress_summary`` audit row: the documented keys only.

    A denied name outside ``PER_SANDBOX_CLASSES`` is never written. Its count is added to
    ``unknown``, so no decision leaves the row when a caller skipped ``split_denied``.
    """
    known, other = split_denied(denied)
    classes = {name: known[name] for name in sorted(known)}
    return {
        "window_start": _aware(window_start).isoformat(),
        "window_end": _aware(window_end).isoformat(),
        "allowed": _cap(allowed),
        "denied": classes,
        "unknown": saturating_add(_cap(unknown), other),
        "dropped": _cap(dropped),
        "cap_hits": classes.get(CAP_SANDBOX_CLASS, 0),
        "carried": _cap(carried),
        "carried_from": None if carried_from is None else _aware(carried_from).isoformat(),
        "lost": _cap(lost),
        "complete": complete,
    }

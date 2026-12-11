"""Completeness rules a to e and ``carried_from`` of a B5 egress summary row (stdlib only).

Design note 4.5. A bucket of window ``[s, e)`` writes ``complete: false`` when any of these holds:

- a. ``lossy``, ``carried`` above 0 or ``lost`` above 0;
- b. one of its instances has no reporter row;
- c. one of its instances has a loss interval that touches the window
  (``since < e`` and ``until >= s``). A reporter keeps a bounded list of merged intervals
  (``sandfort.domain.loss_intervals``, B210), so a window between two separate losses is not
  touched; the ``since`` of every touching interval joins the reach of ``carried_from``, except
  that of an unreadable stored list (B251, ``UNREADABLE``): it covers every window, so every
  window of that instance is incomplete, and its start is not a time to reach back to;
- d. one of its instances has no ``final`` and ``acked_until - RESEND_TALLY_TOLERANCE_S < e``;
- e. one of its instances Y was first seen at or after ``s`` and has a successor floor: the
  smallest ``acked_until`` of another reporter without ``final`` that was last seen at most
  ``SUCCESSOR_LOOKBACK_S`` before Y's first sight and acknowledged nothing after it. The closer
  asks the database for that floor, once per pass, window and instance. Y's first sight has no
  upper bound: a Y first seen after ``e`` is listed in the bucket only through a body whose tally
  ended inside the window, so it existed then and its predecessor's unreported tail can fall in
  the window, and over-marking is the safe side.

Per-entry ``dropped`` (a client that hung up) is a decision count and never enters these rules.
The rules read the window from the stored bucket key, never from the configured window size.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Protocol

from sandfort.domain.egress_summary import RESEND_TALLY_TOLERANCE_S, Window, window_of
from sandfort.domain.loss_intervals import UNREADABLE_SINCE, LossInterval, touching


class BucketView(Protocol):
    @property
    def lossy(self) -> bool: ...
    @property
    def carried(self) -> int: ...
    @property
    def lost(self) -> int: ...
    @property
    def instances(self) -> Sequence[str]: ...
    @property
    def carried_from(self) -> datetime | None: ...


class ReporterView(Protocol):
    @property
    def acked_until(self) -> datetime: ...
    @property
    def first_seen_at(self) -> datetime: ...
    @property
    def ended_at(self) -> datetime | None: ...
    @property
    def loss_intervals(self) -> Sequence[LossInterval]: ...


@dataclass(frozen=True, slots=True)
class BucketMarks:
    lossy: bool
    carried: int
    lost: int
    instances: Sequence[str]
    carried_from: datetime | None


@dataclass(frozen=True, slots=True)
class InstanceState:
    acked_until: datetime
    first_seen_at: datetime
    ended_at: datetime | None
    loss_intervals: tuple[LossInterval, ...] = ()


def _touching_loss(r: ReporterView, window: Window) -> list[datetime]:
    """The ``since`` of each of the reporter's loss intervals that touches the window (rule c)."""
    return touching(r.loss_intervals, window.start, window.end)


def _silent(r: ReporterView, window: Window) -> bool:
    tolerance = timedelta(seconds=RESEND_TALLY_TOLERANCE_S)
    return r.ended_at is None and r.acked_until - tolerance < window.end


def _successor_floor(
    instance: str, r: ReporterView, window: Window, floors: Mapping[str, datetime | None]
) -> datetime | None:
    floor = floors.get(instance)
    if floor is None or r.first_seen_at < window.start or floor >= r.first_seen_at:
        return None
    return floor


def _marks(
    bucket: BucketView,
    window: Window,
    reporters: Mapping[str, ReporterView],
    floors: Mapping[str, datetime | None],
) -> tuple[bool, list[datetime]]:
    """Whether any rule a to e holds, and the times whose windows the row reaches back to."""
    incomplete = bucket.lossy or bucket.carried > 0 or bucket.lost > 0
    reach: list[datetime] = []
    if bucket.carried_from is not None:
        reach.append(bucket.carried_from)
    for instance in bucket.instances:
        r = reporters.get(instance)
        if r is None:
            incomplete = True
            continue
        losses = _touching_loss(r, window)
        if losses:
            incomplete = True
            reach.extend(since for since in losses if since != UNREADABLE_SINCE)
        if _silent(r, window):
            incomplete = True
            reach.append(r.acked_until)
        floor = _successor_floor(instance, r, window, floors)
        if floor is not None:
            incomplete = True
            reach.append(floor)
    return incomplete, reach


def is_complete(
    bucket: BucketView,
    window: Window,
    reporters: Mapping[str, ReporterView],
    successor_floors: Mapping[str, datetime | None],
) -> bool:
    """True when none of rules a to e holds. ``reporters`` and ``successor_floors`` are keyed by
    instance id. A missing floor means no successor floor."""
    return not _marks(bucket, window, reporters, successor_floors)[0]


def carried_from_for(
    bucket: BucketView,
    window: Window,
    reporters: Mapping[str, ReporterView],
    successor_floors: Mapping[str, datetime | None],
) -> datetime | None:
    """The start of the earliest window that the bucket's carried counts, a touching loss
    interval (c), a silent instance's ``acked_until`` (d) or a successor floor (e) reach back to.
    None when that is not before the bucket's own window."""
    _, reach = _marks(bucket, window, reporters, successor_floors)
    if not reach:
        return None
    size_s = int((window.end - window.start).total_seconds())
    earliest = window_of(min(reach), size_s).start
    return earliest if earliest < window.start else None

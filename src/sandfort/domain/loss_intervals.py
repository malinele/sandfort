"""Loss intervals of one egress reporter (B5, B210): a bounded list of merged intervals.

Stdlib only.

A proxy process reports a loss as a closed interval ``[since, until]``. The reporter row keeps
at most ``MAX_LOSS_INTERVALS`` of them, sorted and pairwise apart:

* intervals that overlap or touch (``next.since <= prev.until``) merge into one;
* past the bound, the two neighbours with the smallest gap merge (the earlier one on a tie),
  until the bound holds. A merge only widens the covered time, never shrinks it, so a window a
  loss touched is still touched afterwards (the safe side: over-marking, never under-marking);
* an interval whose ``until`` is strictly before ``written_through`` touches no unwritten
  bucket, so ``with_loss`` and ``without_written`` drop it.

The stored form is a JSON list of ``[since, until]`` ISO 8601 strings in UTC.

A stored list that does not parse (B251) is read, by ``read_stored``, as ``UNREADABLE``: one
interval that covers every window, so a loss is never hidden and the windows of that reporter
close as incomplete instead of failing. ``from_json`` itself stays strict and raises.
``read_stored_text`` does the same for the column read as text, so SQLite text that is not
JSON at all is read as ``UNREADABLE`` too.
"""

import json
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from typing import NamedTuple

MAX_LOSS_INTERVALS = 8
_FORMAT_MESSAGE = "a loss interval holds two ISO 8601 strings"


class LossInterval(NamedTuple):
    since: datetime
    until: datetime


Intervals = tuple[LossInterval, ...]

# What an unreadable stored list is read as: the whole representable time line.
UNREADABLE_SINCE = datetime(1, 1, 1, tzinfo=UTC)
UNREADABLE_UNTIL = datetime(9999, 12, 31, 23, 59, 59, 999999, tzinfo=UTC)
UNREADABLE: Intervals = (LossInterval(UNREADABLE_SINCE, UNREADABLE_UNTIL),)


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def interval(since: datetime, until: datetime) -> LossInterval:
    """An interval in UTC; a reversed pair is turned around so it covers both ends."""
    a, b = _utc(since), _utc(until)
    return LossInterval(min(a, b), max(a, b))


def merged(intervals: Iterable[LossInterval]) -> Intervals:
    """Sorted, with every overlapping or touching pair joined."""
    out: list[LossInterval] = []
    for current in sorted(intervals):
        if out and current.since <= out[-1].until:
            last = out[-1]
            out[-1] = LossInterval(last.since, max(last.until, current.until))
        else:
            out.append(current)
    return tuple(out)


def bounded(intervals: Iterable[LossInterval], limit: int = MAX_LOSS_INTERVALS) -> Intervals:
    """``merged`` intervals, then the closest neighbours joined until at most ``limit`` remain."""
    if limit < 1:
        raise ValueError("the bound must be at least 1")
    out = list(merged(intervals))
    while len(out) > limit:
        gaps = [out[i + 1].since - out[i].until for i in range(len(out) - 1)]
        i = gaps.index(min(gaps))
        out[i : i + 2] = [LossInterval(out[i].since, max(out[i].until, out[i + 1].until))]
    return tuple(out)


def without_written(intervals: Iterable[LossInterval], written_through: datetime) -> Intervals:
    """The intervals whose ``until`` is at or after ``written_through``."""
    floor = _utc(written_through)
    return tuple(item for item in intervals if item.until >= floor)


def with_loss(
    stored: Iterable[LossInterval],
    since: datetime,
    until: datetime,
    written_through: datetime,
    limit: int = MAX_LOSS_INTERVALS,
) -> Intervals:
    """The stored intervals without those behind ``written_through``, plus ``[since, until]``."""
    kept = without_written(stored, written_through)
    return bounded((*kept, interval(since, until)), limit)


def touching(intervals: Iterable[LossInterval], start: datetime, end: datetime) -> list[datetime]:
    """The ``since`` of each interval that touches the window ``[start, end)``
    (``since < end`` and ``until >= start``, rule c)."""
    return [item.since for item in intervals if item.since < end and item.until >= start]


def to_json(intervals: Iterable[LossInterval]) -> list[list[str]]:
    return [[_utc(a).isoformat(), _utc(b).isoformat()] for a, b in intervals]


def _parse(text: object) -> datetime:
    if not isinstance(text, str):
        raise ValueError(_FORMAT_MESSAGE)
    try:
        return datetime.fromisoformat(text)
    except ValueError:  # the message of fromisoformat quotes the value
        raise ValueError(_FORMAT_MESSAGE) from None


def from_json(value: object) -> Intervals:
    """Parse the stored list; the result is merged and bounded again. A malformed value raises
    ``ValueError``, and its message never holds the stored text (the column is written only by
    ``to_json``, so a list of more than ``MAX_LOSS_INTERVALS`` items or an inverted pair is
    malformed too)."""
    if value is None:
        return ()
    if not isinstance(value, Sequence) or isinstance(value, str | bytes):
        raise ValueError("loss intervals must be a list")
    if len(value) > MAX_LOSS_INTERVALS:
        raise ValueError("loss intervals hold more items than the bound")
    parsed: list[LossInterval] = []
    for item in value:
        if not isinstance(item, Sequence) or isinstance(item, str | bytes) or len(item) != 2:
            raise ValueError("a loss interval must be a pair")
        since, until = _parse(item[0]), _parse(item[1])
        try:
            if _utc(since) > _utc(until):
                raise ValueError("a loss interval ends before it starts")
            parsed.append(interval(since, until))
        except OverflowError:
            raise ValueError("a loss interval is out of range") from None
    return bounded(parsed)


def read_stored(value: object) -> tuple[Intervals, str | None]:
    """The intervals of a stored value and None, or ``UNREADABLE`` and the reason (no stored
    text in it) when the value does not parse. Never raises for a malformed value."""
    try:
        return from_json(value), None
    except ValueError as exc:
        return UNREADABLE, str(exc)


def read_stored_text(value: str | None) -> tuple[Intervals, str | None]:
    """``read_stored`` of the column read as text. Text that is not JSON is ``UNREADABLE`` with a
    fixed reason (SQLite keeps any text in a JSON column, Postgres refuses it on write)."""
    if value is None:
        return (), None
    try:
        parsed = json.loads(value)
    except (ValueError, RecursionError):
        return UNREADABLE, "stored loss intervals are not valid JSON"
    return read_stored(parsed)

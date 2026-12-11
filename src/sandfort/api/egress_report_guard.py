"""Per-process limits of the egress report route (B5 phase 2b, design note 2 and 4.3).

``Places`` counts the body reads (``BODY_READ_LIMIT``) and the applies (``VERIFIED_LIMIT``) in
progress; a request that finds no place gets an unsigned 503 the proxy resends. ``SeenHeaders``
remembers the MAC of every verified request header for ``SEEN_HEADER_S`` so that a replayed
header is refused before a body byte is read. A full set drops its oldest entry and never
refuses, so a flood of fresh headers cannot lock an honest proxy out. ``MinuteLog`` writes at
most one line per minute per kind, naming at most 20 entries and the total since the last line,
with no state per name. A held tail is written by a timer when the minute ends. Everything here
lives in one ``ReportGuard`` per app (``report_guard(app)``).
"""

import asyncio
import logging
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable
from typing import Any

from sandfort.domain.egress_summary import (
    BODY_READ_LIMIT,
    SEEN_HEADER_MAX,
    SEEN_HEADER_S,
    VERIFIED_LIMIT,
)

log = logging.getLogger(__name__)

LOG_INTERVAL_S = 60.0
MAX_NAMED = 20
_GUARD_ATTR = "egress_report_guard"

Clock = Callable[[], float]


class Places:
    """A counter of places in use; ``try_take`` never waits."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.in_use = 0

    def try_take(self) -> bool:
        if self.in_use >= self.limit:
            return False
        self.in_use += 1
        return True

    def give_back(self) -> None:
        if self.in_use <= 0:
            raise RuntimeError("a report place was given back without being taken")
        self.in_use -= 1


class SeenHeaders:
    """An LRU of request MACs, each kept ``SEEN_HEADER_S`` seconds (65 s inclusive)."""

    def __init__(self, clock: Clock = time.monotonic, max_entries: int = SEEN_HEADER_MAX) -> None:
        self.max_entries = max_entries
        self._clock = clock
        self._entries: OrderedDict[bytes, float] = OrderedDict()

    def _expire(self, now: float) -> None:
        while self._entries:
            oldest, at = next(iter(self._entries.items()))
            if now - at <= SEEN_HEADER_S:
                return
            del self._entries[oldest]

    def admit(self, mac: bytes) -> bool:
        """True and remembered when ``mac`` is new; False when it was seen."""
        now = self._clock()
        self._expire(now)
        if mac in self._entries:
            return False
        while len(self._entries) >= self.max_entries:
            self._entries.popitem(last=False)
        self._entries[mac] = now
        return True

    def __contains__(self, mac: object) -> bool:
        return mac in self._entries

    def __len__(self) -> int:
        return len(self._entries)


class MinuteLog:
    """At most one WARNING line per minute: the total since the last line and up to 20 names.

    A note that arrives inside the interval is held, and one ``call_later`` timer writes it when
    the interval ends, so the tail of a burst is on record even when no further note comes.
    Without a running event loop (a sync caller) no timer can be armed and a held note waits for
    the next note after the interval. The timer never raises into the loop.
    """

    def __init__(self, what: str, clock: Clock = time.monotonic) -> None:
        self._what = what
        self._clock = clock
        self._next_at: float | None = None
        self._total = 0
        self._timer: asyncio.TimerHandle | None = None
        self.pending: list[str] = []

    def note(self, name: str | None = None) -> None:
        self.note_all(() if name is None else (name,), count=1)

    def note_all(self, names: Iterable[str], count: int | None = None) -> None:
        listed = list(names)
        self._total += len(listed) if count is None else count
        room = MAX_NAMED - len(self.pending)
        if room > 0:
            self.pending.extend(listed[:room])
        now = self._clock()
        if self._next_at is None or now >= self._next_at:
            self._write(now)
        else:
            self._arm(self._next_at - now)

    def _arm(self, delay: float) -> None:
        if self._timer is not None:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return  # no loop: the next note after the interval writes it
        self._timer = loop.call_later(max(delay, 0.0), self._on_timer)

    def _on_timer(self) -> None:
        self._timer = None
        try:
            self._write(self._clock())
        except Exception:  # a failing log handler must not reach the event loop
            self._total, self.pending = 0, []

    def _write(self, now: float) -> None:
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        if self._total == 0:
            return
        total, named = self._total, f": {', '.join(self.pending)}" if self.pending else ""
        self._next_at = now + LOG_INTERVAL_S
        self._total, self.pending = 0, []
        log.warning("%s since the last line, total %d%s", self._what, total, named)


class ReportGuard:
    def __init__(self, clock: Clock = time.monotonic) -> None:
        self.body_reads = Places(BODY_READ_LIMIT)
        self.applies = Places(VERIFIED_LIMIT)
        self.seen = SeenHeaders(clock)
        self.refused = MinuteLog("egress report requests refused", clock)
        self.ignored = MinuteLog("egress report sandbox ids ignored", clock)
        self.rejected = MinuteLog("egress report bodies refused after the MAC check", clock)
        self.losses = MinuteLog("egress report losses stored", clock)


def report_guard(app: Any) -> ReportGuard:
    """The app's one guard, made on first use."""
    guard = getattr(app.state, _GUARD_ATTR, None)
    if not isinstance(guard, ReportGuard):
        guard = ReportGuard()
        setattr(app.state, _GUARD_ATTR, guard)
    return guard

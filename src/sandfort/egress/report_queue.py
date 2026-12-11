"""The report queue of the egress proxy (backlog B5 phase 4, docs/egress-v2-design.md 16.4).

Pure and synchronous: no I/O, no clock of its own, no settings. A sealed tally becomes one or
more ``Body`` values of at most ``MAX_ENTRIES`` entries and ``MAX_BODY_BYTES`` encoded (halved
until the worst-case encoding fits). Waiting bodies hold at most ``MAX_WAITING_ENTRIES`` entries,
and an overflow discards the oldest waiting body into the ``LostLedger`` per sandbox, never the
body in flight. A body takes its seq at first send (the last acknowledged seq plus one) and keeps
it, unchanged, until ``resolved``, ``rejected``, ``conflicted`` or ``drop_in_flight``.

An entry outside a wire limit (a count above ``MAX_COUNT``, more than ``MAX_CLASSES`` classes, a
class name outside the pattern or denied counts adding up past ``MAX_COUNT``) is replaced by a
lost-only entry with its total (up to ``MAX_COUNT``, the rest in the ledger), and a sandbox id
the wire cannot carry goes to ``unattributed_lost``. Nothing is silently dropped.

The ledger keeps the earliest tally start of every decision it holds (``origin``), so
``lost_age_s`` reaches back to where they were counted. It goes out as a lost-only body of its
own, ahead of every waiting body, with ``span_s`` 0 and a tally end fixed at first send: the
later of the last acknowledged tally end and the tally start of the oldest waiting body (or the
send time when nothing waits). It is never folded into a sealed tally. A heartbeat (an empty
body) is queued only for an empty tally while nothing waits, nothing is in flight and the ledger
is empty.
"""

import math
import re
from collections import deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Final

from sandfort.egress.report_wire import (
    MAX_BODY_BYTES,
    MAX_CLASSES,
    MAX_COUNT,
    MAX_ENTRIES,
    MAX_ID_CHARS,
    MAX_SEQ,
    Report,
    ReportEntry,
    ReportWireError,
    encode_report,
)
from sandfort.egress.summary import SandboxCounts, TallySnapshot

MAX_WAITING_ENTRIES: Final = 65536
MAX_LEDGER_IDS: Final = 65536

_ID = re.compile(rf"[A-Za-z0-9_-]{{1,{MAX_ID_CHARS}}}")
_CLASS = re.compile(r"[a-z_]{1,32}")
_WORST_TEXT = "W" * 64  # the longest nonce and instance id the wire accepts


@dataclass(frozen=True, slots=True)
class Body:
    """One report body before its seq, nonce and ages. Times are the proxy monotonic clock."""

    entries: tuple[ReportEntry, ...] = ()
    unattributed_lost: int = 0
    tally_start: float = 0.0
    tally_end: float = 0.0
    loss_origin: float | None = None  # the earliest tally start of a loss this body reports
    final: bool = False

    @property
    def reports_loss(self) -> bool:
        return self.unattributed_lost > 0 or any(entry.lost for entry in self.entries)

    @property
    def origin(self) -> float:
        start = self.tally_start
        return start if self.loss_origin is None else min(start, self.loss_origin)


def _clamp(value: float) -> int:
    return min(max(int(value), 0), MAX_COUNT)


def build_report(body: Body, seq: int, *, instance: str, nonce: str, now: float) -> Report:
    """The wire report of ``body`` sent at ``now``; ``lost_age_s`` is at least 1 with a loss."""
    lost_age = max(1, _clamp(math.ceil(now - body.origin))) if body.reports_loss else 0
    return Report(
        nonce=nonce,
        instance=instance,
        seq=seq,
        final=body.final,
        span_s=_clamp(math.ceil(body.tally_end - body.tally_start)),
        age_s=_clamp(math.floor(now - body.tally_end)),
        unattributed_lost=body.unattributed_lost,
        lost_age_s=lost_age,
        sandboxes=body.entries,
    )


def _entry_total(entry: ReportEntry) -> int:
    return entry.allowed + entry.dropped + sum(entry.denied.values()) + entry.lost


def _fits(counts: SandboxCounts) -> bool:
    denied = counts.denied
    return (
        counts.allowed <= MAX_COUNT
        and counts.dropped <= MAX_COUNT
        and len(denied) <= MAX_CLASSES
        and all(_CLASS.fullmatch(name) and 0 <= n <= MAX_COUNT for name, n in denied.items())
        and sum(denied.values()) <= MAX_COUNT
    )


def _fits_body(entries: tuple[ReportEntry, ...]) -> bool:
    """Whether ``entries`` fit one body even with the longest header values the wire allows."""
    worst = Report(_WORST_TEXT, _WORST_TEXT, MAX_SEQ, True, MAX_COUNT, MAX_COUNT, MAX_COUNT,
                   MAX_COUNT, entries)  # fmt: skip
    try:
        return len(encode_report(worst)) <= MAX_BODY_BYTES
    except ReportWireError:  # encode_report parses its output and refuses an oversized body
        return False


class LostLedger:
    """Decisions that could not be reported per tally: per sandbox, else ``unattributed``."""

    def __init__(self, max_ids: int = MAX_LEDGER_IDS) -> None:
        self._max_ids = max_ids
        self._counts: dict[str, int] = {}
        self._unattributed = 0
        self._origin: float | None = None

    @property
    def counts(self) -> dict[str, int]:
        return dict(self._counts)

    @property
    def unattributed(self) -> int:
        return self._unattributed

    @property
    def origin(self) -> float | None:
        return self._origin

    @property
    def empty(self) -> bool:
        return not self._counts and self._unattributed == 0

    def add(self, sandbox_id: str, decisions: int, *, origin: float) -> None:
        if decisions <= 0:
            return
        if sandbox_id not in self._counts and len(self._counts) >= self._max_ids:
            self.add_unattributed(decisions, origin=origin)
            return
        self._counts[sandbox_id] = self._counts.get(sandbox_id, 0) + decisions
        self._note(origin)

    def add_unattributed(self, decisions: int, *, origin: float) -> None:
        if decisions > 0:
            self._unattributed += decisions
            self._note(origin)

    def take(self) -> tuple[tuple[ReportEntry, ...], int, float | None]:
        """One ledger body's worth: up to ``MAX_ENTRIES`` ids, every count capped at the wire."""
        origin, entries = self._origin, []
        for sandbox_id in list(self._counts)[:MAX_ENTRIES]:
            part = min(self._counts[sandbox_id], MAX_COUNT)
            entries.append(ReportEntry(sandbox_id, 0, 0, {}, part))
            rest = self._counts[sandbox_id] - part
            if rest:
                self._counts[sandbox_id] = rest
            else:
                del self._counts[sandbox_id]
        unattributed = min(self._unattributed, MAX_COUNT)
        self._unattributed -= unattributed
        if self.empty:
            self._origin = None
        return tuple(entries), unattributed, origin

    def _note(self, origin: float) -> None:
        self._origin = origin if self._origin is None else min(self._origin, origin)


class ReportQueue:
    """Waiting bodies, the body in flight with its seq, and the lost ledger."""

    def __init__(
        self,
        *,
        max_waiting_entries: int = MAX_WAITING_ENTRIES,
        max_ledger_ids: int = MAX_LEDGER_IDS,
        on_lost: Callable[[int], None] | None = None,
    ) -> None:
        self.ledger = LostLedger(max_ledger_ids)
        self._max_waiting = max_waiting_entries
        self._on_lost = on_lost
        self._waiting: deque[Body] = deque()
        self._in_flight: Body | None = None
        self._seq = 0
        self._acked_seq = 0
        self._acked_end: float | None = None

    @property
    def waiting(self) -> tuple[Body, ...]:
        return tuple(self._waiting)

    @property
    def waiting_entries(self) -> int:
        return sum(len(body.entries) for body in self._waiting)

    @property
    def in_flight(self) -> Body | None:
        return self._in_flight

    @property
    def acked_seq(self) -> int:
        return self._acked_seq

    @property
    def acked_tally_end(self) -> float | None:
        return self._acked_end

    @property
    def empty(self) -> bool:
        return not self._waiting and self._in_flight is None and self.ledger.empty

    def add_tally(self, snapshot: TallySnapshot, *, heartbeat: bool = True) -> None:
        """Queue a sealed tally; an empty one is a heartbeat only when nothing else is pending."""
        start = snapshot.started_at
        end = start if snapshot.sealed_at is None else snapshot.sealed_at
        self._lose_unattributed(snapshot.unattributed_lost, start)
        entries, replaced = self._sanitised(snapshot.sandboxes, start)
        if not entries:
            if heartbeat and self.empty:
                self._waiting.append(Body((), 0, start, end))
            return
        for chunk in _chunks(entries):
            loss = start if replaced and any(entry.lost for entry in chunk) else None
            self._waiting.append(Body(chunk, 0, start, end, loss))
        while self.waiting_entries > self._max_waiting:
            self._discard(self._waiting.popleft())

    def to_ledger(self, snapshot: TallySnapshot) -> None:
        """A sealed tally in the reject state: every decision goes to the ledger per sandbox."""
        start = snapshot.started_at
        self._lose_unattributed(snapshot.unattributed_lost, start)
        for sandbox_id, counts in snapshot.sandboxes.items():
            self._lose(sandbox_id, counts.total, start)

    def add_final(self, tally_end: float, final: bool) -> None:
        """The final heartbeat of a stop: an empty body that names whether it is final."""
        self._waiting.append(Body((), 0, tally_end, tally_end, None, final))

    def next(self, now: float) -> tuple[Body, int] | None:
        """The body to send and its seq: the one in flight, else the ledger, else the oldest."""
        if self._in_flight is None:
            if not self.ledger.empty:
                self._in_flight = self._ledger_body(now)
            elif self._waiting:
                self._in_flight = self._waiting.popleft()
            else:
                return None
            self._seq = self._acked_seq + 1
        return self._in_flight, self._seq

    def resolved(self) -> None:
        """The body in flight was acknowledged (applied or a resend)."""
        body = self._take_in_flight()
        self._acked_seq = self._seq
        end = body.tally_end
        self._acked_end = end if self._acked_end is None else max(self._acked_end, end)

    def rejected(self) -> None:
        """A signed reject: the whole body becomes ``unattributed_lost``, the seq stays."""
        body = self._take_in_flight()
        self._count_lost(body)
        total = body.unattributed_lost + sum(_entry_total(entry) for entry in body.entries)
        self.ledger.add_unattributed(total, origin=body.origin)

    def drop_in_flight(self) -> None:
        """A body the wire cannot encode: handled like a reject."""
        self.rejected()

    def conflicted(self) -> None:
        """A signed conflict: the body's decisions go to the ledger per sandbox."""
        body = self._take_in_flight()
        self._count_lost(body)
        self.ledger.add_unattributed(body.unattributed_lost, origin=body.origin)
        for entry in body.entries:
            self._to_ledger(entry.sandbox_id, _entry_total(entry), body.origin)

    def restart_seq(self) -> None:
        """A new instance: seq starts at 1 again and nothing is acknowledged under it yet."""
        self._acked_seq, self._acked_end = 0, None

    def _take_in_flight(self) -> Body:
        body = self._in_flight
        if body is None:
            raise RuntimeError("no report body is in flight")
        self._in_flight = None
        return body

    def _ledger_body(self, now: float) -> Body:
        entries, unattributed, origin = self.ledger.take()
        end = self._waiting[0].tally_start if self._waiting else now
        if self._acked_end is not None:
            end = max(end, self._acked_end)
        return Body(entries, unattributed, end, end, origin)

    def _discard(self, body: Body) -> None:
        self._count_lost(body)
        for entry in body.entries:
            self._to_ledger(entry.sandbox_id, _entry_total(entry), body.origin)

    def _sanitised(
        self, sandboxes: Mapping[str, SandboxCounts], start: float
    ) -> tuple[list[ReportEntry], bool]:
        entries: list[ReportEntry] = []
        replaced = False
        for sandbox_id, counts in sandboxes.items():
            if _ID.fullmatch(sandbox_id) is None:
                self._lose_unattributed(counts.total, start)
            elif _fits(counts):
                entries.append(ReportEntry(sandbox_id, counts.allowed, counts.dropped,
                                           dict(counts.denied)))  # fmt: skip
            elif counts.total > 0:
                part = min(counts.total, MAX_COUNT)
                entries.append(ReportEntry(sandbox_id, 0, 0, {}, part))
                self._notify(counts.total)
                self.ledger.add(sandbox_id, counts.total - part, origin=start)
                replaced = True
        return entries, replaced

    def _lose(self, sandbox_id: str, decisions: int, origin: float) -> None:
        self._notify(decisions)
        self._to_ledger(sandbox_id, decisions, origin)

    def _lose_unattributed(self, decisions: int, origin: float) -> None:
        self._notify(decisions)
        self.ledger.add_unattributed(decisions, origin=origin)

    def _to_ledger(self, sandbox_id: str, decisions: int, origin: float) -> None:
        if _ID.fullmatch(sandbox_id) is None:
            self.ledger.add_unattributed(decisions, origin=origin)
        else:
            self.ledger.add(sandbox_id, decisions, origin=origin)

    def _count_lost(self, body: Body) -> None:
        """Count decisions that become lost now (a lost count is not counted twice)."""
        self._notify(sum(_entry_total(entry) - entry.lost for entry in body.entries))

    def _notify(self, decisions: int) -> None:
        if decisions > 0 and self._on_lost is not None:
            self._on_lost(decisions)


def _chunks(entries: list[ReportEntry]) -> Iterable[tuple[ReportEntry, ...]]:
    """Slices of at most ``MAX_ENTRIES`` whose worst-case encoding fits ``MAX_BODY_BYTES``."""
    index = 0
    while index < len(entries):
        size = min(MAX_ENTRIES, len(entries) - index)
        chunk = tuple(entries[index : index + size])
        while size > 1 and not _fits_body(chunk):
            size //= 2
            chunk = chunk[:size]
        yield chunk
        index += size

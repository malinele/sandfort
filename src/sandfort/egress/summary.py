"""Per-sandbox decision tally of the egress proxy (backlog B5, docs/egress-v2-design.md 16.2).

``EgressTally`` sits where ``EgressMetrics`` was called: every allow, refusal and drop is forwarded
to the B21 counters first and unchanged, then counted per sandbox. A count belongs to a sandbox
only after its credential verified, which is exactly when ``Seen.sandbox_id`` is not ``"-"``: a
bad token whose username is a real sandbox id never sets it, so it adds nothing to that sandbox.
The classes in ``NODE_LEVEL_CLASSES`` are never per sandbox, whatever ``Seen`` holds.

The table is an LRU of at most ``max_sandboxes`` entries (the policy cache bound of section 5.2 by
default). A sandbox pushed out is counted once into ``unattributed_lost``, with all its decisions,
so the loss is visible instead of silent. A fault while counting adds 1 to it as well.

``seal()`` returns the open tally as a ``TallySnapshot`` and starts a new one in one synchronous
call, so no decision is lost or counted twice between the copy and the reset. The snapshot
carries the monotonic start and seal time of its tally (the report client's lost ledger needs the
start), and the next tally starts at that seal time. ``counted_since_seal`` says whether anything
entered the open tally since the last seal. ``freeze()`` is for the proxy stop: after it, a count
that would enter a tally enters none and adds 1 to ``stop_late`` instead. Nothing in this module
sends anything.

Counting is synchronous and never raises: a failing tally is counted in ``failures`` and logged
once, and the B21 counters and the connection are unaffected.
"""

import logging
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Final

from sandfort.egress.admission import Seen
from sandfort.egress.metrics import EgressMetrics, classify, closed_early
from sandfort.egress.relay import Deny

NODE_LEVEL_CLASSES: Final = frozenset({"credential", "method", "cap_source", "cap_global"})
DEFAULT_MAX_SANDBOXES: Final = 65536
NO_SANDBOX: Final = "-"  # Seen.sandbox_id until a credential verified

_log = logging.getLogger("sandfort.egress")


@dataclass(frozen=True, slots=True)
class SandboxCounts:
    """Decisions counted for one sandbox. ``denied`` maps a B21 reason class to its count."""

    allowed: int
    dropped: int
    denied: Mapping[str, int]

    @property
    def total(self) -> int:
        return self.allowed + self.dropped + sum(self.denied.values())


@dataclass(frozen=True, slots=True)
class TallySnapshot:
    """A copy of a tally.

    ``unattributed_lost`` counts decisions the tally could not keep per sandbox (LRU evictions
    and faults). ``started_at`` is the monotonic time the tally started. ``sealed_at`` is the
    monotonic seal time for ``seal()`` and ``None`` for a ``snapshot()`` peek.
    """

    sandboxes: Mapping[str, SandboxCounts]
    unattributed_lost: int
    started_at: float
    sealed_at: float | None


@dataclass(slots=True)
class _Entry:
    allowed: int = 0
    dropped: int = 0
    denied: dict[str, int] = field(default_factory=dict)

    def total(self) -> int:
        return self.allowed + self.dropped + sum(self.denied.values())


def _copy(entries: Mapping[str, _Entry]) -> dict[str, SandboxCounts]:
    return {
        sandbox_id: SandboxCounts(entry.allowed, entry.dropped, dict(entry.denied))
        for sandbox_id, entry in entries.items()
    }


class EgressTally:
    """B21 counters plus the per-sandbox counts. Every method is synchronous and never raises."""

    def __init__(
        self,
        metrics: EgressMetrics,
        *,
        max_sandboxes: int = DEFAULT_MAX_SANDBOXES,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_sandboxes < 1:
            raise ValueError("max_sandboxes must be at least 1")
        self.metrics = metrics
        self.failures = 0
        self.stop_late = 0  # counts after freeze(): they entered no tally
        self._max = max_sandboxes
        self._clock = clock
        self._entries: OrderedDict[str, _Entry] = OrderedDict()
        self._unattributed = 0
        self._counted = False
        self._frozen = False
        self._started_at = clock()

    @property
    def started_at(self) -> float:
        """Monotonic start time of the open tally."""
        return self._started_at

    @property
    def counted_since_seal(self) -> bool:
        """True when a decision entered the open tally or its unattributed count since the seal."""
        return self._counted

    def allowed(self, seen: Seen) -> None:
        """Count a tunnel that was admitted (the 200 is about to be written)."""
        self.metrics.allowed()
        self._count(seen, "allowed", "")

    def denied(self, deny: Deny, seen: Seen) -> None:
        """Count a refusal. A client that hung up before a full request is a drop, as in B21."""
        self.metrics.denied(deny)
        if closed_early(deny):
            self._count(seen, "dropped", "")
            return
        reason_class = classify(deny)
        if reason_class not in NODE_LEVEL_CLASSES:
            self._count(seen, "denied", reason_class)

    def dropped(self, seen: Seen) -> None:
        """Count a connection that broke before any answer. A tunnel ending is not a decision."""
        admitted = seen.tunnel is not None
        self.metrics.dropped(admitted=admitted)
        if not admitted:
            self._count(seen, "dropped", "")

    def snapshot(self) -> TallySnapshot:
        """A copy of the open tally now, without sealing it. Later counting does not change it."""
        return TallySnapshot(
            sandboxes=_copy(self._entries),
            unattributed_lost=self._unattributed,
            started_at=self._started_at,
            sealed_at=None,
        )

    def seal(self) -> TallySnapshot:
        """Return the open tally and start a new one at the seal time, in one synchronous call."""
        sealed_at = self._clock()
        entries, self._entries = self._entries, OrderedDict()
        unattributed, self._unattributed = self._unattributed, 0
        started_at, self._started_at = self._started_at, sealed_at
        self._counted = False
        return TallySnapshot(_copy(entries), unattributed, started_at, sealed_at)

    def freeze(self) -> None:
        """From now on a count enters no tally and adds 1 to ``stop_late`` (the proxy stop)."""
        self._frozen = True

    def freeze_and_seal(self) -> TallySnapshot:
        """The stop seal: ``seal()`` and ``freeze()`` in one synchronous call, no await between.

        Every decision counted before this call is in the returned snapshot, a decision counted
        while it runs is either in the snapshot or in ``stop_late``, and every later one is in
        ``stop_late``.
        """
        snapshot = self.seal()
        self.freeze()
        return snapshot

    def _count(self, seen: Seen, kind: str, reason_class: str) -> None:
        if seen.sandbox_id == NO_SANDBOX:
            return
        if self._frozen:
            self.stop_late += 1
            return
        self._counted = True
        try:
            self._add(seen.sandbox_id, kind, reason_class)
        except Exception as exc:
            self._failed(exc)

    def _add(self, sandbox_id: str, kind: str, reason_class: str) -> None:
        entry = self._entries.get(sandbox_id)
        if entry is None:
            if len(self._entries) >= self._max:
                _, oldest = self._entries.popitem(last=False)
                self._unattributed += oldest.total()
            entry = self._entries[sandbox_id] = _Entry()
        else:
            self._entries.move_to_end(sandbox_id)
        if kind == "allowed":
            entry.allowed += 1
        elif kind == "dropped":
            entry.dropped += 1
        else:
            entry.denied[reason_class] = entry.denied.get(reason_class, 0) + 1

    def _failed(self, exc: Exception) -> None:
        self.failures += 1
        self._unattributed += 1
        if self.failures == 1:
            _log.warning("egress tally failed, counts are incomplete: %s", type(exc).__name__)

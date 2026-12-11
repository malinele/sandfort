"""B5 phase 4 groundwork (design note 4.2, decision 28): sealing and freezing the proxy tally.

``EgressTally.seal()`` returns the open tally and starts a new one in one synchronous call, the
unattributed count included. The snapshot carries the monotonic start and seal times of its
tally. A fault while counting adds 1 to the unattributed count. ``freeze()`` keeps every later
count out of every tally and counts it as stop-late instead. Hermetic, no I/O.
"""

import pytest

from sandfort.egress.admission import Seen
from sandfort.egress.metrics import DECISIONS_TOTAL, EgressMetrics
from sandfort.egress.relay import Deny
from sandfort.egress.summary import EgressTally, SandboxCounts, TallySnapshot

ALLOWLIST = Deny(403, "Forbidden", "host is not in the allowlist")


class _Clock:
    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


def _tally(clock: _Clock, max_sandboxes: int = 8) -> EgressTally:
    return EgressTally(EgressMetrics(), max_sandboxes=max_sandboxes, clock=clock)


def _seen(sandbox_id: str = "sbx_one") -> Seen:
    return Seen(sandbox_id=sandbox_id)


def test_seal_returns_the_counts_and_starts_an_empty_tally() -> None:
    tally = _tally(_Clock())
    tally.allowed(_seen())
    tally.denied(ALLOWLIST, _seen())

    sealed = tally.seal()

    assert sealed.sandboxes == {"sbx_one": SandboxCounts(1, 0, {"allowlist": 1})}
    after = tally.seal()
    assert after.sandboxes == {}
    assert after.unattributed_lost == 0


def test_seal_resets_the_unattributed_count() -> None:
    tally = _tally(_Clock(), max_sandboxes=1)
    tally.allowed(_seen("sbx_a"))
    tally.allowed(_seen("sbx_b"))  # evicts a

    assert tally.seal().unattributed_lost == 1
    assert tally.seal().unattributed_lost == 0


def test_the_snapshot_carries_start_and_seal_times_in_order() -> None:
    clock = _Clock(100.0)
    tally = _tally(clock)
    assert tally.started_at == 100.0
    clock.now = 160.0

    first = tally.seal()
    clock.now = 220.5
    second = tally.seal()

    assert (first.started_at, first.sealed_at) == (100.0, 160.0)
    assert (second.started_at, second.sealed_at) == (160.0, 220.5)
    assert tally.started_at == 220.5
    for snapshot in (first, second):
        assert snapshot.started_at <= snapshot.sealed_at


def test_the_new_start_is_the_previous_seal_never_earlier() -> None:
    clock = _Clock(0.0)
    tally = _tally(clock)
    previous = None
    for step in (5.0, 5.0, 17.25, 300.0):
        clock.now += step
        snapshot = tally.seal()
        if previous is not None:
            assert snapshot.started_at == previous.sealed_at
        previous = snapshot


def test_a_count_made_while_sealing_is_counted_exactly_once() -> None:
    clock = _Clock(0.0)
    tally = _tally(clock)
    tally.allowed(_seen())
    reads = 0

    def reentrant() -> float:
        nonlocal reads
        reads += 1
        if reads == 1:  # a decision counted while the first seal reads the clock
            tally.allowed(_seen())
        return float(reads)

    tally._clock = reentrant
    first = tally.seal()
    second = tally.seal()

    empty = SandboxCounts(0, 0, {})
    total = sum(s.sandboxes.get("sbx_one", empty).allowed for s in (first, second))
    assert reads == 2
    assert total == 2


def test_seal_returns_a_copy_that_later_counts_do_not_change() -> None:
    tally = _tally(_Clock())
    tally.denied(ALLOWLIST, _seen())
    sealed = tally.seal()

    tally.denied(ALLOWLIST, _seen())

    assert sealed.sandboxes["sbx_one"].denied == {"allowlist": 1}


def test_counted_since_seal_follows_counts_and_seals() -> None:
    tally = _tally(_Clock())
    assert not tally.counted_since_seal

    tally.allowed(_seen())
    assert tally.counted_since_seal

    tally.seal()
    assert not tally.counted_since_seal

    tally.denied(ALLOWLIST, _seen())
    assert tally.counted_since_seal


def test_a_decision_without_a_sandbox_is_not_counted_since_seal() -> None:
    tally = _tally(_Clock())

    tally.allowed(Seen())

    assert not tally.counted_since_seal


def test_a_tally_fault_adds_one_to_the_unattributed_count(monkeypatch: pytest.MonkeyPatch) -> None:
    tally = _tally(_Clock())

    def _boom(*args: object) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(tally, "_add", _boom)
    tally.allowed(_seen())
    tally.dropped(_seen())

    assert tally.failures == 2
    assert tally.counted_since_seal
    sealed = tally.seal()
    assert sealed.unattributed_lost == 2
    assert sealed.sandboxes == {}


def test_freeze_keeps_later_counts_out_of_every_tally() -> None:
    clock = _Clock()
    tally = _tally(clock)
    tally.allowed(_seen())
    assert tally.stop_late == 0

    tally.freeze()
    tally.allowed(_seen())
    tally.denied(ALLOWLIST, _seen("sbx_two"))
    tally.dropped(_seen())

    assert tally.stop_late == 3
    sealed = tally.seal()
    assert sealed.sandboxes == {"sbx_one": SandboxCounts(1, 0, {})}
    tally.allowed(_seen())
    assert tally.seal().sandboxes == {}
    assert tally.stop_late == 4


def test_freeze_and_seal_is_one_call_that_returns_the_last_tally() -> None:
    clock = _Clock(10.0)
    tally = _tally(clock)
    tally.allowed(_seen())
    clock.now = 25.0

    sealed = tally.freeze_and_seal()
    tally.allowed(_seen())

    assert sealed.sandboxes == {"sbx_one": SandboxCounts(1, 0, {})}
    assert (sealed.started_at, sealed.sealed_at) == (10.0, 25.0)
    assert tally.stop_late == 1
    assert not tally.counted_since_seal
    assert tally.seal().sandboxes == {}


def test_freeze_and_seal_leaves_no_gap_for_a_count() -> None:
    clock = _Clock(0.0)
    tally = _tally(clock)

    def counting_clock() -> float:  # a decision counted while the stop seal reads the clock
        tally.allowed(_seen())
        return 5.0

    tally._clock = counting_clock
    sealed = tally.freeze_and_seal()

    assert sealed.sandboxes.get("sbx_one", SandboxCounts(0, 0, {})).allowed + tally.stop_late == 1


def test_after_freeze_a_count_without_a_sandbox_is_not_stop_late() -> None:
    tally = _tally(_Clock())
    tally.freeze()

    tally.allowed(Seen())

    assert tally.stop_late == 0


def test_freeze_does_not_touch_the_b21_counters() -> None:
    tally = _tally(_Clock())
    tally.freeze()

    tally.allowed(_seen())

    labels = {"decision": "allow", "status": "200", "reason_class": "allowed"}
    assert tally.metrics.value(DECISIONS_TOTAL, labels) == 1.0


def test_snapshot_is_a_peek_without_a_seal_time() -> None:
    clock = _Clock(10.0)
    tally = _tally(clock)
    tally.allowed(_seen())
    clock.now = 50.0

    peek = tally.snapshot()

    assert peek == TallySnapshot(
        sandboxes={"sbx_one": SandboxCounts(1, 0, {})},
        unattributed_lost=0,
        started_at=10.0,
        sealed_at=None,
    )
    assert tally.snapshot() == peek
    assert tally.counted_since_seal

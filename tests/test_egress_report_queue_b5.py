"""B5 phase 4 (design note 4.2, decisions 29 to 31): the pure report queue of the proxy.

A sealed tally becomes bodies of at most 1024 entries and 256 KiB, waiting bodies hold at most
65536 entries, the body in flight is never discarded, a body takes its seq at first send and an
entry outside a wire limit is replaced by its lost total. Hermetic, synchronous, no I/O.
"""

from collections.abc import Mapping

import pytest

from sandfort.egress.metrics import REPORT_LOST_TOTAL, EgressMetrics
from sandfort.egress.report_queue import (
    MAX_WAITING_ENTRIES,
    Body,
    ReportQueue,
    build_report,
)
from sandfort.egress.report_wire import (
    MAX_BODY_BYTES,
    MAX_COUNT,
    MAX_ENTRIES,
    MAX_SEQ,
    encode_report,
)
from sandfort.egress.summary import SandboxCounts, TallySnapshot

THIRTEEN = (
    "allowlist", "blocked_address", "cap_sandbox", "credential_stale", "policy_missing", "port",
    "policy_unavailable", "resolve", "upstream", "tls_bridge", "other", "malformed", "method",
)  # fmt: skip


def _snap(
    counts: Mapping[str, SandboxCounts],
    *,
    start: float = 100.0,
    end: float = 160.0,
    unattributed: int = 0,
) -> TallySnapshot:
    return TallySnapshot(dict(counts), unattributed, start, end)


def _plain(n: int, prefix: str = "sbx_") -> dict[str, SandboxCounts]:
    return {f"{prefix}{i:05d}": SandboxCounts(1, 0, {}) for i in range(n)}


def _worst_size(body: Body) -> int:
    report = build_report(body, MAX_SEQ, instance="A" * 64, nonce="N" * 64, now=10.0**12)
    return len(encode_report(report))


def _drain(queue: ReportQueue, now: float = 200.0) -> list[tuple[Body, int]]:
    sent: list[tuple[Body, int]] = []
    while (picked := queue.next(now)) is not None:
        sent.append(picked)
        queue.resolved()
    return sent


def test_a_sealed_tally_becomes_one_body_with_its_tally_times() -> None:
    queue = ReportQueue()
    queue.add_tally(_snap({"sbx_a": SandboxCounts(2, 1, {"allowlist": 3})}))

    body, seq = queue.next(200.0) or pytest.fail("nothing to send")

    assert seq == 1
    assert (body.tally_start, body.tally_end) == (100.0, 160.0)
    assert [(e.sandbox_id, e.allowed, e.dropped, dict(e.denied), e.lost) for e in body.entries] == [
        ("sbx_a", 2, 1, {"allowlist": 3}, 0)
    ]
    report = build_report(body, seq, instance="inst", nonce="n1", now=200.0)
    assert (report.span_s, report.age_s, report.lost_age_s, report.final) == (60, 40, 0, False)


def test_3000_entries_go_out_as_three_bodies_under_successive_seq() -> None:
    queue = ReportQueue()
    queue.add_tally(_snap(_plain(3000)))

    sent = _drain(queue)

    assert [seq for _, seq in sent] == [1, 2, 3]
    assert [len(body.entries) for body, _ in sent] == [1024, 1024, 952]
    ids = [entry.sandbox_id for body, _ in sent for entry in body.entries]
    assert sorted(ids) == sorted(_plain(3000))


def test_1024_entries_with_13_classes_each_go_out_as_more_than_one_body_losing_none() -> None:
    denied = {name: 123456 for name in THIRTEEN}
    counts = {f"sbx_{i:05d}": SandboxCounts(7, 3, denied) for i in range(1024)}
    queue = ReportQueue()
    queue.add_tally(_snap(counts))

    sent = _drain(queue)

    assert len(sent) > 1
    assert all(_worst_size(body) <= MAX_BODY_BYTES for body, _ in sent)
    assert all(len(body.entries) <= MAX_ENTRIES for body, _ in sent)
    entries = [entry for body, _ in sent for entry in body.entries]
    got = {e.sandbox_id: (e.allowed, e.dropped, dict(e.denied), e.lost) for e in entries}
    assert got == {k: (7, 3, dict(v.denied), 0) for k, v in counts.items()}


@pytest.mark.parametrize(
    "counts",
    [
        SandboxCounts(MAX_COUNT + 1, 0, {}),
        SandboxCounts(0, 0, {f"c{chr(97 + i % 26)}{chr(97 + i // 26)}": 1 for i in range(65)}),
        SandboxCounts(1, 0, {"allowlist": MAX_COUNT, "port": 1}),
    ],
    ids=["count_above_1e9", "65_classes", "denied_sum_above_1e9"],
)
def test_an_entry_outside_a_wire_limit_is_replaced_by_its_lost_total(counts: SandboxCounts) -> None:
    queue = ReportQueue()
    queue.add_tally(_snap({"sbx_big": counts, "sbx_ok": SandboxCounts(1, 0, {})}))

    (body,) = queue.waiting

    entries = {e.sandbox_id: e for e in body.entries}
    assert (entries["sbx_ok"].allowed, entries["sbx_ok"].lost) == (1, 0)
    big = entries["sbx_big"]
    assert (big.allowed, big.dropped, dict(big.denied)) == (0, 0, {})
    assert big.lost == min(counts.total, MAX_COUNT)
    assert queue.ledger.counts.get("sbx_big", 0) == counts.total - big.lost  # nothing goes missing
    report = build_report(body, 1, instance="inst", nonce="n1", now=200.0)
    encode_report(report)  # never raises
    assert report.lost_age_s >= 200 - 100


def test_waiting_bodies_never_grow_past_65536_entries() -> None:
    queue = ReportQueue()
    for round_ in range(3):
        queue.add_tally(_snap(_plain(30000, prefix=f"r{round_}_"), start=round_, end=round_ + 1))
        assert queue.waiting_entries <= MAX_WAITING_ENTRIES

    assert queue.waiting_entries <= MAX_WAITING_ENTRIES
    discarded = sum(queue.ledger.counts.values()) + queue.ledger.unattributed
    assert discarded + queue.waiting_entries == 90000


def test_the_oldest_waiting_bodies_are_discarded_into_the_ledger_per_sandbox() -> None:
    queue = ReportQueue(max_waiting_entries=4)
    queue.add_tally(_snap({"sbx_old": SandboxCounts(2, 1, {"port": 4})}, start=10, end=20))
    queue.add_tally(_snap(_plain(4), start=20, end=30))

    assert queue.ledger.counts == {"sbx_old": 7}
    assert queue.ledger.origin == 10
    assert queue.waiting_entries == 4


def test_a_discarded_body_adds_its_decisions_to_the_lost_metric() -> None:
    metrics = EgressMetrics()
    queue = ReportQueue(max_waiting_entries=4, on_lost=metrics.report_lost)
    queue.add_tally(_snap({"sbx_old": SandboxCounts(2, 1, {"port": 4})}, start=10, end=20))
    assert metrics.value(REPORT_LOST_TOTAL, {}) == 0

    queue.add_tally(_snap(_plain(4), start=20, end=30))  # discards the sbx_old body

    assert metrics.value(REPORT_LOST_TOTAL, {}) == 7


def test_the_body_in_flight_is_never_discarded_by_an_overflow() -> None:
    queue = ReportQueue(max_waiting_entries=4)
    queue.add_tally(_snap(_plain(3, prefix="a"), start=10, end=20))
    first, seq = queue.next(25.0) or pytest.fail("nothing to send")
    queue.add_tally(_snap(_plain(4, prefix="b"), start=20, end=30))
    queue.add_tally(_snap(_plain(4, prefix="c"), start=30, end=40))

    assert queue.in_flight == first
    again, same = queue.next(45.0) or pytest.fail("nothing to send")
    assert (again, same) == (first, seq)
    assert set(queue.ledger.counts) == set(_plain(4, prefix="b"))


def test_a_body_takes_its_seq_at_first_send_and_keeps_it_until_resolved() -> None:
    queue = ReportQueue()
    queue.add_tally(_snap(_plain(1, prefix="a")))
    queue.add_tally(_snap(_plain(1, prefix="b"), start=160, end=220))

    first = queue.next(230.0)
    again = queue.next(240.0)
    queue.resolved()
    second = queue.next(250.0)

    assert first is not None and again is not None and second is not None
    assert (first[1], again[1], second[1]) == (1, 1, 2)
    assert first[0] is again[0]
    assert queue.acked_seq == 1
    assert queue.acked_tally_end == 160


def test_a_heartbeat_only_when_the_tally_the_queue_and_the_ledger_are_empty() -> None:
    queue = ReportQueue()
    queue.add_tally(_snap({}))

    body, _ = queue.next(200.0) or pytest.fail("no heartbeat")
    assert body.entries == () and body.unattributed_lost == 0
    queue.resolved()
    assert queue.empty


def test_no_heartbeat_while_a_body_waits_or_is_in_flight() -> None:
    queue = ReportQueue()
    queue.add_tally(_snap(_plain(1)))
    queue.add_tally(_snap({}, start=160, end=220))
    assert len(queue.waiting) == 1

    queue.next(230.0)
    queue.add_tally(_snap({}, start=220, end=280))
    assert queue.waiting == ()


def test_no_heartbeat_while_the_ledger_is_not_empty() -> None:
    queue = ReportQueue()
    queue.add_tally(_snap({}, unattributed=2))
    queue.add_tally(_snap({}, start=160, end=220))

    assert queue.waiting == ()
    assert not queue.ledger.empty


def test_the_heartbeat_ack_moves_the_acknowledged_tally_end() -> None:
    queue = ReportQueue()
    queue.add_tally(_snap({}, start=100, end=160))
    _drain(queue)
    queue.add_tally(_snap({}, start=160, end=220))
    _drain(queue)

    assert (queue.acked_seq, queue.acked_tally_end) == (2, 220)


def test_a_reject_moves_the_body_total_to_unattributed_lost_and_keeps_the_seq() -> None:
    queue = ReportQueue()
    queue.add_tally(_snap({"sbx_poison": SandboxCounts(2, 1, {"port": 3})}, start=50, end=110))
    queue.next(120.0)

    queue.rejected()

    assert queue.in_flight is None
    assert queue.acked_seq == 0
    assert queue.ledger.counts == {}
    assert (queue.ledger.unattributed, queue.ledger.origin) == (6, 50)
    body, seq = queue.next(130.0) or pytest.fail("no ledger body")
    assert seq == 1
    assert [e.sandbox_id for e in body.entries] == []
    assert body.unattributed_lost == 6


def test_a_conflict_moves_the_body_into_the_ledger_per_sandbox() -> None:
    queue = ReportQueue()
    two = {"sbx_a": SandboxCounts(2, 1, {}), "sbx_b": SandboxCounts(0, 0, {"x": 4})}
    queue.add_tally(_snap(two))
    queue.next(170.0)

    queue.conflicted()
    queue.restart_seq()

    assert queue.in_flight is None
    assert queue.ledger.counts == {"sbx_a": 3, "sbx_b": 4}
    assert queue.ledger.origin == 100
    _, seq = queue.next(180.0) or pytest.fail("no ledger body")
    assert seq == 1


@pytest.mark.parametrize("answer", ["rejected", "conflicted"])
def test_a_ledger_body_that_meets_a_reject_or_a_conflict_counts_no_decision_twice(
    answer: str,
) -> None:
    lost: list[int] = []
    queue = ReportQueue(on_lost=lost.append)
    queue.add_tally(_snap({"sbx_a": SandboxCounts(2, 1, {"port": 3})}, start=50, end=110))
    queue.next(120.0)
    queue.conflicted()  # 6 decisions become lost and go to the ledger
    body, _ = queue.next(130.0) or pytest.fail("no ledger body")
    assert [(e.sandbox_id, e.lost) for e in body.entries] == [("sbx_a", 6)]

    getattr(queue, answer)()

    assert sum(lost) == 6
    assert sum(queue.ledger.counts.values()) + queue.ledger.unattributed == 6


def test_a_discarded_body_with_a_lost_entry_counts_no_decision_twice() -> None:
    lost: list[int] = []
    queue = ReportQueue(max_waiting_entries=1, on_lost=lost.append)
    queue.add_tally(_snap({"sbx_big": SandboxCounts(MAX_COUNT + 1, 0, {})}, start=10, end=20))
    assert sum(lost) == MAX_COUNT + 1  # replaced by its lost total, the part above it in the ledger

    queue.add_tally(_snap(_plain(1), start=20, end=30))  # discards the sbx_big body

    assert sum(lost) == MAX_COUNT + 1
    assert queue.ledger.counts == {"sbx_big": MAX_COUNT + 1}


def test_a_ledger_body_that_meets_a_conflict_keeps_its_unattributed_lost() -> None:
    queue = ReportQueue()
    queue.add_tally(_snap({}, start=100, end=160, unattributed=5))
    body, _ = queue.next(170.0) or pytest.fail("no ledger body")
    assert body.unattributed_lost == 5

    queue.conflicted()

    assert (queue.ledger.unattributed, queue.ledger.origin) == (5, 100)


def test_an_unencodable_body_in_flight_moves_to_unattributed_lost() -> None:
    queue = ReportQueue()
    queue.add_tally(_snap({"sbx_a": SandboxCounts(2, 0, {})}, start=40, end=100))
    queue.next(110.0)

    queue.drop_in_flight()

    assert queue.in_flight is None
    assert (queue.ledger.unattributed, queue.ledger.origin) == (2, 40)


def test_an_unusable_sandbox_id_goes_to_unattributed_lost() -> None:
    queue = ReportQueue()
    queue.add_tally(_snap({"bad id!": SandboxCounts(3, 0, {}), "sbx_ok": SandboxCounts(1, 0, {})}))

    (body,) = queue.waiting

    assert [e.sandbox_id for e in body.entries] == ["sbx_ok"]
    assert (queue.ledger.unattributed, queue.ledger.counts) == (3, {})


def test_ages_are_clamped_to_the_wire_maximum() -> None:
    body = Body(tally_start=0.0, tally_end=1.0, unattributed_lost=1, loss_origin=0.0)

    report = build_report(body, 1, instance="inst", nonce="n", now=10.0**12)

    assert (report.age_s, report.lost_age_s) == (MAX_COUNT, MAX_COUNT)
    encode_report(report)

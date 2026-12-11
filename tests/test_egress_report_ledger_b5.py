"""B5 phase 4 (design note 4.2, decisions 29 and 30): the lost ledger and the ledger body.

The ledger keeps the earliest tally start of every decision that entered it, so ``lost_age_s``
reaches back to where the decisions were counted, never only to the discard. It goes out as a
body of its own ahead of every waiting body, with a tally end fixed at first send that is never
later than the tally start of the oldest waiting body unless the last acknowledged tally end is.
"""

import httpx
import pytest

from sandfort.egress.report_ack import (
    encode_report_ack,
    report_content_digest,
)
from sandfort.egress.report_client import ReportClient
from sandfort.egress.report_queue import MAX_LEDGER_IDS, LostLedger, ReportQueue, build_report
from sandfort.egress.report_wire import (
    MAX_COUNT,
    MAX_ENTRIES,
    SIGNATURE_HEADER,
    parse_report,
    report_response_key,
    sign_report_response,
)
from sandfort.egress.summary import SandboxCounts, TallySnapshot

SECRET = "ledger-test-secret"
BASE = "http://api.test"


def _snap(counts: dict[str, SandboxCounts], start: float, end: float, unattributed: int = 0) -> (
    TallySnapshot
):
    return TallySnapshot(counts, unattributed, start, end)


def _one(sandbox_id: str, allowed: int = 1) -> dict[str, SandboxCounts]:
    return {sandbox_id: SandboxCounts(allowed, 0, {})}


def test_a_body_sealed_at_t_and_discarded_at_t_plus_900_reaches_back_to_its_tally_start() -> None:
    queue = ReportQueue(max_waiting_entries=1)
    queue.add_tally(_snap(_one("sbx_old"), start=100.0, end=160.0))
    queue.add_tally(_snap(_one("sbx_new"), start=160.0, end=1060.0))  # discards sbx_old at t+900

    body, _ = queue.next(1070.0) or pytest.fail("no ledger body")
    report = build_report(body, 1, instance="inst", nonce="n", now=1070.0)

    assert [(e.sandbox_id, e.lost) for e in body.entries] == [("sbx_old", 1)]
    assert report.lost_age_s >= 1070 - 100


def test_an_eviction_reaches_back_to_the_start_of_the_open_tally() -> None:
    queue = ReportQueue()
    queue.add_tally(_snap({}, start=100.0, end=160.0, unattributed=5))

    body, _ = queue.next(170.0) or pytest.fail("no ledger body")
    report = build_report(body, 1, instance="inst", nonce="n", now=170.0)

    assert report.unattributed_lost == 5
    assert report.lost_age_s >= 170 - 100


def test_a_full_ledger_adds_to_unattributed_lost() -> None:
    ledger = LostLedger(max_ids=2)
    for sandbox_id in ("sbx_a", "sbx_b", "sbx_c"):
        ledger.add(sandbox_id, 4, origin=10.0)
    ledger.add("sbx_a", 1, origin=5.0)

    assert ledger.counts == {"sbx_a": 5, "sbx_b": 4}
    assert ledger.unattributed == 4
    assert ledger.origin == 5.0
    assert MAX_LEDGER_IDS == 65536


def test_a_ledger_with_more_than_1024_ids_goes_out_in_bodies_of_at_most_1024_ids() -> None:
    ledger = LostLedger()
    for index in range(MAX_ENTRIES + 476):
        ledger.add(f"sbx_{index:05d}", 2, origin=10.0)

    first, _, _ = ledger.take()

    assert len(first) == MAX_ENTRIES
    assert len(ledger.counts) == 476  # the rest stays in the ledger
    assert not set(ledger.counts) & {entry.sandbox_id for entry in first}
    second, _, _ = ledger.take()
    assert len(second) == 476 and ledger.empty


def test_a_body_that_reports_a_loss_never_has_a_lost_age_of_0() -> None:
    queue = ReportQueue()
    queue.add_tally(_snap({}, start=200.0, end=200.0, unattributed=1))

    body, _ = queue.next(200.0) or pytest.fail("no ledger body")

    assert build_report(body, 1, instance="inst", nonce="n", now=200.0).lost_age_s >= 1


def test_the_ledger_body_goes_out_ahead_of_every_waiting_body_and_is_lost_only() -> None:
    queue = ReportQueue(max_waiting_entries=2)
    queue.add_tally(_snap({"sbx_x": SandboxCounts(3, 1, {"port": 2})}, start=10.0, end=20.0))
    queue.add_tally(_snap({**_one("sbx_y"), **_one("sbx_z")}, start=20.0, end=30.0))

    body, seq = queue.next(35.0) or pytest.fail("no body")

    assert seq == 1
    assert [(e.sandbox_id, e.allowed, e.dropped, dict(e.denied), e.lost) for e in body.entries] == [
        ("sbx_x", 0, 0, {}, 6)
    ]
    report = build_report(body, seq, instance="inst", nonce="n", now=35.0)
    assert report.span_s == 0
    assert report.lost_age_s >= 35 - 10
    queue.resolved()
    following, _ = queue.next(36.0) or pytest.fail("no waiting body")
    assert {e.sandbox_id for e in following.entries} == {"sbx_y", "sbx_z"}
    assert all(e.lost == 0 for e in following.entries)


def test_the_ledger_is_never_folded_into_a_sealed_tally() -> None:
    queue = ReportQueue()
    queue.ledger.add("sbx_lost", 9, origin=1.0)
    queue.add_tally(_snap(_one("sbx_live"), start=10.0, end=20.0))

    assert [e.sandbox_id for e in queue.waiting[0].entries] == ["sbx_live"]
    assert queue.ledger.counts == {"sbx_lost": 9}


def test_the_ledger_tally_end_is_the_oldest_waiting_tally_start() -> None:
    queue = ReportQueue()
    queue.add_tally(_snap(_one("sbx_a"), start=100.0, end=160.0))
    queue.ledger.add("sbx_lost", 2, origin=50.0)

    ledger, _ = queue.next(400.0) or pytest.fail("no ledger body")

    assert ledger.tally_end == 100.0
    assert ledger.tally_end <= queue.waiting[0].tally_start


def test_the_ledger_tally_end_is_the_last_acknowledged_end_when_that_is_later() -> None:
    queue = ReportQueue()
    queue.add_tally(_snap(_plain_three(), start=100.0, end=160.0))
    queue.next(170.0)
    queue.resolved()  # the first of three bodies of one tally: acked end 160
    queue.ledger.add("sbx_lost", 2, origin=50.0)

    ledger, _ = queue.next(180.0) or pytest.fail("no ledger body")

    assert ledger.tally_end == 160.0


def test_the_ledger_tally_end_is_the_send_time_when_nothing_waits() -> None:
    queue = ReportQueue()
    queue.ledger.add("sbx_lost", 2, origin=50.0)

    ledger, _ = queue.next(400.0) or pytest.fail("no ledger body")

    assert (ledger.tally_end, ledger.tally_start) == (400.0, 400.0)


def test_the_ledger_body_is_fixed_at_first_send() -> None:
    queue = ReportQueue()
    queue.ledger.add("sbx_a", 2, origin=50.0)
    first, seq = queue.next(100.0) or pytest.fail("no ledger body")
    queue.ledger.add("sbx_b", 3, origin=60.0)

    again, same = queue.next(130.0) or pytest.fail("no resend")

    assert (again, same) == (first, seq)
    one = build_report(first, seq, instance="i", nonce="a", now=100.0)
    two = build_report(again, same, instance="i", nonce="b", now=130.0)
    assert report_content_digest(one) == report_content_digest(two)
    assert two.age_s - one.age_s == 30


def test_a_ledger_count_above_the_wire_limit_is_sent_in_parts() -> None:
    queue = ReportQueue()
    queue.ledger.add("sbx_a", MAX_COUNT + 5, origin=1.0)
    queue.ledger.add_unattributed(MAX_COUNT + 7, origin=1.0)

    first, _ = queue.next(10.0) or pytest.fail("no ledger body")
    queue.resolved()
    second, _ = queue.next(11.0) or pytest.fail("no second ledger body")

    assert (first.entries[0].lost, first.unattributed_lost) == (MAX_COUNT, MAX_COUNT)
    assert (second.entries[0].lost, second.unattributed_lost) == (5, 7)
    queue.resolved()
    assert queue.empty


def _plain_three() -> dict[str, SandboxCounts]:
    return {f"sbx_{i:04d}": SandboxCounts(1, 0, {}) for i in range(3000)}


class _ResendApi:
    """The api's sequence rules 3 to 5 for one reporter, with a lost ack on request ``lose``."""

    def __init__(self, clock: list[float], lose: int) -> None:
        self.clock, self.lose = clock, lose
        self.last_seq, self.last_digest, self.acked_until = 0, "", -1.0
        self.answers: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        report = parse_report(request.content)
        tally_end = self.clock[0] - report.age_s
        digest = report_content_digest(report)
        if report.seq == self.last_seq and digest == self.last_digest and (
            abs(tally_end - self.acked_until) <= 65
        ):
            ack, outcome = encode_report_ack(report.seq, False, False), "resend"
        elif report.seq == self.last_seq + 1:
            self.last_seq, self.last_digest = report.seq, digest
            self.acked_until = max(self.acked_until, tally_end)
            ack, outcome = encode_report_ack(report.seq, True, False), "count"
        else:
            ack, outcome = encode_report_ack(report.seq, False, True), "conflict"
        self.answers.append(outcome)
        if len(self.answers) == self.lose:
            return httpx.Response(503)  # applied, but the signed answer never arrives
        signature = sign_report_response(
            report_response_key(SECRET), request.content, ack, int(self.clock[0])
        )
        return httpx.Response(200, content=ack, headers={SIGNATURE_HEADER: signature})


class _Tally:
    def __init__(self, snapshots: list[TallySnapshot]) -> None:
        self.snapshots, self.stop_late = snapshots, 0

    def seal(self) -> TallySnapshot:
        return self.snapshots.pop(0)

    def freeze_and_seal(self) -> TallySnapshot:
        return self.seal()


async def test_a_lost_ack_of_the_ledger_body_after_a_split_tally_is_a_resend() -> None:
    clock = [310.0]
    api = _ResendApi(clock, lose=2)  # body 1 acked, ledger body applied but its ack lost
    snapshots = [_snap(_plain_three(), start=100.0, end=300.0), _snap({}, 300.0, 500.0)]
    client = ReportClient(
        _Tally(snapshots),
        base_url=BASE,
        secret=SECRET,
        interval_s=60,
        timeout_s=5,
        transport=httpx.MockTransport(api),
        clock=lambda: clock[0],
        now=lambda: int(clock[0]),
    )
    queue = client.queue
    queue.add_tally(snapshots.pop(0))
    assert len(queue.waiting) == 3
    assert queue.next(clock[0]) is not None  # body 1 of 3 is in flight
    queue.ledger.add("sbx_lost", 4, origin=90.0)

    await client.send_pending()  # body 1 acked, then the ledger body: applied, its ack lost
    clock[0] = 500.0  # far past the 65 s tolerance from the first send of the ledger body
    await client.tick()  # resend of the ledger body, then bodies 2 and 3

    assert api.answers == ["count", "count", "resend", "count", "count"]
    assert queue.empty
    await client.aclose()

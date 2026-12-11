"""B5 phase 4: the report series of the proxy, on the B21 registry and its loopback listener.

``sandfort_egress_report_sends_total`` counts each answer to a report by ``result`` (acked,
conflict, rejected, failed), ``sandfort_egress_report_lost_decisions_total`` the decisions the
client moved to the lost ledger, ``sandfort_egress_report_queue_entries`` the entries waiting and
``sandfort_egress_report_reject_state`` is 1 in the probe state. No label names a sandbox.
"""

import logging

import pytest
from tests.test_egress_report_client_b5 import (
    Clock,
    FakeApi,
    ScriptedTally,
    ack,
    make_client,
    plain,
    reject,
    snap,
    unsigned,
)

from sandfort.egress.metrics import (
    REPORT_LOST_TOTAL,
    REPORT_QUEUE_ENTRIES,
    REPORT_REJECT_STATE,
    REPORT_RESULTS,
    REPORT_SENDS_TOTAL,
    EgressMetrics,
)
from sandfort.egress.report_client import REJECTS_FOR_PROBE
from sandfort.egress.summary import SandboxCounts


class _Raising:
    def labels(self, *args: str, **kwargs: str) -> object:
        raise RuntimeError("boom")

    def inc(self, amount: float = 1) -> None:
        raise RuntimeError("boom")

    def set(self, value: float) -> None:
        raise RuntimeError("boom")


def _sends(m: EgressMetrics, result: str) -> float:
    return m.value(REPORT_SENDS_TOTAL, {"result": result})


def test_the_results_are_the_four_answers() -> None:
    assert REPORT_RESULTS == {"acked", "conflict", "rejected", "failed"}


def test_an_unknown_result_is_not_a_label() -> None:
    m = EgressMetrics()

    m.report_sent("sbx_a")

    assert all(_sends(m, result) == 0 for result in REPORT_RESULTS)
    assert "sbx_a" not in m.render().decode()


def test_the_gauges_render_at_zero_before_any_report() -> None:
    text = EgressMetrics().render().decode()

    assert f"{REPORT_QUEUE_ENTRIES} 0.0" in text
    assert f"{REPORT_REJECT_STATE} 0.0" in text


def test_a_failing_report_series_never_raises(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="sandfort.egress")
    m = EgressMetrics()
    for name in ("_report_sends", "_report_lost", "_report_queue", "_report_reject_state"):
        monkeypatch.setattr(m, name, _Raising())

    m.report_sent("acked")
    m.report_lost(3)
    m.report_queue(4)
    m.report_reject_state(True)

    assert m.failures == 4


async def test_the_client_counts_each_answer_and_the_queue() -> None:
    m, clock = EgressMetrics(), Clock()
    api = FakeApi(script=[unsigned(503), ack(), ack(conflict=True)])
    tally = ScriptedTally(clock, [snap(plain(2), 940.0, 1000.0), snap(plain(1, "b"), 1000, 1060)])
    client = make_client(api, tally, metrics=m)

    await client.tick()  # 503, then acked
    clock.now += 60
    await client.tick()  # conflict: 1 decision lost, then the ledger body acked

    assert (_sends(m, "failed"), _sends(m, "acked"), _sends(m, "conflict")) == (1, 2, 1)
    assert m.value(REPORT_LOST_TOTAL, {}) == 1
    assert m.value(REPORT_QUEUE_ENTRIES, {}) == 0
    await client.aclose()


async def test_the_probe_state_shows_on_its_gauge() -> None:
    m, clock = EgressMetrics(), Clock()
    api = FakeApi(script=[reject()] * REJECTS_FOR_PROBE)
    poison = {"sbx_p": SandboxCounts(1, 0, {})}
    client = make_client(api, ScriptedTally(clock, [snap(poison, 940.0, 1000.0)]), metrics=m)

    for _ in range(REJECTS_FOR_PROBE):
        await client.tick()
        clock.now += 60

    assert _sends(m, "rejected") == REJECTS_FOR_PROBE
    assert m.value(REPORT_REJECT_STATE, {}) == 1
    assert m.value(REPORT_LOST_TOTAL, {}) >= 1
    await client.aclose()

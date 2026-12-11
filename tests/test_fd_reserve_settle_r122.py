"""B239: the descriptor count is read only after it holds still, and idle keep-alives survive a run.

``tests/test_fd_reserve_r108.py`` failed once with ``with_streams=394`` and ``with_terminals=362``,
so the terminal phase measured minus 32. The cause is the idle keep-alive connections: uvicorn
closes them after its default ``timeout_keep_alive`` of 5 s, and the stages together can run
longer than that (40 keep-alive clients, one descriptor each, then 8 terminals added, 32 net).
``measure`` now serves with a keep-alive timeout above any run, and ``settled()`` reads again
until three consecutive reads agree and gives up at a deadline instead of waiting for ever.
"""

import itertools
import time
from collections.abc import Callable, Iterator

import pytest
import tests.fd_reserve_harness as harness
from tests.fd_reserve_harness import measure

FALLING = (394, 380, 362, 362, 362)
TWO_EQUAL_THEN_A_DROP = (394, 380, 380, 362, 362, 362)
INSTANT = 0.0001
SLOW_SETTLE_S = 2.0  # two settles of this length push a run past uvicorn's 5 s keep-alive timeout
SLACK = 4


@pytest.fixture
def fast_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(harness, "SETTLE_S", INSTANT)
    monkeypatch.setattr(harness, "SETTLE_POLL_S", INSTANT)


def reads_from(values: Iterator[int]) -> Callable[[], int]:
    return lambda: next(values)


async def test_settled_waits_for_a_falling_count_to_stop_falling(
    fast_clock: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(harness, "open_descriptors", reads_from(iter(FALLING)))

    assert await harness.settled() == 362


async def test_settled_returns_a_count_that_never_moved_after_three_reads(
    fast_clock: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    reads: list[int] = []

    def flat() -> int:
        reads.append(400)
        return 400

    monkeypatch.setattr(harness, "open_descriptors", flat)

    assert await harness.settled() == 400
    assert len(reads) == 3


async def test_settled_needs_three_equal_reads_in_a_row(
    fast_clock: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    sequence = iter((400, 400, 399, 399, 399))
    monkeypatch.setattr(harness, "open_descriptors", reads_from(sequence))

    assert await harness.settled() == 399


async def test_settled_does_not_stop_on_two_equal_reads_that_a_drop_follows(
    fast_clock: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(harness, "open_descriptors", reads_from(iter(TWO_EQUAL_THEN_A_DROP)))

    assert await harness.settled() == 362


@pytest.mark.timeout(10)
async def test_settled_gives_up_at_the_deadline_when_the_count_never_settles(
    fast_clock: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    counter = itertools.count(1000)
    monkeypatch.setattr(harness, "SETTLE_DEADLINE_S", 0.05)
    monkeypatch.setattr(harness, "open_descriptors", lambda: next(counter))
    started = time.monotonic()

    result = await harness.settled()

    assert result >= 1000  # a count was returned, nothing was raised
    assert time.monotonic() - started < 2.0


@pytest.mark.timeout(120)
async def test_idle_keepalives_stay_open_for_a_run_longer_than_uvicorns_default_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(harness, "SETTLE_S", SLOW_SETTLE_S)
    streams, terminals, keepalives = 4, 4, 10

    found = await measure(streams=streams, terminals=terminals, keepalives=keepalives)

    assert abs(found.terminals_added - terminals) <= SLACK  # minus keepalives when they expired
    assert abs(found.keepalives_added - keepalives) <= SLACK

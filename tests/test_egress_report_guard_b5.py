"""B5 phase 2b: the per-process places, the seen-header set and the log limiters of the route."""

import asyncio
import logging

import pytest
from fastapi import FastAPI

from sandfort.api import egress_report_guard
from sandfort.api.egress_report_guard import (
    MinuteLog,
    Places,
    ReportGuard,
    SeenHeaders,
    report_guard,
)
from sandfort.domain.egress_summary import (
    BODY_READ_LIMIT,
    SEEN_HEADER_MAX,
    SEEN_HEADER_S,
    VERIFIED_LIMIT,
)


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def mac(n: int) -> bytes:
    return n.to_bytes(32, "big")


def test_places_hold_their_limit_and_take_again_after_a_give_back() -> None:
    places = Places(3)
    assert [places.try_take() for _ in range(4)] == [True, True, True, False]
    places.give_back()
    assert places.in_use == 2
    assert places.try_take() is True and places.try_take() is False


def test_a_give_back_without_a_take_never_goes_below_zero() -> None:
    places = Places(1)
    with pytest.raises(RuntimeError):
        places.give_back()
    assert places.in_use == 0


def test_the_guard_has_16_body_reads_and_4_applies() -> None:
    guard = ReportGuard()
    assert (BODY_READ_LIMIT, VERIFIED_LIMIT) == (16, 4)
    assert guard.body_reads.limit == BODY_READ_LIMIT and guard.applies.limit == VERIFIED_LIMIT


def test_the_guard_is_one_per_app() -> None:
    first, second = FastAPI(), FastAPI()
    assert report_guard(first) is report_guard(first)
    assert report_guard(first) is not report_guard(second)


def test_a_mac_is_admitted_once() -> None:
    seen = SeenHeaders(Clock())
    assert seen.admit(mac(1)) is True
    assert seen.admit(mac(1)) is False
    assert seen.admit(mac(2)) is True


def test_an_entry_is_kept_for_65_s_and_no_longer() -> None:
    clock = Clock()
    seen = SeenHeaders(clock)
    assert SEEN_HEADER_S == 65
    seen.admit(mac(1))
    clock.now += 65
    assert seen.admit(mac(1)) is False  # still remembered at 65 s
    clock.now += 1
    seen.admit(mac(2))  # any later call drops what is older than 65 s
    assert mac(1) not in seen and len(seen) == 1


def test_a_full_set_evicts_its_oldest_entry_and_never_refuses() -> None:
    clock = Clock()
    seen = SeenHeaders(clock, max_entries=3)
    for n in range(3):
        assert seen.admit(mac(n)) is True
        clock.now += 1
    assert seen.admit(mac(99)) is True  # full: the oldest goes, the new one is taken
    assert len(seen) == 3 and mac(0) not in seen and mac(99) in seen


def test_the_default_set_size_is_65536() -> None:
    assert SEEN_HEADER_MAX == 65536
    assert SeenHeaders(Clock()).max_entries == SEEN_HEADER_MAX


def test_without_a_running_loop_a_held_note_waits_for_the_next_note(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """No event loop (a sync caller): nothing can arm a timer, so a held note is written with
    the next note after the interval. The route always runs inside the loop (tests below)."""
    clock = Clock()
    log = MinuteLog("egress report requests refused", clock)
    with caplog.at_level(logging.WARNING, logger="sandfort.api.egress_report_guard"):
        log.note()  # the first one goes out at once
        for _ in range(5):
            clock.now += 10
            log.note()
        clock.now += 11  # 61 s after the first line
        log.note()
    lines = [r.getMessage() for r in caplog.records if "requests refused" in r.getMessage()]
    assert len(lines) == 2
    assert "total 1" in lines[0] and "total 6" in lines[1]
    assert all("since the last line" in line for line in lines)


async def test_a_held_note_is_written_after_the_interval_with_no_further_note(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(egress_report_guard, "LOG_INTERVAL_S", 0.05)
    log = MinuteLog("egress report losses stored")
    with caplog.at_level(logging.WARNING, logger="sandfort.api.egress_report_guard"):
        log.note("inst-a")  # written at once
        log.note("inst-b")  # held: a timer writes it when the interval ends
        await asyncio.sleep(0.3)
    lines = [r.getMessage() for r in caplog.records if "losses stored" in r.getMessage()]
    assert len(lines) == 2
    assert "inst-a" in lines[0] and "inst-b" in lines[1] and "total 1" in lines[1]
    assert log.pending == []


async def test_one_timer_at_most_and_none_after_a_flush(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(egress_report_guard, "LOG_INTERVAL_S", 0.05)
    log = MinuteLog("egress report sandbox ids ignored")
    with caplog.at_level(logging.WARNING, logger="sandfort.api.egress_report_guard"):
        log.note("a")
        log.note("b")
        armed = log._timer  # noqa: SLF001  (the one armed handle is the point of this test)
        for name in ("c", "d"):
            log.note(name)  # held behind the same timer
            assert log._timer is armed  # noqa: SLF001
        await asyncio.sleep(0.3)
        assert log._timer is None  # noqa: SLF001
        await asyncio.sleep(0.3)  # nothing held: no further line
    lines = [r.getMessage() for r in caplog.records if "ids ignored" in r.getMessage()]
    assert len(lines) == 2 and "total 3" in lines[1] and "b, c, d" in lines[1]


async def test_the_timer_never_raises_into_the_loop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(egress_report_guard, "LOG_INTERVAL_S", 0.05)
    loop = asyncio.get_running_loop()
    errors: list[dict[str, object]] = []
    loop.set_exception_handler(lambda _loop, context: errors.append(context))
    log = MinuteLog("egress report requests refused")
    log.note()
    log.note()  # held

    def broken(*_: object, **__: object) -> None:
        raise RuntimeError("log handler failed")

    monkeypatch.setattr(egress_report_guard.log, "warning", broken)
    await asyncio.sleep(0.3)
    loop.set_exception_handler(None)
    assert errors == []


def test_a_minute_log_names_at_most_20_and_keeps_no_state_per_name(
    caplog: pytest.LogCaptureFixture,
) -> None:
    clock = Clock()
    log = MinuteLog("egress report losses stored", clock)
    with caplog.at_level(logging.WARNING, logger="sandfort.api.egress_report_guard"):
        log.note("first")
        for n in range(5000):
            log.note(f"inst-{n}")
        assert len(log.pending) == 20  # bounded, whatever the number of instances
        clock.now += 60
        log.note_all(["last-a", "last-b"])
    lines = [r.getMessage() for r in caplog.records if "losses stored" in r.getMessage()]
    assert len(lines) == 2
    assert "total 5002" in lines[1] and "inst-19" in lines[1] and "inst-20" not in lines[1]
    assert log.pending == []

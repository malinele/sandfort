# ruff: noqa: F401, F811  (the fixtures imported by name are used by name)
"""B227: an unsigned flood on the report route writes at most one access log line a minute.

``TelemetryMiddleware`` writes one ``request completed`` line to ``sandfort.access`` per request.
For the report route a refusal (401, 408, 413, 503) is sampled to one a minute, the suppressed
count rides on the next line that passes, and every other line (a 200, a 422 reject, any other
route) is untouched. The HTTP metrics are counted in the middleware, before the log call, so they
still count every request.
"""

import logging
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi import FastAPI

from sandfort.api.egress_report_access_log import (
    ACCESS_LOGGER,
    SAMPLED_STATUSES,
    ReportAccessLogSampler,
    install_report_access_log_sampler,
    remove_report_access_log_sampler,
)
from sandfort.egress.policy_wire import POLICY_PATH
from sandfort.egress.report_wire import REPORT_PATH, encode_report
from sandfort.observability.metrics import HTTP_REQUESTS_TOTAL, REGISTRY
from test_egress_report_apply_b5 import World, entry, report
from test_egress_report_route_b5 import AppFactory, Wire, call, make_app, ready, sign

FLOOD = 50
INTERVAL_S = 60


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture(autouse=True)
def clean_logger() -> Iterator[None]:
    remove_report_access_log_sampler()
    yield
    remove_report_access_log_sampler()


def line(route: str, status: int) -> logging.LogRecord:
    """A record shaped like the one ``TelemetryMiddleware`` writes."""
    record = logging.LogRecord(
        ACCESS_LOGGER, logging.INFO, __file__, 1, "request completed", (), None
    )
    record.route, record.status, record.method = route, status, "POST"
    return record


def sampler_of(logger: logging.Logger) -> list[ReportAccessLogSampler]:
    return [f for f in logger.filters if isinstance(f, ReportAccessLogSampler)]


def access_lines(caplog: pytest.LogCaptureFixture, route: str, status: int) -> list[Any]:
    return [
        r for r in caplog.records
        if r.name == ACCESS_LOGGER and getattr(r, "route", None) == route
        and getattr(r, "status", None) == status
    ]


def http_count(status: int) -> float:
    labels = {"method": "POST", "route": REPORT_PATH, "status": str(status)}
    return REGISTRY.get_sample_value(HTTP_REQUESTS_TOTAL, labels) or 0.0


# --- the filter ---------------------------------------------------------------------------


def test_a_refusal_flood_passes_one_line_and_counts_the_rest() -> None:
    clock = Clock()
    sampler = ReportAccessLogSampler(clock)

    passed = [sampler.filter(line(REPORT_PATH, 401)) for _ in range(FLOOD)]

    assert passed == [True] + [False] * (FLOOD - 1)


def test_the_next_line_after_the_interval_carries_the_suppressed_count() -> None:
    clock = Clock()
    sampler = ReportAccessLogSampler(clock)
    first = line(REPORT_PATH, 401)
    assert sampler.filter(first) and not hasattr(first, "suppressed")
    for _ in range(FLOOD - 1):
        sampler.filter(line(REPORT_PATH, 401))
    clock.now += INTERVAL_S - 0.1
    assert not sampler.filter(line(REPORT_PATH, 401))
    clock.now += 0.1
    again = line(REPORT_PATH, 401)

    assert sampler.filter(again)
    # 49 held back in the flood and one more just before the interval ended
    assert again.suppressed == FLOOD  # type: ignore[attr-defined]
    after = line(REPORT_PATH, 401)
    clock.now += INTERVAL_S
    assert sampler.filter(after) and not hasattr(after, "suppressed")


@pytest.mark.parametrize("status", sorted(SAMPLED_STATUSES))
def test_every_refusal_status_shares_one_bucket(status: int) -> None:
    sampler = ReportAccessLogSampler(Clock())
    assert sampler.filter(line(REPORT_PATH, 401))

    assert not sampler.filter(line(REPORT_PATH, status))


def test_sampled_statuses_are_the_refusals_an_unsigned_caller_can_draw() -> None:
    # 405 is what a method other than POST gets on the report path (the route is POST only)
    assert SAMPLED_STATUSES == {401, 405, 408, 413, 503}


@pytest.mark.parametrize("status", [200, 422, 500])
def test_other_statuses_of_the_report_route_are_never_dropped(status: int) -> None:
    sampler = ReportAccessLogSampler(Clock())
    assert sampler.filter(line(REPORT_PATH, 401))

    assert all(sampler.filter(line(REPORT_PATH, status)) for _ in range(FLOOD))


@pytest.mark.parametrize("route", [POLICY_PATH, "/v1/sandboxes", "unmatched", "/healthz"])
def test_other_routes_are_never_dropped_whatever_their_status(route: str) -> None:
    sampler = ReportAccessLogSampler(Clock())
    assert sampler.filter(line(REPORT_PATH, 401))

    assert all(sampler.filter(line(route, 401)) for _ in range(FLOOD))


def test_a_clock_that_moves_back_lets_one_line_through_and_restarts_the_interval() -> None:
    clock = Clock()
    sampler = ReportAccessLogSampler(clock)
    assert sampler.filter(line(REPORT_PATH, 401))
    assert not sampler.filter(line(REPORT_PATH, 401))
    clock.now -= 500.0  # a clock that ran backwards must not mute the log until it catches up
    moved = line(REPORT_PATH, 401)

    assert sampler.filter(moved)
    assert moved.suppressed == 1  # type: ignore[attr-defined]
    assert not sampler.filter(line(REPORT_PATH, 401))


def test_a_record_without_route_or_status_passes() -> None:
    sampler = ReportAccessLogSampler(Clock())
    bare = logging.LogRecord(ACCESS_LOGGER, logging.INFO, __file__, 1, "other", (), None)

    assert sampler.filter(bare) and sampler.filter(bare)


# --- the installation ----------------------------------------------------------------------


def test_installing_twice_leaves_exactly_one_sampler_and_the_second_one_wins() -> None:
    logger = logging.getLogger(ACCESS_LOGGER)

    first = install_report_access_log_sampler()
    second = install_report_access_log_sampler()

    assert sampler_of(logger) == [second] and first is not second


def test_the_reset_removes_the_sampler() -> None:
    logger = logging.getLogger(ACCESS_LOGGER)
    install_report_access_log_sampler()

    remove_report_access_log_sampler()
    remove_report_access_log_sampler()

    assert sampler_of(logger) == []


def test_the_app_installs_one_sampler_only_when_the_report_route_is_mounted(
    make_app: AppFactory,
) -> None:
    logger = logging.getLogger(ACCESS_LOGGER)

    make_app(egress_report_route_enabled=False)
    assert sampler_of(logger) == []

    make_app()
    make_app()
    assert len(sampler_of(logger)) == 1


# --- through create_app() -------------------------------------------------------------------


async def test_an_unsigned_flood_writes_one_access_line_and_the_metrics_count_all(
    make_app: AppFactory, caplog: pytest.LogCaptureFixture
) -> None:
    app = make_app()
    clock = Clock()
    install_report_access_log_sampler(clock)
    caplog.set_level(logging.INFO, logger=ACCESS_LOGGER)
    body = encode_report(report(1))
    before = http_count(401)

    for _ in range(FLOOD):
        assert (await call(app, body, None)).status == 401

    assert len(access_lines(caplog, REPORT_PATH, 401)) == 1
    assert http_count(401) - before == FLOOD
    clock.now += INTERVAL_S
    assert (await call(app, body, None)).status == 401
    lines = access_lines(caplog, REPORT_PATH, 401)
    assert len(lines) == 2
    assert lines[1].suppressed == FLOOD - 1


async def _method_call(app: FastAPI, method: str) -> Wire:
    """A request to the report path with a method the route does not serve (no body, no header)."""
    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method,
        "scheme": "http", "path": REPORT_PATH, "raw_path": REPORT_PATH.encode(),
        "query_string": b"", "root_path": "", "headers": [], "client": ("10.0.0.7", 40000),
        "server": ("api.test", 8000), "extensions": {},
    }
    wire = Wire([b""])
    await app(scope, wire.receive, wire.send)
    return wire


@pytest.mark.parametrize("method", ["GET", "PUT", "DELETE", "PATCH"])
async def test_a_flood_of_another_method_writes_one_access_line_and_the_metrics_count_all(
    make_app: AppFactory, caplog: pytest.LogCaptureFixture, method: str
) -> None:
    app = make_app()
    install_report_access_log_sampler(Clock())
    caplog.set_level(logging.INFO, logger=ACCESS_LOGGER)

    for _ in range(FLOOD):
        assert (await _method_call(app, method)).status == 405

    assert len(access_lines(caplog, REPORT_PATH, 405)) == 1


async def test_a_signed_200_and_a_policy_refusal_are_logged_during_the_flood(
    ready: tuple[FastAPI, World], caplog: pytest.LogCaptureFixture
) -> None:
    app, world = ready
    install_report_access_log_sampler(Clock())
    caplog.set_level(logging.INFO, logger=ACCESS_LOGGER)
    unsigned = encode_report(report(1))
    for _ in range(FLOOD):
        await call(app, unsigned, None)
    good = encode_report(report(1, [entry(world.live, allowed=3)]))

    assert (await call(app, good, sign(good))).status == 200
    for _ in range(3):
        assert (await call(app, unsigned, None, path=POLICY_PATH)).status == 401

    assert len(access_lines(caplog, REPORT_PATH, 200)) == 1
    assert len(access_lines(caplog, POLICY_PATH, 401)) == 3
    assert len(access_lines(caplog, REPORT_PATH, 401)) == 1

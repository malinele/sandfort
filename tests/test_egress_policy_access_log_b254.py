# ruff: noqa: F401, F811  (the fixtures imported by name are used by name)
"""B254: refusals on the policy routes and the internal trailing-slash 307 are sampled (like B227).

``TelemetryMiddleware`` writes one ``request completed`` line per request. B227 sampled the
refusals of the report route. The same rate (one line a minute, the held back lines counted as
``suppressed`` on the next line that passes) now covers a refusal (401, 405, 408, 413, 503) on
``/internal/egress/v1/policies`` and ``/v2/policies`` and the 307 that an internal egress path
with a trailing slash draws. That 307 is logged under the route ``unmatched`` and the record has
no path, so a small ASGI middleware marks the request and the sampler reads the mark. Every other
line passes untouched: a 200 or a 422 of a policy route, the report route (B227 owns it), every
other 307, and every record without a route and status. The metrics count every request.
"""

import logging
import time
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi import FastAPI

from sandfort.api.egress_report_access_log import (
    ACCESS_LOGGER,
    REDIRECT_STATUS,
    SAMPLED_STATUSES,
    InternalAccessLogSampler,
    ReportAccessLogSampler,
    install_internal_access_log_sampler,
    install_report_access_log_sampler,
    mark_internal_redirect,
    remove_report_access_log_sampler,
)
from sandfort.egress.policy_wire import (
    POLICY_PATH,
    POLICY_PATH_V2,
    request_key,
    sign_request,
)
from sandfort.egress.report_wire import REPORT_PATH, encode_report
from sandfort.observability.metrics import HTTP_REQUESTS_TOTAL, REGISTRY
from test_egress_report_access_log_b5 import Clock, access_lines, line
from test_egress_report_apply_b5 import report
from test_egress_report_route_b5 import SECRET, AppFactory, Wire, call, make_app

FLOOD = 50
INTERVAL_S = 60
PATHS = [POLICY_PATH, POLICY_PATH_V2]
BODY = b'{"nonce":"bm9uY2U","sandbox_ids":["sbx_x"]}'


@pytest.fixture(autouse=True)
def clean_logger() -> Iterator[None]:
    remove_report_access_log_sampler()
    yield
    remove_report_access_log_sampler()


def internal_samplers(logger: logging.Logger) -> list[InternalAccessLogSampler]:
    return [f for f in logger.filters if isinstance(f, InternalAccessLogSampler)]


def report_samplers(logger: logging.Logger) -> list[ReportAccessLogSampler]:
    return [f for f in logger.filters if isinstance(f, ReportAccessLogSampler)]


def http_count(route: str, status: int) -> float:
    labels = {"method": "POST", "route": route, "status": str(status)}
    return REGISTRY.get_sample_value(HTTP_REQUESTS_TOTAL, labels) or 0.0


def signed(path: str, body: bytes) -> str:
    return sign_request(request_key(SECRET), body, int(time.time()), path)


@pytest.fixture
def marked() -> Iterator[None]:
    """The request that is being logged was marked as an internal egress 307."""
    with mark_internal_redirect():
        yield


# --- the filter: policy routes ---------------------------------------------------------------


@pytest.mark.parametrize("path", PATHS)
def test_a_policy_refusal_flood_passes_one_line_and_counts_the_rest(path: str) -> None:
    sampler = InternalAccessLogSampler(Clock())

    passed = [sampler.filter(line(path, 401)) for _ in range(FLOOD)]

    assert passed == [True] + [False] * (FLOOD - 1)


@pytest.mark.parametrize("path", PATHS)
def test_the_next_line_after_the_interval_carries_the_suppressed_count(path: str) -> None:
    clock = Clock()
    sampler = InternalAccessLogSampler(clock)
    first = line(path, 401)
    assert sampler.filter(first) and not hasattr(first, "suppressed")
    for _ in range(FLOOD - 1):
        sampler.filter(line(path, 401))
    clock.now += INTERVAL_S - 0.1
    assert not sampler.filter(line(path, 401))
    clock.now += 0.1
    again = line(path, 401)

    assert sampler.filter(again)
    assert again.suppressed == FLOOD  # type: ignore[attr-defined]
    after = line(path, 401)
    clock.now += INTERVAL_S
    assert sampler.filter(after) and not hasattr(after, "suppressed")


@pytest.mark.parametrize("status", sorted(SAMPLED_STATUSES))
def test_every_refusal_status_of_a_policy_route_shares_one_bucket(status: int) -> None:
    sampler = InternalAccessLogSampler(Clock())
    assert sampler.filter(line(POLICY_PATH, 401))

    assert not sampler.filter(line(POLICY_PATH_V2, status))


@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize("status", [200, 422, 500])
def test_other_statuses_of_a_policy_route_are_never_dropped(path: str, status: int) -> None:
    sampler = InternalAccessLogSampler(Clock())
    assert sampler.filter(line(path, 401))

    assert all(sampler.filter(line(path, status)) for _ in range(FLOOD))


@pytest.mark.parametrize("route", [REPORT_PATH, "/v1/sandboxes", "/healthz", "unmatched"])
def test_other_routes_are_never_dropped_by_the_internal_sampler(route: str) -> None:
    sampler = InternalAccessLogSampler(Clock())
    assert sampler.filter(line(POLICY_PATH, 401))

    assert all(sampler.filter(line(route, 401)) for _ in range(FLOOD))


def test_a_record_without_route_or_status_passes() -> None:
    sampler = InternalAccessLogSampler(Clock())
    bare = logging.LogRecord(ACCESS_LOGGER, logging.INFO, __file__, 1, "other", (), None)

    assert sampler.filter(bare) and sampler.filter(bare)


def test_a_clock_that_moves_back_lets_one_line_through() -> None:
    clock = Clock()
    sampler = InternalAccessLogSampler(clock)
    assert sampler.filter(line(POLICY_PATH, 401))
    assert not sampler.filter(line(POLICY_PATH, 401))
    clock.now -= 500.0
    moved = line(POLICY_PATH, 401)

    assert sampler.filter(moved)
    assert moved.suppressed == 1  # type: ignore[attr-defined]


# --- the filter: the trailing-slash 307 ------------------------------------------------------


def test_a_marked_unmatched_307_flood_passes_one_line(marked: None) -> None:
    sampler = InternalAccessLogSampler(Clock())

    passed = [sampler.filter(line("unmatched", REDIRECT_STATUS)) for _ in range(FLOOD)]

    assert REDIRECT_STATUS == 307
    assert passed == [True] + [False] * (FLOOD - 1)


def test_the_redirect_and_the_policy_refusals_share_one_count(marked: None) -> None:
    clock = Clock()
    sampler = InternalAccessLogSampler(clock)
    assert sampler.filter(line("unmatched", 307))
    for _ in range(3):
        assert not sampler.filter(line(POLICY_PATH, 401))
    assert not sampler.filter(line("unmatched", 307))
    clock.now += INTERVAL_S
    carrying = line(POLICY_PATH, 401)

    assert sampler.filter(carrying)
    assert carrying.suppressed == 4  # type: ignore[attr-defined]


def test_an_unmarked_unmatched_307_is_never_dropped() -> None:
    sampler = InternalAccessLogSampler(Clock())
    assert sampler.filter(line(POLICY_PATH, 401))

    assert all(sampler.filter(line("unmatched", 307)) for _ in range(FLOOD))


def test_a_marked_record_of_another_shape_is_never_dropped(marked: None) -> None:
    sampler = InternalAccessLogSampler(Clock())
    assert sampler.filter(line(POLICY_PATH, 401))

    assert all(sampler.filter(line("unmatched", 404)) for _ in range(FLOOD))
    assert all(sampler.filter(line("/v1/sandboxes", 307)) for _ in range(FLOOD))


def test_the_mark_ends_with_the_request() -> None:
    sampler = InternalAccessLogSampler(Clock())
    assert sampler.filter(line(POLICY_PATH, 401))
    with mark_internal_redirect():
        pass

    assert all(sampler.filter(line("unmatched", 307)) for _ in range(FLOOD))


# --- the installation ------------------------------------------------------------------------


def test_installing_twice_leaves_exactly_one_internal_sampler() -> None:
    logger = logging.getLogger(ACCESS_LOGGER)

    first = install_internal_access_log_sampler()
    second = install_internal_access_log_sampler()

    assert internal_samplers(logger) == [second] and first is not second


def test_the_report_installer_clears_the_internal_one_but_not_the_other_way_round() -> None:
    logger = logging.getLogger(ACCESS_LOGGER)

    install_internal_access_log_sampler()
    from_report = install_report_access_log_sampler()
    assert internal_samplers(logger) == [] and report_samplers(logger) == [from_report]

    internal = install_internal_access_log_sampler()
    assert internal_samplers(logger) == [internal] and report_samplers(logger) == [from_report]


def test_the_reset_removes_both_samplers() -> None:
    logger = logging.getLogger(ACCESS_LOGGER)
    install_internal_access_log_sampler()
    install_report_access_log_sampler()

    remove_report_access_log_sampler()
    remove_report_access_log_sampler()

    assert internal_samplers(logger) == []
    assert report_samplers(logger) == []


@pytest.mark.parametrize(
    ("overrides", "expected"),
    [
        ({}, 1),
        ({"egress_report_route_enabled": False}, 1),
        ({"egress_policy_route_enabled": False}, 1),
        ({"egress_report_route_enabled": False, "egress_policy_route_enabled": False}, 0),
    ],
)
def test_the_app_installs_the_internal_sampler_when_an_internal_route_is_mounted(
    make_app: AppFactory, overrides: dict[str, Any], expected: int
) -> None:
    logger = logging.getLogger(ACCESS_LOGGER)

    make_app(**overrides)
    make_app(**overrides)

    assert len(internal_samplers(logger)) == expected


# --- through create_app() ----------------------------------------------------------------------


@pytest.mark.parametrize("path", PATHS)
async def test_an_unsigned_policy_flood_writes_one_access_line_and_the_metrics_count_all(
    make_app: AppFactory, caplog: pytest.LogCaptureFixture, path: str
) -> None:
    app = make_app()
    clock = Clock()
    install_internal_access_log_sampler(clock)
    caplog.set_level(logging.INFO, logger=ACCESS_LOGGER)
    before = http_count(path, 401)

    for _ in range(FLOOD):
        assert (await call(app, BODY, None, path=path)).status == 401

    assert len(access_lines(caplog, path, 401)) == 1
    assert http_count(path, 401) - before == FLOOD
    clock.now += INTERVAL_S
    assert (await call(app, BODY, None, path=path)).status == 401
    lines = access_lines(caplog, path, 401)
    assert len(lines) == 2
    assert lines[1].suppressed == FLOOD - 1


async def test_a_policy_flood_with_a_bad_mac_is_sampled_too(
    make_app: AppFactory, caplog: pytest.LogCaptureFixture
) -> None:
    app = make_app()
    install_internal_access_log_sampler(Clock())
    caplog.set_level(logging.INFO, logger=ACCESS_LOGGER)
    header = signed(POLICY_PATH_V2, BODY)  # a v2 header on the v1 path: a bad request MAC

    for _ in range(FLOOD):
        assert (await call(app, BODY, header, path=POLICY_PATH)).status == 401

    assert len(access_lines(caplog, POLICY_PATH, 401)) == 1


@pytest.mark.parametrize("path", PATHS)
async def test_a_signed_policy_200_and_a_422_keep_their_access_lines(
    make_app: AppFactory, caplog: pytest.LogCaptureFixture, path: str
) -> None:
    app = make_app()
    install_internal_access_log_sampler(Clock())
    caplog.set_level(logging.INFO, logger=ACCESS_LOGGER)
    for _ in range(FLOOD):
        await call(app, BODY, None, path=path)
    bad = b'{"nonce":"bm9uY2U"}'

    for _ in range(3):
        assert (await call(app, BODY, signed(path, BODY), path=path)).status == 200
        assert (await call(app, bad, signed(path, bad), path=path)).status == 422

    assert len(access_lines(caplog, path, 200)) == 3
    assert len(access_lines(caplog, path, 422)) == 3
    assert len(access_lines(caplog, path, 401)) == 1


async def test_the_report_route_lines_are_left_to_the_report_sampler(
    make_app: AppFactory, caplog: pytest.LogCaptureFixture
) -> None:
    app = make_app()
    remove_report_access_log_sampler()  # the one the app installed: only the internal one is left
    install_internal_access_log_sampler(Clock())
    caplog.set_level(logging.INFO, logger=ACCESS_LOGGER)
    body = encode_report(report(1))

    for _ in range(3):
        assert (await call(app, body, None)).status == 401

    assert len(access_lines(caplog, REPORT_PATH, 401)) == 3


async def _post(app: FastAPI, path: str) -> Wire:
    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST",
        "scheme": "http", "path": path, "raw_path": path.encode(),
        "query_string": b"", "root_path": "", "headers": [], "client": ("10.0.0.7", 40000),
        "server": ("api.test", 8000), "extensions": {},
    }
    wire = Wire([b""])
    await app(scope, wire.receive, wire.send)
    return wire


@pytest.mark.parametrize("path", [REPORT_PATH, POLICY_PATH, POLICY_PATH_V2])
async def test_a_flood_of_the_trailing_slash_307_writes_one_access_line(
    make_app: AppFactory, caplog: pytest.LogCaptureFixture, path: str
) -> None:
    app = make_app()
    clock = Clock()
    install_internal_access_log_sampler(clock)
    caplog.set_level(logging.INFO, logger=ACCESS_LOGGER)
    before = http_count("unmatched", 307)

    for _ in range(FLOOD):
        wire = await _post(app, path + "/")
        assert wire.status == 307 and wire.headers["location"].endswith(path)

    assert len(access_lines(caplog, "unmatched", 307)) == 1
    assert http_count("unmatched", 307) - before == FLOOD
    clock.now += INTERVAL_S
    await _post(app, path + "/")
    lines = access_lines(caplog, "unmatched", 307)
    assert len(lines) == 2
    assert lines[1].suppressed == FLOOD - 1


async def test_a_307_of_another_path_keeps_every_access_line(
    make_app: AppFactory, caplog: pytest.LogCaptureFixture
) -> None:
    app = make_app()
    install_internal_access_log_sampler(Clock())
    caplog.set_level(logging.INFO, logger=ACCESS_LOGGER)

    for _ in range(5):
        assert (await _post(app, "/v1/sandboxes/")).status == 307

    assert len(access_lines(caplog, "unmatched", 307)) == 5


async def test_a_redirect_of_an_internal_path_leaves_no_mark_on_the_next_request(
    make_app: AppFactory, caplog: pytest.LogCaptureFixture
) -> None:
    app = make_app()
    install_internal_access_log_sampler(Clock())
    caplog.set_level(logging.INFO, logger=ACCESS_LOGGER)

    await _post(app, POLICY_PATH + "/")
    assert (await _post(app, "/v1/sandboxes/")).status == 307
    assert (await _post(app, "/v1/sandboxes/")).status == 307

    assert len(access_lines(caplog, "unmatched", 307)) == 3

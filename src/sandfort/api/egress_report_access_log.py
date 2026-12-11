"""Sampling of the access log line for refused internal egress requests (B227, B254).

``TelemetryMiddleware`` sits outside routing and writes one ``request completed`` line to the
``sandfort.access`` logger per HTTP request. The report route counts its own refusals in a log
line written at most once a minute, and the policy routes write no line of their own, so a policy
refusal is visible only through the sampled access line and the HTTP metrics. Without the filters
a caller without the secret who can reach a route would grow the access log by one line per
request. Two filters on that logger hold the lines
back. Each passes one line per interval (a minute) and the next line that passes carries the number
of lines held back since the last one as ``suppressed``:

- ``ReportAccessLogSampler`` (B227): a refusal status (401, 405, 408, 413 or 503) on the report
  route.
- ``InternalAccessLogSampler`` (B254): the same refusal statuses on the two policy routes
  (``/internal/egress/v1/policies`` and ``/v2/policies``), and the 307 that an internal egress path
  with a trailing slash draws. That 307 is logged under the route ``unmatched`` and the record has
  no path, so ``InternalRedirectMarker`` (an ASGI middleware) notes that the request path starts
  with ``/internal/egress/`` and the answer is a 307, in a context variable the filter reads. The
  mark is a per request object, so it ends with the request.

Every other line passes untouched: a 200 or a 422 of a policy route, any other route, every other
307 and every record without a route and status. The HTTP metrics are counted in the middleware
before the log call, so they still count every request.

The logger is process-global, so each ``install_*`` function replaces the sampler of its own
kind it installed earlier instead of stacking a second (the report one takes the internal one off
too), and ``remove_report_access_log_sampler`` takes both kinds off so a test starts clean.
``include_optional_routes`` installs the report sampler when the report route is mounted and the
internal sampler with the marker when either internal route is mounted. The ingress controller's
own access log is not covered.
"""

import logging
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from sandfort.egress.policy_wire import POLICY_PATH, POLICY_PATH_V2
from sandfort.egress.report_wire import REPORT_PATH
from sandfort.observability.tracing import UNMATCHED_ROUTE

ACCESS_LOGGER = "sandfort.access"
# 405 is the answer to any method but POST on the report path, which needs no secret to draw.
SAMPLED_STATUSES = frozenset({401, 405, 408, 413, 503})
SAMPLE_INTERVAL_S = 60.0
POLICY_ROUTES = frozenset({POLICY_PATH, POLICY_PATH_V2})
INTERNAL_PREFIX = "/internal/egress/"
REDIRECT_STATUS = 307
_MARK = "internal_redirect"
# One dict per request, set by the marker before the app runs. A dict (not a bool) so that the
# answer, which may be sent from another task, still reaches the context the access log runs in.
_request_mark: ContextVar[dict[str, bool] | None] = ContextVar("egress_request_mark", default=None)


class _IntervalSampler(logging.Filter):
    """Pass one matching line per interval and count the ones held back."""

    def __init__(
        self, clock: Callable[[], float] = time.monotonic, interval_s: float = SAMPLE_INTERVAL_S
    ) -> None:
        super().__init__()
        self._clock = clock
        self._interval_s = interval_s
        self._last_passed: float | None = None
        self._suppressed = 0
        self._lock = threading.Lock()

    def _is_sampled(self, record: logging.LogRecord) -> bool:
        raise NotImplementedError

    def filter(self, record: logging.LogRecord) -> bool:
        if not self._is_sampled(record):
            return True
        now = self._clock()
        with self._lock:
            last = self._last_passed
            if last is not None and 0 <= now - last < self._interval_s:
                self._suppressed += 1
                return False
            self._last_passed = now
            held, self._suppressed = self._suppressed, 0
        if held:
            record.suppressed = held
        return True


class ReportAccessLogSampler(_IntervalSampler):
    """Pass one refusal line of the report route per interval, count the others."""

    def _is_sampled(self, record: logging.LogRecord) -> bool:
        return (
            getattr(record, "route", None) == REPORT_PATH
            and getattr(record, "status", None) in SAMPLED_STATUSES
        )


class InternalAccessLogSampler(_IntervalSampler):
    """Pass one line per interval of the policy route refusals and the internal 307 redirects."""

    def _is_sampled(self, record: logging.LogRecord) -> bool:
        route = getattr(record, "route", None)
        status = getattr(record, "status", None)
        if route in POLICY_ROUTES:
            return status in SAMPLED_STATUSES
        return route == UNMATCHED_ROUTE and status == REDIRECT_STATUS and _is_marked()


def _is_marked() -> bool:
    mark = _request_mark.get()
    return mark is not None and mark.get(_MARK, False)


@contextmanager
def mark_internal_redirect() -> Iterator[None]:
    """Mark the current request as an internal egress 307 for the length of the block."""
    token = _request_mark.set({_MARK: True})
    try:
        yield
    finally:
        _request_mark.reset(token)


class InternalRedirectMarker:
    """ASGI middleware: mark a 307 answer to a path under ``/internal/egress/``.

    The access log record has no path, so this is how the sampler tells such a redirect from the
    307 of any other path. It reads the path and the status and changes neither.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        mark = {_MARK: False}
        internal = str(scope.get("path", "")).startswith(INTERNAL_PREFIX)

        async def send_marking(message: Message) -> None:
            if (
                internal
                and message["type"] == "http.response.start"
                and int(message["status"]) == REDIRECT_STATUS
            ):
                mark[_MARK] = True
            await send(message)

        token = _request_mark.set(mark)
        try:
            await self.app(scope, receive, send_marking)
        finally:
            _request_mark.reset(token)


def _install(sampler: _IntervalSampler) -> None:
    logging.getLogger(ACCESS_LOGGER).addFilter(sampler)


def _remove(kind: type[_IntervalSampler]) -> None:
    logger = logging.getLogger(ACCESS_LOGGER)
    for existing in [f for f in logger.filters if isinstance(f, kind)]:
        logger.removeFilter(existing)


def install_report_access_log_sampler(
    clock: Callable[[], float] = time.monotonic,
) -> ReportAccessLogSampler:
    """Put a fresh report sampler on the access logger, replacing every sampler installed before.

    The internal sampler goes too, so a test that installs a clock of its own starts from one
    sampler. ``include_optional_routes`` installs this one first.
    """
    remove_report_access_log_sampler()
    sampler = ReportAccessLogSampler(clock)
    _install(sampler)
    return sampler


def install_internal_access_log_sampler(
    clock: Callable[[], float] = time.monotonic,
) -> InternalAccessLogSampler:
    """Put a fresh policy and redirect sampler on the access logger, keeping the report one."""
    _remove(InternalAccessLogSampler)
    sampler = InternalAccessLogSampler(clock)
    _install(sampler)
    return sampler


def remove_report_access_log_sampler() -> None:
    """Take every sampler off the access logger (a test reset; a no-op when none is there)."""
    _remove(_IntervalSampler)

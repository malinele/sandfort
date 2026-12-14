"""A per-key limit on failed image pulls of ``POST /v1/snapshots`` (register), B278 step 6.

Registering pulls inline, so its answer tells the caller whether a registry reference exists
and is reachable from the server. Ten failed pulls inside 600 s from one key turn every further
register of that key into 429 ``RATE_LIMITED`` with ``Retry-After``, before anything is pulled.
A pull that is still running holds one of the ten slots until it ends, so registers sent at the
same time cannot pass the limit before the first failure is known. A success neither counts nor
resets the window; a policy refusal (422) makes no pull and is not counted. Both give back the
slot they held, as does a cancelled request.

The key is the org plus the API key, or the org plus the user for a session (a session token
id changes with every sign-on, so it would reset the count). The window lives in the memory of
each api process: with several api processes each one keeps its own count, and a restart
clears it. At most ``MAX_TRACKED_KEYS`` keys are kept, counting keys with a pull running; past
that the key with the oldest last failure is dropped first, and when every kept key has a pull
running a new key is refused with ``Retry-After`` of one second. The limiter is off when
``SANDFORT_RATE_LIMIT_ENABLED`` is false.
"""

import math
from collections import OrderedDict, deque
from datetime import datetime, timedelta
from typing import Any, NoReturn

from sandfort.api.deps import SETTINGS_ATTR
from sandfort.auth.principal import Principal
from sandfort.clock import Clock, SystemClock
from sandfort.config import Settings
from sandfort.errors import RateLimited

REGISTER_PULL_FAILURE_LIMIT = 10  # failed pulls one key may make inside the window
REGISTER_PULL_FAILURE_WINDOW_S = 600  # sliding window, seconds
REGISTER_PULL_LIMITED_MESSAGE = "too many failed image pulls from this key; retry later"
REGISTER_PULL_LIMITER_ATTR = "register_pull_failure_limiter"
MAX_TRACKED_KEYS = 10000  # bound on the keys kept in memory per api process
MIN_RETRY_AFTER_S = 1


class RegisterPullFailures:
    """A sliding window of failed pull times per key, plus the pulls each key has running.

    A pull that is still running holds one of the key's ``REGISTER_PULL_FAILURE_LIMIT`` slots
    from ``begin`` until ``end``, so registers sent at the same time cannot all pass before the
    first failure is known. Keys with failures are ordered by their last failure, so the front
    of the map is the key that expires first and the one to evict first; the count of running
    pulls is never evicted, so a reserved slot is always given back. There is no await inside,
    so one event loop sees every call as atomic.
    """

    def __init__(self, clock: Clock, *, max_keys: int = MAX_TRACKED_KEYS) -> None:
        self._clock = clock
        self._max_keys = max_keys
        self._window = timedelta(seconds=REGISTER_PULL_FAILURE_WINDOW_S)
        self._failures: OrderedDict[str, deque[datetime]] = OrderedDict()
        self._in_flight: dict[str, int] = {}

    def begin(self, key: str) -> None:
        """Reserve a slot for one pull of ``key``, or raise ``RateLimited`` when none is free.

        Every ``begin`` that returns must be matched by exactly one ``end``.
        """
        now = self._clock.now()
        self._prune(now)
        times = self._live(key, now)
        running = self._in_flight.get(key, 0)
        if (0 if times is None else len(times)) + running >= REGISTER_PULL_FAILURE_LIMIT:
            self._refuse(times, now)
        if running == 0:
            self._make_room(keep=key)
            if self._tracked() >= self._max_keys and key not in self._failures:
                self._refuse(None, now)  # every tracked key has a pull running
        self._in_flight[key] = running + 1

    def end(self, key: str, *, failed: bool) -> None:
        """Release the slot ``begin`` reserved; a failed pull is counted at this moment."""
        running = self._in_flight.get(key, 0) - 1
        if running > 0:
            self._in_flight[key] = running
        else:
            self._in_flight.pop(key, None)
        if failed:
            self._record_failure(key)

    def tracked_keys(self) -> int:
        """How many keys hold a failure or a running pull (expired keys may linger until a call)."""
        return len(self._failures.keys() | self._in_flight.keys())

    def _refuse(self, times: deque[datetime] | None, now: datetime) -> NoReturn:
        # With all slots held by running pulls there is no failure to time, so the earliest
        # retry is the minimum; otherwise the oldest failure must leave the window first.
        remaining = 0.0 if not times else (times[0] + self._window - now).total_seconds()
        retry_after_s = max(MIN_RETRY_AFTER_S, math.ceil(remaining))
        raise RateLimited(
            REGISTER_PULL_LIMITED_MESSAGE,
            retry_after_s=retry_after_s,
            details={"retry_after_s": retry_after_s},
        )

    def _record_failure(self, key: str) -> None:
        now = self._clock.now()
        self._prune(now)
        times = self._live(key, now) or deque(maxlen=REGISTER_PULL_FAILURE_LIMIT)
        times.append(now)
        self._failures[key] = times
        self._failures.move_to_end(key)
        self._make_room(keep=key, extra=0)

    def _tracked(self) -> int:
        """Keys held in memory; a key in both maps counts twice, which only evicts sooner."""
        return len(self._failures) + len(self._in_flight)

    def _make_room(self, *, keep: str, extra: int = 1) -> None:
        """Evict the stalest failure keys (never ``keep``) until ``extra`` more keys fit."""
        while self._failures and self._tracked() + extra > self._max_keys:
            oldest = next(iter(self._failures))
            if oldest == keep:
                return
            del self._failures[oldest]

    def _expired(self, moment: datetime, now: datetime) -> bool:
        return now - moment >= self._window

    def _prune(self, now: datetime) -> None:
        """Drop keys whose last failure has left the window, from the front of the map."""
        while self._failures:
            key, times = next(iter(self._failures.items()))
            if not self._expired(times[-1], now):
                return
            del self._failures[key]

    def _live(self, key: str, now: datetime) -> deque[datetime] | None:
        """The failures of ``key`` still inside the window; the key is dropped when none are."""
        times = self._failures.get(key)
        if times is None:
            return None
        while times and self._expired(times[0], now):
            times.popleft()
        if not times:
            del self._failures[key]
            return None
        return times


def register_pull_key(principal: Principal) -> str:
    """The org plus the user for a session, else the org plus the API key; never the org alone."""
    if principal.user_id is not None:
        return f"{principal.org_id}:user:{principal.user_id}"
    return f"{principal.org_id}:{principal.key_id}"


def register_pull_failures(state: Any) -> RegisterPullFailures | None:
    """The app's limiter, created on first use; ``None`` when rate limiting is switched off."""
    settings = getattr(state, SETTINGS_ATTR, None)
    if isinstance(settings, Settings) and not settings.rate_limit_enabled:
        return None
    limiter = getattr(state, REGISTER_PULL_LIMITER_ATTR, None)
    if not isinstance(limiter, RegisterPullFailures):  # no await here, so one limiter per app
        limiter = RegisterPullFailures(SystemClock())
        setattr(state, REGISTER_PULL_LIMITER_ATTR, limiter)
    return limiter

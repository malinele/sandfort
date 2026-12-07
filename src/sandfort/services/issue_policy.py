"""Duplicate and rate rules of the B55 issue report (pure functions).

The caller fetches the audit rows (newest first, at most a page) and passes them in, so nothing
here touches the database or the clock. A row counts for a window while ``now - occurred_at`` is
smaller than the window: a window is half open, so a row is out of it exactly one window after
it was written.
"""

import math
from collections.abc import Sequence
from datetime import UTC, datetime

from sandfort.domain.events import AuditEvent
from sandfort.domain.issue_report import (
    DEDUPE_SCAN_ROWS,
    DEDUPE_WINDOW_S,
    PER_KEY_HOURLY,
    PER_SANDBOX_HOURLY,
)

HOUR_S = 3600


def _utc(moment: datetime) -> datetime:
    return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment


def _age_s(row: AuditEvent, now: datetime) -> float:
    return (_utc(now) - _utc(row.occurred_at)).total_seconds()


def find_duplicate(rows: Sequence[AuditEvent], digest: str, now: datetime) -> AuditEvent | None:
    """The newest of the first ``DEDUPE_SCAN_ROWS`` rows whose ``details.sha256`` is ``digest``
    and that is younger than ``DEDUPE_WINDOW_S``; ``None`` when there is none."""
    newest: AuditEvent | None = None
    for row in rows[:DEDUPE_SCAN_ROWS]:
        if row.details.get("sha256") != digest or _age_s(row, now) >= DEDUPE_WINDOW_S:
            continue
        if newest is None or _utc(row.occurred_at) > _utc(newest.occurred_at):
            newest = row
    return newest


def _wait_s(rows: Sequence[AuditEvent], limit: int, now: datetime) -> int:
    """Seconds until one more row fits under ``limit`` in the last hour; 0 when it fits now."""
    ages = sorted((age for row in rows if (age := _age_s(row, now)) < HOUR_S), reverse=True)
    if len(ages) < limit:
        return 0
    # The oldest rows leave first. One more fits once only ``limit - 1`` rows are left, so the
    # row to wait for is the one at position ``len - limit`` in oldest-first order.
    leaving_age = ages[len(ages) - limit]
    return min(HOUR_S, max(1, math.ceil(HOUR_S - leaving_age)))


def retry_after_s(
    sandbox_rows: Sequence[AuditEvent], key_rows: Sequence[AuditEvent], now: datetime
) -> int:
    """0 when another report fits under both hourly limits, else the seconds (1 to 3600) to wait.

    ``sandbox_rows`` are the reports filed for the sandbox and ``key_rows`` those filed by the
    key. The longer of the two waits is returned.
    """
    return max(
        _wait_s(sandbox_rows, PER_SANDBOX_HOURLY, now), _wait_s(key_rows, PER_KEY_HOURLY, now)
    )

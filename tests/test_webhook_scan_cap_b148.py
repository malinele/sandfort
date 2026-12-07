"""B148 (round 117): the delivery scan stops at ``SCAN_CAP`` rows and resumes at the last one.

``_matching`` in ``sandfort.api.routes.webhook_deliveries`` reads batches and skips rows a filter
rejects. When ``scanned >= SCAN_CAP`` it stops and hands back the id of the last scanned row.
Changing ``>=`` to ``>`` passed ``tests/test_webhook_api_detail_r60.py``, because that test only
checks that a cursor comes back, not at which row. These cases patch ``SCAN_BATCH`` and
``SCAN_CAP`` small, feed ``_matching`` a fixed list of rows, and pin the exact resume row.
"""

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

import pytest

import sandfort.api.routes.webhook_deliveries as deliveries
from sandfort.db.repositories.ports import WebhookDeliveryRecord

WHEN = datetime(2026, 12, 2, tzinfo=UTC)


def _row(number: int, event_type: str) -> WebhookDeliveryRecord:
    return WebhookDeliveryRecord(
        id=f"whd_{number:02d}", endpoint_id="whe_1", event_id=f"evt_{number}", state="failed",
        attempts=1, next_attempt_at=None, last_status=500, created_at=WHEN, updated_at=WHEN,
        event_type=event_type,
    )  # fmt: skip


class _Queries:
    """Answers ``list_deliveries`` from a fixed list in id order and records each read."""

    def __init__(self, rows: Sequence[WebhookDeliveryRecord]) -> None:
        self.rows = rows
        self.reads: list[tuple[str | None, int]] = []

    async def list_deliveries(
        self, org_id: str, endpoint_id: str, *, cursor: str | None = None, limit: int = 50
    ) -> Sequence[WebhookDeliveryRecord]:
        self.reads.append((cursor, limit))
        later = [row for row in self.rows if cursor is None or row.id > cursor]
        return later[:limit]


def _scan_with(
    monkeypatch: pytest.MonkeyPatch, rows: Sequence[WebhookDeliveryRecord], *, batch: int, cap: int
) -> _Queries:
    queries = _Queries(rows)
    monkeypatch.setattr(deliveries, "SCAN_BATCH", batch)
    monkeypatch.setattr(deliveries, "SCAN_CAP", cap)
    monkeypatch.setattr(deliveries, "delivery_queries", lambda uow: queries)
    return queries


async def _matching(event_type: str, want: int = 10) -> Any:
    return await deliveries._matching(object(), "org_1", "whe_1", None, want, event_type, None)  # type: ignore[arg-type]


async def test_the_scan_stops_at_the_row_where_the_cap_is_reached(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rows = [_row(number, "sandbox.started") for number in range(1, 9)]
    queries = _scan_with(monkeypatch, rows, batch=2, cap=4)

    scan = await _matching("sandbox.error")

    assert scan.rows == []
    assert scan.resume_after == "whd_04"  # four rows scanned, the fourth one is the resume row
    assert queries.reads == [(None, 2), ("whd_02", 2)]  # no third read once the cap is met


async def test_a_scan_that_ends_exactly_on_a_full_batch_at_the_cap_still_resumes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rows = [_row(number, "sandbox.started") for number in range(1, 5)]  # exactly cap rows
    queries = _scan_with(monkeypatch, rows, batch=2, cap=4)

    scan = await _matching("sandbox.error")

    assert scan.resume_after == "whd_04"
    assert len(queries.reads) == 2


async def test_a_scan_below_the_cap_keeps_reading_and_ends_without_a_resume_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rows = [_row(number, "sandbox.started") for number in range(1, 4)]  # 3 rows, cap 4
    queries = _scan_with(monkeypatch, rows, batch=2, cap=4)

    scan = await _matching("sandbox.error")

    assert (scan.rows, scan.resume_after) == ([], None)
    assert queries.reads == [(None, 2), ("whd_02", 2)]


async def test_matches_found_before_the_cap_are_returned_with_the_resume_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    kinds = ["sandbox.error", "sandbox.started", "sandbox.error", "sandbox.started"]
    rows = [_row(number, kind) for number, kind in enumerate(kinds * 2, start=1)]
    _scan_with(monkeypatch, rows, batch=2, cap=4)

    scan = await _matching("sandbox.error")

    assert [row.id for row in scan.rows] == ["whd_01", "whd_03"]
    assert scan.resume_after == "whd_04"

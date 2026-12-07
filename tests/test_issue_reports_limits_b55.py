"""B55: the hourly limits and the duplicate rule of issue reports, on a frozen clock.

A sandbox may file 10 reports and a key 30 in a rolling hour, counted from the audit rows. The
next one answers 429 ``RATE_LIMITED`` with ``details.retry_after_s`` and a ``Retry-After``
header. A report identical to one filed in the last 24 hours answers 200 with that report and
writes nothing, so it neither counts nor is refused at the limit.
"""

from collections.abc import Awaitable, Callable
from datetime import timedelta
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from sandfort.clock import FrozenClock
from sandfort.db.repositories.ports import AuditRepository
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.issue_report import IssueCategory
from sandfort.services.audit import AuditRecorder
from sandfort.services.events import OutboxEventPublisher
from sandfort.services.issue_reports import IssueInput, IssueReportService, Reporter
from test_issue_reports_api_b55 import (
    NOW,
    add_key,
    app,
    client,
    create_sandbox,
    issue_rows,
    key_pair,
    org_id,
    report,
    use_clock,
)

__all__ = ["app", "client", "key_pair", "org_id"]  # fixtures used by name
SAME_SUMMARY = "proxy gap"


@pytest.fixture
def clock(app: FastAPI) -> FrozenClock:
    frozen = FrozenClock(NOW)
    use_clock(app, frozen)
    return frozen


async def fill(
    client: httpx.AsyncClient, key: str, sandbox_id: str, count: int, tag: str = ""
) -> list[str]:
    ids = []
    for n in range(count):
        body = await report(client, key, sandbox_id, summary=f"finding {tag}{n}")
        ids.append(body["data"]["id"])
    return ids


async def test_the_eleventh_report_of_a_sandbox_within_an_hour_answers_429(
    app: FastAPI,
    client: httpx.AsyncClient,
    org_id: str,
    key_pair: tuple[str, str],
    clock: FrozenClock,
) -> None:
    key, _ = key_pair
    sandbox_id = await create_sandbox(client, key)
    for _ in range(10):
        await report(client, key, sandbox_id, summary=f"finding at {clock.now().isoformat()}")
        clock.advance(timedelta(minutes=1))

    response = await client.post(
        f"/v1/sandboxes/{sandbox_id}/issues",
        headers={"Authorization": f"Bearer {key}"},
        json={"category": "other", "summary": "one too many"},
    )

    assert response.status_code == 429, response.text
    error = response.json()["error"]
    assert error["code"] == "RATE_LIMITED"
    wait = error["details"]["retry_after_s"]
    # The oldest row is 10 minutes old, so it leaves the hour in 50 minutes.
    assert wait == 50 * 60
    assert 1 <= wait <= 3600
    assert response.headers["Retry-After"] == str(wait)
    assert len(await issue_rows(app, org_id)) == 10


async def test_the_thirty_first_report_of_a_key_answers_429_and_another_key_is_not_affected(
    app: FastAPI,
    client: httpx.AsyncClient,
    org_id: str,
    key_pair: tuple[str, str],
    clock: FrozenClock,
) -> None:
    key, _ = key_pair
    sandboxes = [await create_sandbox(client, key) for _ in range(4)]
    for index, sandbox_id in enumerate(sandboxes[:3]):
        await fill(client, key, sandbox_id, 10, tag=f"{index}-")
    clock.advance(timedelta(seconds=30))

    refused = await report(client, key, sandboxes[3], status=429)
    second, _ = await add_key(app, org_id)
    await report(client, second, sandboxes[3], status=201)

    assert refused["error"]["code"] == "RATE_LIMITED"
    assert refused["error"]["details"]["retry_after_s"] == 3600 - 30
    assert len(await issue_rows(app, org_id)) == 31


async def test_an_identical_report_at_the_limit_answers_200_with_the_first_id(
    app: FastAPI,
    client: httpx.AsyncClient,
    org_id: str,
    key_pair: tuple[str, str],
    clock: FrozenClock,
) -> None:
    key, _ = key_pair
    sandbox_id = await create_sandbox(client, key)
    ids = await fill(client, key, sandbox_id, 10)
    clock.advance(timedelta(minutes=5))

    body = await report(client, key, sandbox_id, status=200, summary="finding 0")

    assert body["data"]["id"] == ids[0]
    assert body["data"]["summary"] == "finding 0"
    assert len(await issue_rows(app, org_id)) == 10


async def test_a_duplicate_is_answered_from_any_key_and_does_not_count(
    app: FastAPI,
    client: httpx.AsyncClient,
    org_id: str,
    key_pair: tuple[str, str],
    clock: FrozenClock,
) -> None:
    key, _ = key_pair
    sandbox_id = await create_sandbox(client, key)
    first = await report(client, key, sandbox_id)
    second, _ = await add_key(app, org_id)

    for _ in range(15):
        again = await report(client, second, sandbox_id, status=200)
        assert again["data"]["id"] == first["data"]["id"]

    await fill(client, key, sandbox_id, 9)
    assert len(await issue_rows(app, org_id)) == 10


async def test_a_duplicate_older_than_a_day_is_a_new_report(
    app: FastAPI,
    client: httpx.AsyncClient,
    org_id: str,
    key_pair: tuple[str, str],
    clock: FrozenClock,
) -> None:
    key, _ = key_pair
    sandbox_id = await create_sandbox(client, key)
    first = await report(client, key, sandbox_id)
    clock.advance(timedelta(hours=23, minutes=59))
    await report(client, key, sandbox_id, status=200)
    clock.advance(timedelta(minutes=1))

    again = await report(client, key, sandbox_id, status=201)

    assert again["data"]["id"] != first["data"]["id"]
    assert len(await issue_rows(app, org_id)) == 2


async def test_an_hour_later_a_report_passes_again(
    app: FastAPI,
    client: httpx.AsyncClient,
    org_id: str,
    key_pair: tuple[str, str],
    clock: FrozenClock,
) -> None:
    key, _ = key_pair
    sandbox_id = await create_sandbox(client, key)
    await fill(client, key, sandbox_id, 10)
    clock.advance(timedelta(minutes=59, seconds=59))
    refused = await report(client, key, sandbox_id, status=429, summary="late")
    assert refused["error"]["details"]["retry_after_s"] == 1

    clock.advance(timedelta(seconds=1))
    await report(client, key, sandbox_id, status=201, summary="late")

    assert len(await issue_rows(app, org_id)) == 11


@pytest.mark.parametrize(
    ("category", "detail"),
    [("network_policy", "seen on port 443"), ("credential_exposure", "seen on port 80")],
)
async def test_a_report_that_differs_only_in_detail_or_category_is_a_new_report(
    app: FastAPI,
    client: httpx.AsyncClient,
    org_id: str,
    key_pair: tuple[str, str],
    clock: FrozenClock,
    category: str,
    detail: str,
) -> None:
    """The duplicate rule compares category, summary and detail, not the summary alone."""
    key, _ = key_pair
    sandbox_id = await create_sandbox(client, key)
    first = await report(
        client,
        key,
        sandbox_id,
        category="network_policy",
        summary=SAME_SUMMARY,
        detail="seen on port 80",
    )

    again = await report(
        client,
        key,
        sandbox_id,
        status=201,
        category=category,
        summary=SAME_SUMMARY,
        detail=detail,
    )

    assert again["data"]["id"] != first["data"]["id"]
    assert (again["data"]["category"], again["data"]["detail"]) == (category, detail)
    assert len(await issue_rows(app, org_id)) == 2


class AuditCallLog:
    """Passes every call to the audit repository through and logs its method name."""

    def __init__(self, inner: AuditRepository, calls: list[str]) -> None:
        self._inner = inner
        self._calls = calls

    def __getattr__(self, name: str) -> Callable[..., Awaitable[Any]]:
        method: Callable[..., Awaitable[Any]] = getattr(self._inner, name)

        async def logged(*args: Any, **kwargs: Any) -> Any:
            self._calls.append(name)
            return await method(*args, **kwargs)

        return logged


async def test_the_org_audit_lock_is_taken_before_the_reports_are_counted(
    app: FastAPI,
    client: httpx.AsyncClient,
    org_id: str,
    key_pair: tuple[str, str],
    clock: FrozenClock,
) -> None:
    """``latest_link`` locks the org row on Postgres, so it must come before the first count.

    The recorder calls ``latest_link`` again when it writes the row, which is after the counts
    and too late to keep two parallel reports from both passing the limit.
    """
    key, key_id = key_pair
    sandbox_id = await create_sandbox(client, key)
    calls: list[str] = []
    uow = UnitOfWork(app.state.session_factory)
    uow.audit = AuditCallLog(uow.audit, calls)  # type: ignore[assignment]
    service = IssueReportService(clock, AuditRecorder(clock), OutboxEventPublisher(clock))

    outcome = await service.report(
        uow, Reporter(org_id, key_id), sandbox_id, IssueInput(IssueCategory.OTHER, "lock order")
    )

    assert outcome.created
    assert "list" in calls
    assert calls.index("latest_link") < calls.index("list")

"""B55.4a: ``sandbox.issues.list`` and the async client of the Python SDK.

The server routes are ``POST`` and ``GET /v1/sandboxes/{id}/issues``. The SDK answers
``duplicate=True`` for a 200 and maps 429 and 404 to the existing typed errors. The sync
report tests are in ``test_sdk_issues_report_b55.py``.
"""

import sys
from pathlib import Path

SDK_SRC = Path(__file__).resolve().parents[1] / "sdk" / "python" / "src"
sys.path.insert(0, str(SDK_SRC))

import httpx  # noqa: E402
import pytest  # noqa: E402
import respx  # noqa: E402
import sandfort_sdk  # noqa: E402
from sandfort_sdk import AsyncClient, Client, NotFound, RateLimited  # noqa: E402
from tests.issues_sdk_support import (  # noqa: E402
    BASE,
    ISSUES_URL,
    KEY,
    SANDBOX_PAYLOAD,
    SANDBOX_URL,
    SID,
    envelope,
    error_envelope,
    issue_calls,
    report_payload,
    sent,
)


@pytest.fixture
def router():
    with respx.mock(base_url=BASE, assert_all_called=False) as mock:
        mock.get(SANDBOX_URL).respond(200, json=envelope(SANDBOX_PAYLOAD))
        yield mock


@pytest.fixture
def client(router):
    with Client(BASE, KEY, max_retries=0) as opened:
        yield opened


@pytest.fixture
def sandbox(client):
    return client.get(SID)


# --- list -----------------------------------------------------------------------------------


def test_list_parses_the_items_newest_first(router, sandbox):
    items = [
        report_payload(id="aud_2", created_at="2026-12-02T11:00:00+00:00", summary="newer"),
        report_payload(id="aud_1", created_at="2026-12-02T10:00:00+00:00", summary="older"),
    ]
    route = router.get(ISSUES_URL).respond(200, json=envelope(items))

    reports = sandbox.issues.list()

    assert isinstance(reports, tuple)
    assert [r.id for r in reports] == ["aud_2", "aud_1"]
    assert [r.summary for r in reports] == ["newer", "older"]
    assert all(r.duplicate is False for r in reports)
    assert route.calls.last.request.url.query == b""


def test_list_of_nothing_is_an_empty_tuple(router, sandbox):
    router.get(ISSUES_URL).respond(200, json=envelope([]))

    assert sandbox.issues.list() == ()


def test_list_404_raises_not_found(router, sandbox):
    router.get(ISSUES_URL).respond(404, json=error_envelope("NOT_FOUND", "sandbox not found"))

    with pytest.raises(NotFound):
        sandbox.issues.list()


def test_list_refuses_a_payload_that_is_not_a_list(router, sandbox):
    router.get(ISSUES_URL).respond(200, json=envelope({"id": "x"}))

    with pytest.raises(sandfort_sdk.InvalidResponseError):
        sandbox.issues.list()


def test_list_refuses_an_item_with_a_missing_field(router, sandbox):
    router.get(ISSUES_URL).respond(200, json=envelope([{"id": "aud_1"}]))

    with pytest.raises(sandfort_sdk.InvalidResponseError):
        sandbox.issues.list()


# --- async ----------------------------------------------------------------------------------


@pytest.fixture
async def async_sandbox(router):
    async with AsyncClient(BASE, KEY, max_retries=0) as opened:
        yield await opened.get(SID)


async def test_async_report_posts_and_parses_a_201(router, async_sandbox):
    route = router.post(ISSUES_URL).respond(201, json=envelope(report_payload()))

    report = await async_sandbox.issues.report("network_policy", "egress open", "curl worked")

    assert sent(route) == {
        "category": "network_policy",
        "summary": "egress open",
        "detail": "curl worked",
    }
    assert report.duplicate is False


async def test_async_200_is_a_duplicate(router, async_sandbox):
    router.post(ISSUES_URL).respond(200, json=envelope(report_payload()))

    report = await async_sandbox.issues.report("other", "x")

    assert report.duplicate is True


async def test_async_429_keeps_retry_after(router, async_sandbox):
    router.post(ISSUES_URL).respond(
        429, json=error_envelope("RATE_LIMITED", "slow"), headers={"Retry-After": "7"}
    )

    with pytest.raises(RateLimited) as caught:
        await async_sandbox.issues.report("other", "x")

    assert caught.value.retry_after_header_s == 7


async def test_async_404_raises_not_found(router, async_sandbox):
    router.post(ISSUES_URL).mock(
        return_value=httpx.Response(404, json=error_envelope("NOT_FOUND", "gone"))
    )

    with pytest.raises(NotFound):
        await async_sandbox.issues.report("other", "x")


@pytest.mark.parametrize(
    ("category", "summary"),
    [("nope", "x"), ("other", ""), ("other", "x" * 201), ("other", "a\x1b[31mb")],
)
async def test_async_bad_input_raises_value_error_with_no_request(
    router, async_sandbox, category, summary
):
    with pytest.raises(ValueError):
        await async_sandbox.issues.report(category, summary)

    assert issue_calls(router) == []


async def test_async_list_parses_the_items(router, async_sandbox):
    router.get(ISSUES_URL).respond(
        200, json=envelope([report_payload(id="aud_2"), report_payload(id="aud_1")])
    )

    reports = await async_sandbox.issues.list()

    assert [r.id for r in reports] == ["aud_2", "aud_1"]

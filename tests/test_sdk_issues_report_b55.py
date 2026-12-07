"""B55.4a: ``sandbox.issues.report`` of the Python SDK (sync client).

The server routes are ``POST`` and ``GET /v1/sandboxes/{id}/issues``. The SDK checks the
category and the text before any request, answers ``duplicate=True`` for a 200, and maps 429 and
404 to the existing typed errors. The listing and the async client are in
``test_sdk_issues_list_b55.py``.
"""

import sys
from pathlib import Path

SDK_SRC = Path(__file__).resolve().parents[1] / "sdk" / "python" / "src"
sys.path.insert(0, str(SDK_SRC))

import pytest  # noqa: E402
import respx  # noqa: E402
import sandfort_sdk  # noqa: E402
from sandfort_sdk import ISSUE_CATEGORIES, Client, IssueReport, NotFound, RateLimited  # noqa: E402
from sandfort_sdk.issues import MAX_DETAIL_CHARS, MAX_SUMMARY_CHARS, Issues  # noqa: E402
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

CATEGORIES = (
    "isolation_escape",
    "network_policy",
    "credential_exposure",
    "resource_limit",
    "audit_gap",
    "other",
)
BAD_INPUT = [
    ("category", "nope", "a summary"),
    ("summary", "other", ""),
    ("summary", "other", "x" * (MAX_SUMMARY_CHARS + 1)),
    ("summary", "other", "red \x1b[31m text"),
    ("summary", "other", "nul \x00 byte"),
    ("summary", "other", "bidi ‮ text"),
]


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


# --- the interface --------------------------------------------------------------------------


def test_the_categories_are_the_six_of_the_server():
    assert tuple(ISSUE_CATEGORIES) == CATEGORIES


def test_the_package_exports_the_report_type_and_the_categories():
    assert "IssueReport" in sandfort_sdk.__all__
    assert "ISSUE_CATEGORIES" in sandfort_sdk.__all__


def test_the_sandbox_handle_carries_an_issues_facade(sandbox):
    assert isinstance(sandbox.issues, Issues)


# --- report ---------------------------------------------------------------------------------


def test_report_posts_exactly_category_summary_and_detail(router, sandbox):
    route = router.post(ISSUES_URL).respond(201, json=envelope(report_payload()))

    sandbox.issues.report("network_policy", "egress open", "curl worked")

    assert sent(route) == {
        "category": "network_policy",
        "summary": "egress open",
        "detail": "curl worked",
    }


def test_report_detail_defaults_to_the_empty_string(router, sandbox):
    route = router.post(ISSUES_URL).respond(201, json=envelope(report_payload(detail="")))

    sandbox.issues.report("other", "a summary")

    assert sent(route)["detail"] == ""


def test_a_201_gives_a_new_report_with_every_field(router, sandbox):
    router.post(ISSUES_URL).respond(201, json=envelope(report_payload(redacted=True)))

    report = sandbox.issues.report("network_policy", "egress open", "curl worked")

    assert isinstance(report, IssueReport)
    assert report.duplicate is False
    assert report.redacted is True
    assert report.id == "aud_01HYYYYYYYYYYYYYYYYYYYYYYY"
    assert (report.sandbox_id, report.category) == (SID, "network_policy")
    assert (report.summary, report.detail) == ("egress open", "curl worked")
    assert report.sha256 == "a" * 64
    assert report.created_at.isoformat() == "2026-12-02T10:00:00+00:00"


def test_a_200_marks_the_report_as_a_duplicate(router, sandbox):
    router.post(ISSUES_URL).respond(200, json=envelope(report_payload()))

    report = sandbox.issues.report("network_policy", "egress open", "curl worked")

    assert report.duplicate is True


def test_the_report_is_frozen(router, sandbox):
    router.post(ISSUES_URL).respond(201, json=envelope(report_payload()))
    report = sandbox.issues.report("other", "x")

    with pytest.raises(AttributeError):
        report.summary = "changed"  # type: ignore[misc]


def test_a_429_raises_the_rate_limit_error_and_keeps_retry_after(router, sandbox):
    router.post(ISSUES_URL).respond(
        429,
        json=error_envelope("RATE_LIMITED", "issue report limit reached", {"retry_after_s": 42}),
        headers={"Retry-After": "42"},
    )

    with pytest.raises(RateLimited) as caught:
        sandbox.issues.report("other", "x")

    assert caught.value.retry_after_s == 42
    assert caught.value.retry_after_header_s == 42


def test_a_404_raises_not_found(router, sandbox):
    router.post(ISSUES_URL).respond(404, json=error_envelope("NOT_FOUND", "sandbox not found"))

    with pytest.raises(NotFound):
        sandbox.issues.report("other", "x")


@pytest.mark.parametrize(("field", "category", "summary"), BAD_INPUT)
def test_a_bad_category_or_summary_raises_value_error_with_no_request(
    router, sandbox, field, category, summary
):
    with pytest.raises(ValueError, match=field):
        sandbox.issues.report(category, summary)

    assert issue_calls(router) == []


@pytest.mark.parametrize(
    "detail", ["d" * (MAX_DETAIL_CHARS + 1), "a \x07 bell", "a \x1b[0m escape", "x   sep"]
)
def test_a_bad_detail_raises_value_error_with_no_request(router, sandbox, detail):
    with pytest.raises(ValueError, match="detail"):
        sandbox.issues.report("other", "fine", detail)

    assert issue_calls(router) == []


@pytest.mark.parametrize(
    "text",
    [
        "a \u200b b",  # zero width space
        "a \ufeff b",  # byte order mark
        "a \u2060 b",  # word joiner
        "a \u2064 b",  # invisible plus
        "a \U000e0041 b",  # tag latin capital letter a
    ],
)
@pytest.mark.parametrize("field", ["summary", "detail"])
def test_invisible_characters_raise_value_error_with_no_request(router, sandbox, field, text):
    args = (text,) if field == "summary" else ("fine", text)

    with pytest.raises(ValueError, match=field):
        sandbox.issues.report("other", *args)

    assert issue_calls(router) == []


@pytest.mark.parametrize("summary", ["   ", "\n", "\t \n"])
def test_a_whitespace_summary_is_sent_because_the_server_accepts_it(router, sandbox, summary):
    route = router.post(ISSUES_URL).respond(201, json=envelope(report_payload()))

    sandbox.issues.report("other", summary)

    assert sent(route)["summary"] == summary


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("summary", None),
        ("detail", None),
        ("id", 7),
        ("category", None),
        ("sandbox_id", None),
        ("sha256", None),
        ("redacted", "false"),
        ("redacted", 1),
        ("redacted", None),
    ],
)
def test_a_reply_of_the_wrong_type_is_refused_not_coerced(router, sandbox, field, value):
    router.post(ISSUES_URL).respond(201, json=envelope(report_payload(**{field: value})))

    with pytest.raises(sandfort_sdk.InvalidResponseError):
        sandbox.issues.report("other", "x")


def test_a_listed_item_of_the_wrong_type_is_refused(router, sandbox):
    router.get(ISSUES_URL).respond(200, json=envelope([report_payload(summary=None)]))

    with pytest.raises(sandfort_sdk.InvalidResponseError):
        sandbox.issues.list()


def test_text_at_the_bounds_is_sent(router, sandbox):
    route = router.post(ISSUES_URL).respond(201, json=envelope(report_payload()))

    sandbox.issues.report("other", "s" * MAX_SUMMARY_CHARS, "d" * MAX_DETAIL_CHARS)

    assert len(sent(route)["summary"]) == MAX_SUMMARY_CHARS
    assert len(sent(route)["detail"]) == MAX_DETAIL_CHARS


def test_newline_and_tab_are_accepted(router, sandbox):
    route = router.post(ISSUES_URL).respond(201, json=envelope(report_payload()))

    sandbox.issues.report("other", "one\tline", "step 1\nstep 2")

    assert sent(route)["detail"] == "step 1\nstep 2"


def test_the_bound_counts_characters_after_nfc_composition(router, sandbox):
    route = router.post(ISSUES_URL).respond(201, json=envelope(report_payload()))
    decomposed = "é" * MAX_SUMMARY_CHARS  # 400 code points, 200 after composition

    sandbox.issues.report("other", decomposed)

    assert sent(route)["summary"] == "é" * MAX_SUMMARY_CHARS


@pytest.mark.parametrize("value", [None, 7, b"bytes"])
def test_text_that_is_not_a_string_raises_before_any_request(router, sandbox, value):
    with pytest.raises(TypeError, match="summary"):
        sandbox.issues.report("other", value)

    assert issue_calls(router) == []


def test_an_id_with_a_slash_never_reaches_a_path(router, client):
    with pytest.raises(ValueError, match="path segment"):
        Issues("a/b", client._transport).report("other", "x")

    assert issue_calls(router) == []

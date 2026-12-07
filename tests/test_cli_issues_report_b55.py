"""B55.4c: ``sandfort sandbox report-issue``.

The SDK is stubbed (``open_client`` is replaced), so the tests see what the CLI asks of the SDK
and what it prints of the answer. Text that came back from the server is untrusted and must never
reach the terminal raw. The listing and the file forms are in ``test_cli_issues_list_b55.py``.
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python" / "src"))
sys.path.insert(0, str(ROOT / "cli" / "src"))

import pytest  # noqa: E402
from sandfort_cli import config  # noqa: E402
from sandfort_cli.main import create_app  # noqa: E402
from sandfort_sdk import ISSUE_CATEGORIES, NotFound, RateLimited  # noqa: E402
from tests.issues_cli_support import (  # noqa: E402
    BASE,
    ESCAPE,
    KEY,
    RUNNER,
    SID,
    StubClient,
    StubIssues,
    invoke,
    make_report,
    report_args,
)


@pytest.fixture(autouse=True)
def profile(monkeypatch, tmp_path):
    monkeypatch.setenv(config.CONFIG_DIR_ENV, str(tmp_path / "cfg"))
    monkeypatch.delenv(config.BASE_URL_ENV, raising=False)
    monkeypatch.delenv(config.API_KEY_ENV, raising=False)
    config.save_profile(BASE, KEY)


@pytest.fixture
def issues(monkeypatch):
    stub = StubIssues()
    client = StubClient(stub)
    monkeypatch.setattr("sandfort_cli.issues_cmd.open_issue_client", lambda: client)
    stub.client = client
    return stub


# --- report-issue ---------------------------------------------------------------------------


def test_report_issue_prints_the_id_and_exits_0(issues):
    result = invoke(report_args("--detail", "curl worked"))

    assert result.exit_code == 0, result.output
    assert result.stdout.strip() == "aud_01HYYYYYYYYYYYYYYYYYYYYYYY"
    assert issues.reports == [("network_policy", "egress open", "curl worked")]


def test_report_issue_detail_defaults_to_empty(issues):
    invoke(report_args())

    assert issues.reports == [("network_policy", "egress open", "")]


def test_report_issue_json_is_the_whole_object_with_stable_keys(issues):
    result = invoke(report_args(), as_json=True)

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload == {
        "id": "aud_01HYYYYYYYYYYYYYYYYYYYYYYY",
        "sandbox_id": SID,
        "category": "network_policy",
        "summary": "egress open",
        "detail": "curl worked",
        "redacted": False,
        "sha256": "a" * 64,
        "created_at": "2026-12-02T10:00:00+00:00",
        "duplicate": False,
    }
    assert list(payload) == sorted(payload)


def test_a_duplicate_is_said_on_stderr_and_stdout_keeps_the_id(issues):
    issues.report_result = make_report(duplicate=True)

    result = invoke(report_args())

    assert result.exit_code == 0
    assert result.stdout.strip() == "aud_01HYYYYYYYYYYYYYYYYYYYYYYY"
    assert "already filed" in result.stderr


def test_a_redacted_report_is_said_on_stderr(issues):
    issues.report_result = make_report(redacted=True)

    result = invoke(report_args())

    assert "redacted" in result.stderr
    assert "redacted" not in result.stdout


def test_a_returned_summary_with_an_escape_never_reaches_stdout_raw(issues):
    issues.report_result = make_report(id=f"aud_{ESCAPE}1", summary=f"x{ESCAPE}y", detail=ESCAPE)

    text = invoke(report_args())
    as_json = invoke(report_args(), as_json=True)

    for result in (text, as_json):
        assert result.exit_code == 0
        assert "\x1b" not in result.stdout
        assert "\x1b" not in result.stderr
    decoded = json.loads(as_json.stdout)  # json escapes hide a raw ESC, so check the values
    assert all("\x1b" not in value for value in decoded.values() if isinstance(value, str))


def test_an_empty_sandbox_name_is_refused_before_any_call(issues):
    result = invoke(report_args(sandbox=""))

    assert result.exit_code == 2
    assert issues.reports == []
    assert issues.client.gets == []


def test_a_blank_sandbox_name_is_refused_before_any_call(issues):
    result = invoke(report_args(sandbox="   "))

    assert result.exit_code == 2
    assert issues.client.gets == []


def test_an_unknown_category_is_a_usage_error(issues):
    result = invoke(report_args(category="nope"))

    assert result.exit_code == 2
    assert issues.reports == []
    assert issues.client.gets == []


def test_the_category_help_lists_the_six_values():
    result = RUNNER.invoke(
        create_app(None), ["sandbox", "report-issue", "--help"], env={"COLUMNS": "200"}
    )

    for name in ISSUE_CATEGORIES:
        assert name in result.stdout


def test_the_cli_categories_are_the_sdk_categories():
    from sandfort_cli.issues_cmd import IssueCategory

    assert tuple(c.value for c in IssueCategory) == tuple(ISSUE_CATEGORIES)


def test_a_missing_summary_is_a_usage_error(issues):
    result = invoke(["sandbox", "report-issue", SID, "--category", "other"])

    assert result.exit_code == 2
    assert issues.reports == []


@pytest.mark.parametrize("summary", ["", "bad \x07 bell", "x" * 201])
def test_bad_text_is_a_usage_error_before_any_call(issues, summary):
    result = invoke(report_args(summary=summary))

    assert result.exit_code == 2
    assert issues.reports == []
    assert issues.client.gets == []


def test_a_429_prints_the_retry_hint_and_exits_1(issues):
    issues.error = RateLimited(
        "issue report limit reached", retry_after_s=30, retry_after_header_s=30, status_code=429
    )

    result = invoke(report_args())

    assert result.exit_code == 1
    assert "RATE_LIMITED" in result.stderr
    assert "retry in 30 s" in result.stderr


def test_a_429_without_a_header_still_says_to_retry_later(issues):
    issues.error = RateLimited("slow", status_code=429)

    result = invoke(report_args())

    assert result.exit_code == 1
    assert "retry later" in result.stderr


def test_a_429_under_json_carries_the_hint_in_the_error_object(issues):
    issues.error = RateLimited("slow", retry_after_s=9, retry_after_header_s=9, status_code=429)

    result = invoke(report_args(), as_json=True)

    assert result.exit_code == 1
    error = json.loads(result.stdout)["error"]
    assert error["code"] == "RATE_LIMITED"
    assert "retry in 9 s" in error["hint"]


def test_a_404_exits_1(issues):
    issues.error = NotFound("sandbox not found", status_code=404)

    result = invoke(report_args())

    assert result.exit_code == 1
    assert "NOT_FOUND" in result.stderr

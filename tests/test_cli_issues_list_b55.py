"""B55.4c: ``sandfort sandbox issues``, the review fixes and the text-from-a-file forms.

The SDK is stubbed (``open_client`` is replaced), so the tests see what the CLI asks of the SDK
and what it prints of the answer. Text that came back from the server is untrusted and must never
reach the terminal raw. ``report-issue`` itself is in ``test_cli_issues_report_b55.py``.
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python" / "src"))
sys.path.insert(0, str(ROOT / "cli" / "src"))

import pytest  # noqa: E402
import respx  # noqa: E402
import sandfort_sdk._requests as sdk_requests  # noqa: E402
from sandfort_cli import config  # noqa: E402
from sandfort_cli.main import create_app  # noqa: E402
from sandfort_sdk import NotFound, RateLimited  # noqa: E402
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


# --- issues ---------------------------------------------------------------------------------


def test_issues_prints_a_table_newest_first(issues):
    issues.listed = (
        make_report(id="aud_new", summary="newer one"),
        make_report(id="aud_old", summary="older one"),
    )

    result = invoke(["sandbox", "issues", SID])

    assert result.exit_code == 0, result.output
    assert issues.lists == 1
    assert result.stdout.index("aud_new") < result.stdout.index("aud_old")
    assert "network_policy" in result.stdout
    assert "newer one" in result.stdout


def test_issues_json_is_a_list_of_objects(issues):
    issues.listed = (make_report(id="aud_new"), make_report(id="aud_old", redacted=True))

    result = invoke(["sandbox", "issues", SID], as_json=True)

    payload = json.loads(result.stdout)
    assert [p["id"] for p in payload] == ["aud_new", "aud_old"]
    assert payload[1]["redacted"] is True
    assert payload[0]["detail"] == "curl worked"


def test_issues_with_none_prints_an_empty_json_list(issues):
    result = invoke(["sandbox", "issues", SID], as_json=True)

    assert json.loads(result.stdout) == []


def test_issues_never_prints_returned_escapes_raw(issues):
    issues.listed = (
        make_report(summary=f"a{ESCAPE}b", detail=f"{ESCAPE}\x07", id=f"aud_{ESCAPE}"),
    )

    text = invoke(["sandbox", "issues", SID])
    as_json = invoke(["sandbox", "issues", SID], as_json=True)

    for result in (text, as_json):
        assert result.exit_code == 0
        assert "\x1b" not in result.stdout
        assert "\x07" not in result.stdout
    for item in json.loads(as_json.stdout):
        assert all("\x1b" not in v and "\x07" not in v for v in item.values() if isinstance(v, str))


def test_issues_shows_rich_markup_in_a_summary_literally(issues):
    issues.listed = (make_report(summary="[bold red]loud[/bold red] [link=http://x]y[/link]"),)

    result = invoke(["sandbox", "issues", SID], env={"COLUMNS": "200"})

    assert "[bold red]loud[/bold red]" in result.stdout
    assert "[link=http://x]y[/link]" in result.stdout


def test_issues_refuses_an_empty_name_before_any_call(issues):
    result = invoke(["sandbox", "issues", ""])

    assert result.exit_code == 2
    assert issues.client.gets == []
    assert issues.lists == 0


def test_issues_404_exits_1(issues):
    issues.error = NotFound("sandbox not found", status_code=404)

    result = invoke(["sandbox", "issues", SID])

    assert result.exit_code == 1


# --- review fixes (W3-N3 fix round) -----------------------------------------------------------

SANDBOX_PAYLOAD = {
    "id": SID,
    "name": "demo",
    "state": "started",
    "resources": {"cpu_millicores": 1000, "memory_mib": 512, "disk_gib": 3},
    "network": {"block_all": False},
}


def envelope(data):
    return {"success": True, "data": data, "error": None, "meta": None}


def limited_envelope():
    error = {"code": "RATE_LIMITED", "message": "limit", "details": {"retry_after_s": 3000}}
    return {"success": False, "data": None, "error": {**error, "request_id": "req_1"}, "meta": None}


def test_a_limited_report_makes_one_post_and_never_waits_for_a_retry(monkeypatch):
    # Retry-After 3000 s can never be waited out: the default client would resend twice, so the
    # command must open its client without retries. A zero pause keeps a regression fast.
    monkeypatch.setattr(sdk_requests, "RETRY_AFTER_CAP_S", 0)
    with respx.mock(base_url=BASE, assert_all_called=False) as router:
        router.get(f"/v1/sandboxes/{SID}").respond(200, json=envelope(SANDBOX_PAYLOAD))
        post = router.post(f"/v1/sandboxes/{SID}/issues").respond(
            429, json=limited_envelope(), headers={"Retry-After": "3000"}
        )

        result = invoke(report_args())

    assert result.exit_code == 1
    assert post.call_count == 1
    assert "RATE_LIMITED" in result.stderr
    assert "retry in 3000 s" in result.stderr


def test_a_limited_listing_makes_one_get_of_the_issues(monkeypatch):
    monkeypatch.setattr(sdk_requests, "RETRY_AFTER_CAP_S", 0)
    with respx.mock(base_url=BASE, assert_all_called=False) as router:
        router.get(f"/v1/sandboxes/{SID}").respond(200, json=envelope(SANDBOX_PAYLOAD))
        listing = router.get(f"/v1/sandboxes/{SID}/issues").respond(
            429, json=limited_envelope(), headers={"Retry-After": "3000"}
        )

        result = invoke(["sandbox", "issues", SID])

    assert result.exit_code == 1
    assert listing.call_count == 1


def test_a_429_on_the_listing_does_not_blame_the_report_limit(issues):
    issues.error = RateLimited("slow", retry_after_s=12, retry_after_header_s=12, status_code=429)

    result = invoke(["sandbox", "issues", SID])

    assert result.exit_code == 1
    assert "retry in 12 s" in result.stderr
    assert "report limit" not in result.stderr


def test_a_429_on_the_sandbox_lookup_does_not_blame_the_report_limit(issues):
    issues.client.get_error = RateLimited(
        "slow", retry_after_s=5, retry_after_header_s=5, status_code=429
    )

    result = invoke(report_args())

    assert result.exit_code == 1
    assert "retry in 5 s" in result.stderr
    assert "report limit" not in result.stderr
    assert issues.reports == []


def test_a_429_on_the_report_post_names_the_report_limit(issues):
    issues.error = RateLimited("slow", retry_after_s=9, retry_after_header_s=9, status_code=429)

    result = invoke(report_args())

    assert "report limit" in result.stderr


# --- text from a file or stdin (keeps evidence out of argv) ----------------------------------


def write_text(tmp_path, name, data):
    path = tmp_path / name
    path.write_bytes(data if isinstance(data, bytes) else data.encode())
    return str(path)


def test_detail_file_sends_the_file_text_without_its_final_newline(issues, tmp_path):
    path = write_text(tmp_path, "evidence.txt", "line one\nline two\n")

    result = invoke(report_args("--detail-file", path))

    assert result.exit_code == 0, result.output
    assert issues.reports == [("network_policy", "egress open", "line one\nline two")]


def test_detail_file_dash_reads_stdin(issues):
    result = RUNNER.invoke(
        create_app(None), report_args("--detail-file", "-"), input="from stdin\n"
    )

    assert result.exit_code == 0, result.output
    assert issues.reports == [("network_policy", "egress open", "from stdin")]


def test_summary_file_replaces_the_summary_option(issues, tmp_path):
    path = write_text(tmp_path, "summary.txt", "from a file\n")
    args = ["sandbox", "report-issue", SID, "--category", "other", "--summary-file", path]

    result = invoke(args)

    assert result.exit_code == 0, result.output
    assert issues.reports == [("other", "from a file", "")]


def test_detail_and_detail_file_together_are_a_usage_error(issues, tmp_path):
    path = write_text(tmp_path, "d.txt", "x")

    result = invoke(report_args("--detail", "a", "--detail-file", path))

    assert result.exit_code == 2
    assert issues.client.gets == []
    assert issues.reports == []


def test_summary_and_summary_file_together_are_a_usage_error(issues, tmp_path):
    path = write_text(tmp_path, "s.txt", "x")
    args = report_args("--summary-file", path)

    result = invoke(args)

    assert result.exit_code == 2
    assert issues.client.gets == []


def test_both_files_cannot_be_stdin(issues):
    args = ["sandbox", "report-issue", SID, "--category", "other", "--summary-file", "-"]

    result = RUNNER.invoke(create_app(None), [*args, "--detail-file", "-"], input="x\n")

    assert result.exit_code == 2
    assert issues.client.gets == []


def test_a_missing_file_is_a_usage_error(issues, tmp_path):
    result = invoke(report_args("--detail-file", str(tmp_path / "nope.txt")))

    assert result.exit_code == 2
    assert issues.client.gets == []


def test_a_file_that_is_not_utf8_is_refused_before_any_call(issues, tmp_path):
    path = write_text(tmp_path, "bin.txt", b"ok \xff\xfe bytes")

    result = invoke(report_args("--detail-file", path))

    assert result.exit_code == 2
    assert issues.client.gets == []
    assert "refused character" in result.stderr


def test_a_file_with_an_escape_is_refused_and_its_text_is_not_echoed(issues, tmp_path):
    path = write_text(tmp_path, "esc.txt", "sf_secretvalue \x1b[31m")

    result = invoke(report_args("--detail-file", path))

    assert result.exit_code == 2
    assert issues.client.gets == []
    assert "sf_secretvalue" not in result.output
    assert "sf_secretvalue" not in result.stderr


def test_a_huge_file_is_refused_without_a_call(issues, tmp_path):
    path = write_text(tmp_path, "big.txt", b"a" * 200_000)

    result = invoke(report_args("--detail-file", path))

    assert result.exit_code == 2
    assert issues.client.gets == []
    assert "larger than 65536 bytes" in result.stderr


def test_the_help_points_secret_evidence_to_the_file_form():
    result = RUNNER.invoke(
        create_app(None), ["sandbox", "report-issue", "--help"], env={"COLUMNS": "200"}
    )

    assert "--detail-file" in result.stdout
    assert "--summary-file" in result.stdout
    assert "argv" in result.stdout or "argument" in result.stdout

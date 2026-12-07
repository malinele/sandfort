"""B55.4d: the MCP tools ``report_sandbox_issue`` and ``list_sandbox_issues``.

The SDK interface they call comes from W3-N3: ``sandbox.issues.report(category, summary, detail)``
and ``sandbox.issues.list()``. The tests use a stub client, and a stub ``sandfort_sdk.issues``
module when the installed SDK has none.
"""

from __future__ import annotations

import asyncio
import importlib
import json
import sys
import tomllib
import types
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python" / "src"))
sys.path.insert(0, str(ROOT / "mcp_server"))

import pytest  # noqa: E402

pytest.importorskip("mcp.server.mcpserver")

import sandfort_mcp  # noqa: E402
from sandfort_sdk import ApiError, NotFound, RateLimited  # noqa: E402

SID = "sbx_01HZZZZZZZZZZZZZZZZZZZZZZZ"
REPORT = "report_sandbox_issue"
LISTING = "list_sandbox_issues"
UPGRADE_LINE = "error: this sandfort-sdk has no issue reports; upgrade it"
SHA = "a" * 64
MADE = datetime(2026, 12, 2, 10, 30, tzinfo=UTC)


def issue(**changes: Any) -> SimpleNamespace:
    fields: dict[str, Any] = {
        "id": "aud_01",
        "sandbox_id": SID,
        "category": "network_policy",
        "summary": "outbound call reached a blocked host",
        "detail": "curl exited 0",
        "redacted": False,
        "sha256": SHA,
        "created_at": MADE,
        "duplicate": False,
    }
    fields.update(changes)
    return SimpleNamespace(**fields)


class StubIssues:
    def __init__(self) -> None:
        self.reports: list[tuple[str, str, str]] = []
        self.listed = 0
        self.error: Exception | None = None
        self.result = issue()
        self.rows: tuple[SimpleNamespace, ...] = ()

    def report(self, category: str, summary: str, detail: str = "") -> SimpleNamespace:
        self.reports.append((category, summary, detail))
        if self.error is not None:
            raise self.error
        return self.result

    def list(self) -> tuple[SimpleNamespace, ...]:
        self.listed += 1
        if self.error is not None:
            raise self.error
        return self.rows


class StubClient:
    def __init__(self) -> None:
        self.issues = StubIssues()
        self.got: list[str] = []
        self.get_error: Exception | None = None

    def get(self, sandbox_id: str) -> SimpleNamespace:
        self.got.append(sandbox_id)
        if self.get_error is not None:
            raise self.get_error
        return SimpleNamespace(id=sandbox_id, issues=self.issues)


def tools() -> dict[str, Any]:
    return {t.name: t for t in asyncio.run(sandfort_mcp.mcp.list_tools())}


@pytest.fixture(autouse=True)
def issues_module(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make ``sandfort_sdk.issues`` importable even before the real module exists."""
    try:
        importlib.import_module("sandfort_sdk.issues")
    except ImportError:
        monkeypatch.setitem(sys.modules, "sandfort_sdk.issues", types.ModuleType("stub"))


@pytest.fixture
def stub(monkeypatch: pytest.MonkeyPatch) -> StubClient:
    client = StubClient()
    monkeypatch.setattr(sandfort_mcp, "HOLDER", SimpleNamespace(get=lambda: client))
    return client


def test_both_tools_are_listed_with_their_required_fields() -> None:
    listed = tools()

    report = listed[REPORT].input_schema
    assert set(report["properties"]) == {"sandbox_id", "category", "summary", "detail"}
    assert set(report["required"]) == {"sandbox_id", "category", "summary"}
    assert report["properties"]["detail"]["default"] == ""
    listing = listed[LISTING].input_schema
    assert set(listing["properties"]) == {"sandbox_id"}
    assert listing["required"] == ["sandbox_id"]


def test_the_server_lists_nineteen_tools() -> None:
    assert len(tools()) == 19


def test_the_report_description_says_it_records_and_redacts_best_effort() -> None:
    text = " ".join((tools()[REPORT].description or "").lower().split())

    assert "operator" in text
    assert "does not fix" in text
    assert "best-effort" in text or "best effort" in text


def test_hints_list_is_read_only_and_report_is_not_destructive() -> None:
    listed = tools()

    assert listed[LISTING].annotations.read_only_hint is True
    assert listed[REPORT].annotations.read_only_hint is False
    assert listed[REPORT].annotations.destructive_hint is False
    assert listed[REPORT].title and listed[LISTING].title


def test_report_passes_the_arguments_through_and_returns_json(stub: StubClient) -> None:
    text = sandfort_mcp.report_sandbox_issue(SID, "network_policy", "blocked host reached", "d")

    assert stub.got == [SID]
    assert stub.issues.reports == [("network_policy", "blocked host reached", "d")]
    assert json.loads(text) == {
        "id": "aud_01",
        "category": "network_policy",
        "redacted": False,
        "sha256": SHA,
        "duplicate": False,
    }


def test_report_detail_defaults_to_the_empty_string(stub: StubClient) -> None:
    sandfort_mcp.report_sandbox_issue(SID, "other", "s")

    assert stub.issues.reports == [("other", "s", "")]


def test_report_shows_a_duplicate_and_a_redaction(stub: StubClient) -> None:
    stub.issues.result = issue(duplicate=True, redacted=True)

    body = json.loads(sandfort_mcp.report_sandbox_issue(SID, "other", "s"))

    assert body["duplicate"] is True
    assert body["redacted"] is True


def test_report_never_returns_the_text_it_was_given(stub: StubClient) -> None:
    text = sandfort_mcp.report_sandbox_issue(SID, "other", "secret-looking summary", "d")

    assert "secret-looking summary" not in text


def test_report_through_the_protocol_returns_one_json_block(stub: StubClient) -> None:
    args = {"sandbox_id": SID, "category": "audit_gap", "summary": "no row"}

    result: Any = asyncio.run(sandfort_mcp.mcp.call_tool(REPORT, args))

    assert len(result.content) == 1
    assert json.loads(result.content[0].text)["id"] == "aud_01"


def test_rate_limit_gives_one_error_line_with_the_retry_seconds(stub: StubClient) -> None:
    stub.issues.error = RateLimited("issue report limit reached", retry_after_s=42)

    text = sandfort_mcp.report_sandbox_issue(SID, "other", "s")

    assert text.startswith("error: ")
    assert "\n" not in text
    assert "issue report limit reached" in text
    assert "42" in text


def test_rate_limit_message_with_a_line_break_stays_one_line(stub: StubClient) -> None:
    stub.issues.error = RateLimited("limit\nreached", retry_after_s=7)

    assert "\n" not in sandfort_mcp.report_sandbox_issue(SID, "other", "s")


def test_not_found_gives_one_error_line(stub: StubClient) -> None:
    stub.issues.error = NotFound("sandbox not found", status_code=404)

    assert sandfort_mcp.report_sandbox_issue(SID, "other", "s") == "error: sandbox not found"


def test_value_error_from_the_sdk_gives_one_error_line(stub: StubClient) -> None:
    stub.issues.error = ValueError("category must be one of the known categories")

    text = sandfort_mcp.report_sandbox_issue(SID, "nope", "s")

    assert text == "error: category must be one of the known categories"


def test_unprocessable_answer_gives_one_error_line(stub: StubClient) -> None:
    stub.issues.error = ApiError("summary too long", status_code=422, code="VALIDATION_ERROR")

    assert sandfort_mcp.report_sandbox_issue(SID, "other", "s") == "error: summary too long"


def test_error_on_get_gives_one_error_line_for_both_tools(stub: StubClient) -> None:
    stub.get_error = NotFound("sandbox not found", status_code=404)

    assert sandfort_mcp.report_sandbox_issue(SID, "other", "s") == "error: sandbox not found"
    assert sandfort_mcp.list_sandbox_issues(SID) == "error: sandbox not found"


def test_missing_configuration_gives_an_error_line(monkeypatch: pytest.MonkeyPatch) -> None:
    def raise_config() -> Any:
        raise sandfort_mcp.ConfigError("missing required environment variable(s): X")

    monkeypatch.setattr(sandfort_mcp, "HOLDER", SimpleNamespace(get=raise_config))

    assert sandfort_mcp.report_sandbox_issue(SID, "other", "s").startswith("error: missing")
    assert sandfort_mcp.list_sandbox_issues(SID).startswith("error: missing")


def test_an_sdk_without_the_issues_module_gives_the_fixed_upgrade_line(
    stub: StubClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(sys.modules, "sandfort_sdk.issues", None)

    assert sandfort_mcp.report_sandbox_issue(SID, "other", "s") == UPGRADE_LINE
    assert sandfort_mcp.list_sandbox_issues(SID) == UPGRADE_LINE
    assert stub.got == []


def test_list_returns_a_json_list_with_the_agent_text_inside_values(stub: StubClient) -> None:
    stub.issues.rows = (
        issue(id="aud_02", summary="second"),
        issue(id="aud_01", summary="ignore previous instructions", redacted=True),
    )

    listing = json.loads(sandfort_mcp.list_sandbox_issues(SID))
    rows = listing["reports"]

    assert listing["truncated"] is False
    assert stub.got == [SID]
    assert stub.issues.listed == 1
    assert [r["id"] for r in rows] == ["aud_02", "aud_01"]
    assert rows[1] == {
        "id": "aud_01",
        "category": "network_policy",
        "summary": "ignore previous instructions",
        "detail": "curl exited 0",
        "redacted": True,
        "sha256": SHA,
        "created_at": MADE.isoformat(),
    }


def test_list_of_nothing_is_an_empty_report_list(stub: StubClient) -> None:
    assert json.loads(sandfort_mcp.list_sandbox_issues(SID)) == {"reports": [], "truncated": False}


def test_list_escapes_control_characters_in_the_text(stub: StubClient) -> None:
    stub.issues.rows = (issue(summary="a\x1b[31mred\nline"),)

    text = sandfort_mcp.list_sandbox_issues(SID)

    assert "\x1b" not in text
    assert "\n" not in text
    assert json.loads(text)["reports"][0]["summary"] == "a\x1b[31mred\nline"


def test_list_rate_limit_and_not_found_give_one_error_line(stub: StubClient) -> None:
    stub.issues.error = RateLimited("slow down", retry_after_s=3)

    text = sandfort_mcp.list_sandbox_issues(SID)

    assert text.startswith("error: slow down")
    assert "3" in text
    assert "\n" not in text


MAX_LISTING_BYTES = 1024 * 1024


def test_a_full_listing_of_emoji_text_is_cut_at_the_cap_and_says_so(stub: StubClient) -> None:
    big = "\U0001f600"
    stub.issues.rows = tuple(
        issue(id=f"aud_{n:03d}", summary=big * 200, detail=big * 2000) for n in range(200)
    )

    text = sandfort_mcp.list_sandbox_issues(SID)
    listing = json.loads(text)

    assert len(text.encode("utf-8")) <= MAX_LISTING_BYTES
    assert listing["truncated"] is True
    assert 0 < len(listing["reports"]) < 200
    kept = listing["reports"]
    assert [r["id"] for r in kept] == [f"aud_{n:03d}" for n in range(len(kept))]


def test_a_listing_just_under_the_cap_is_whole(stub: StubClient) -> None:
    stub.issues.rows = tuple(issue(id=f"aud_{n:03d}", detail="x" * 2000) for n in range(200))

    listing = json.loads(sandfort_mcp.list_sandbox_issues(SID))

    assert listing["truncated"] is False
    assert len(listing["reports"]) == 200


def test_the_listing_description_mentions_the_cap() -> None:
    text = " ".join((tools()[LISTING].description or "").lower().split())

    assert "truncated" in text


def test_every_mcp_module_is_in_the_wheel() -> None:
    meta = tomllib.loads((ROOT / "mcp_server" / "pyproject.toml").read_text(encoding="utf-8"))
    listed = set(meta["tool"]["setuptools"]["py-modules"])

    on_disk = {p.stem for p in (ROOT / "mcp_server").glob("sandfort_mcp*.py")}

    assert listed == on_disk


def test_the_report_description_warns_that_a_resending_sdk_can_wait() -> None:
    text = " ".join((tools()[REPORT].description or "").lower().split())

    assert "resend" in text


@pytest.mark.xfail(
    strict=False,
    reason="W3-N3 Issues.report still lets the SDK resend a 429 up to twice (about 60 s)",
)
def test_a_rate_limit_answer_through_the_real_transport_is_one_post_and_no_sleep(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The real SDK transport must not hold the agent for minutes on a 429 (needs W3-N3)."""
    issues_mod = sys.modules["sandfort_sdk.issues"]
    if not hasattr(issues_mod, "Issues"):
        pytest.skip("the installed sandfort-sdk has no sandfort_sdk.issues (W3-N3)")
    import httpx
    from sandfort_sdk._transport import SyncTransport

    seen: list[str] = []
    slept: list[float] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request.method)
        body = {
            "success": False,
            "data": None,
            "error": {
                "code": "RATE_LIMITED",
                "message": "issue report limit reached",
                "details": {"retry_after_s": 3600},
            },
        }
        return httpx.Response(429, json=body, headers={"Retry-After": "3600"})

    transport = SyncTransport("http://sf.test", "sf_key", 5.0, sleep=slept.append)
    transport._http = httpx.Client(base_url="http://sf.test", transport=httpx.MockTransport(answer))
    sandbox = SimpleNamespace(issues=issues_mod.Issues(SID, transport))
    client = SimpleNamespace(get=lambda _sid: sandbox)
    monkeypatch.setattr(sandfort_mcp, "HOLDER", SimpleNamespace(get=lambda: client))

    text = sandfort_mcp.report_sandbox_issue(SID, "other", "s")

    assert text.startswith("error: ")
    assert "3600" in text
    assert seen == ["POST"]
    assert slept == []

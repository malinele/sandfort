"""Shared stubs and helpers for the B55.4c CLI issue tests (report and list files).

The SDK is stubbed (``open_client`` is replaced) by the fixtures of each test file, so the tests
see what the CLI asks of the SDK and what it prints of the answer.
"""

import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python" / "src"))
sys.path.insert(0, str(ROOT / "cli" / "src"))

from sandfort_cli.main import create_app  # noqa: E402
from sandfort_sdk import IssueReport  # noqa: E402
from typer.testing import CliRunner  # noqa: E402

BASE = "http://sandfort.test"
KEY = "sf_test_key_do_not_print"
SID = "sbx_01HZZZZZZZZZZZZZZZZZZZZZZZ"
RUNNER = CliRunner()
ESCAPE = "\x1b[31m"


def make_report(**extra):
    fields = {
        "id": "aud_01HYYYYYYYYYYYYYYYYYYYYYYY",
        "sandbox_id": SID,
        "category": "network_policy",
        "summary": "egress open",
        "detail": "curl worked",
        "redacted": False,
        "sha256": "a" * 64,
        "created_at": datetime(2026, 12, 2, 10, 0, tzinfo=UTC),
        "duplicate": False,
        **extra,
    }
    return IssueReport(**fields)


class StubIssues:
    def __init__(self, report=None, listed=(), error=None):
        self.report_result = report or make_report()
        self.listed = tuple(listed)
        self.error = error
        self.reports = []
        self.lists = 0

    def report(self, category, summary, detail=""):
        self.reports.append((category, summary, detail))
        if self.error is not None:
            raise self.error
        return self.report_result

    def list(self):
        self.lists += 1
        if self.error is not None:
            raise self.error
        return self.listed


class StubSandbox:
    def __init__(self, issues):
        self.id = SID
        self.issues = issues


class StubClient:
    def __init__(self, issues, get_error=None):
        self.issues = issues
        self.gets = []
        self.get_error = get_error

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return None

    def get(self, ref):
        self.gets.append(ref)
        if self.get_error is not None:
            raise self.get_error
        return StubSandbox(self.issues)


def invoke(args, *, as_json=False, env=None):
    return RUNNER.invoke(create_app(None), (["--json"] if as_json else []) + args, env=env)


def report_args(*extra, sandbox=SID, category="network_policy", summary="egress open"):
    return [
        "sandbox",
        "report-issue",
        sandbox,
        "--category",
        category,
        "--summary",
        summary,
        *extra,
    ]

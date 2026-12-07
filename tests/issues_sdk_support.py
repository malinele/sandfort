"""Shared constants and helpers for the B55.4a SDK issue tests (report and list files)."""

import json
import sys
from pathlib import Path

SDK_SRC = Path(__file__).resolve().parents[1] / "sdk" / "python" / "src"
sys.path.insert(0, str(SDK_SRC))

BASE = "https://sandfort.test"
KEY = "sf_test_key"
SID = "sbx_01HZZZZZZZZZZZZZZZZZZZZZZZ"
SANDBOX_URL = f"/v1/sandboxes/{SID}"
ISSUES_URL = f"{SANDBOX_URL}/issues"
SANDBOX_PAYLOAD = {
    "id": SID,
    "name": "demo",
    "state": "started",
    "resources": {"cpu_millicores": 1000, "memory_mib": 512, "disk_gib": 3},
    "network": {"block_all": False},
}


def envelope(data):
    return {"success": True, "data": data, "error": None, "meta": None}


def error_envelope(code, message, details=None):
    error = {"code": code, "message": message, "details": details or {}, "request_id": "req_1"}
    return {"success": False, "data": None, "error": error, "meta": None}


def report_payload(**extra):
    return {
        "id": "aud_01HYYYYYYYYYYYYYYYYYYYYYYY",
        "sandbox_id": SID,
        "category": "network_policy",
        "summary": "egress open",
        "detail": "curl worked",
        "redacted": False,
        "sha256": "a" * 64,
        "created_at": "2026-12-02T10:00:00+00:00",
        **extra,
    }


def sent(route):
    return json.loads(route.calls.last.request.content)


def issue_calls(router):
    return [c for c in router.calls if c.request.url.path.endswith("/issues")]

"""B5 phase 2b: the text guard reads no report body, the body limit still covers the report path.

``TextGuardMiddleware`` reads and parses the body of every other POST before routing. The report
route verifies the header MAC before it reads one byte, so the report path is exempt from that
read the way the upload path is. ``BodyLimitMiddleware`` keeps its own upload exemption only.
"""

from pathlib import Path
from typing import Any

import pytest

from sandfort.api.middleware import body_limit
from sandfort.api.middleware.body_limit import UNREAD_PATH, UPLOAD_PATH, BodyLimitMiddleware
from sandfort.api.text_guard import TextGuardMiddleware
from sandfort.egress.policy_wire import POLICY_PATH, POLICY_PATH_V2
from sandfort.egress.report_wire import REPORT_PATH
from test_egress_report_route_b5 import Wire

ROOT = Path(__file__).resolve().parents[1]
TEXT_GUARD = ROOT / "src" / "sandfort" / "api" / "text_guard.py"
UPLOAD = "/v1/sandboxes/sbx_1/toolbox/fs/upload"
BODY = b'{"a":"' + b"x" * 100 + b'"}'


async def downstream_that_reads_nothing(scope: Any, receive: Any, send: Any) -> None:
    await send({"type": "http.response.start", "status": 204, "headers": []})
    await send({"type": "http.response.body", "body": b""})


async def downstream_that_reads(scope: Any, receive: Any, send: Any) -> None:
    more = True
    while more:
        message = await receive()
        more = message.get("more_body", False)
    await send({"type": "http.response.start", "status": 204, "headers": []})
    await send({"type": "http.response.body", "body": b""})


async def run(app: Any, path: str, body: bytes = BODY, chunks: int = 1) -> Wire:
    scope = {
        "type": "http",
        "method": "POST",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": [(b"content-type", b"application/json")],
    }
    size = max(1, len(body) // chunks)
    wire = Wire([body[i : i + size] for i in range(0, len(body), size)])
    await app(scope, wire.receive, wire.send)
    return wire


async def test_the_text_guard_reads_no_report_body() -> None:
    wire = await run(TextGuardMiddleware(downstream_that_reads_nothing), REPORT_PATH)

    assert wire.calls == 0 and wire.status == 204


@pytest.mark.parametrize("path", [POLICY_PATH, POLICY_PATH_V2])
async def test_the_text_guard_reads_no_policy_body(path: str) -> None:
    wire = await run(TextGuardMiddleware(downstream_that_reads_nothing), path, chunks=4)

    assert wire.calls == 0 and wire.bytes == 0 and wire.status == 204


@pytest.mark.parametrize("path", ["/v1/sandboxes", "/v1/webhooks"])
async def test_the_text_guard_still_reads_other_post_bodies(path: str) -> None:
    wire = await run(TextGuardMiddleware(downstream_that_reads_nothing), path)

    assert wire.calls >= 1


def test_the_unread_pattern_is_the_upload_pattern_plus_the_internal_egress_paths() -> None:
    assert UNREAD_PATH.fullmatch(REPORT_PATH) is not None
    assert UNREAD_PATH.fullmatch(POLICY_PATH) is not None
    assert UNREAD_PATH.fullmatch(POLICY_PATH_V2) is not None
    assert UNREAD_PATH.fullmatch(UPLOAD) is not None
    assert UNREAD_PATH.fullmatch("/v1/volumes/vol_1/restore") is not None
    for other in (
        REPORT_PATH + "/x", POLICY_PATH + "/x", POLICY_PATH_V2 + "/x", "/internal/egress/v1/report",
        "/internal/egress/v3/policies",
    ):
        assert UNREAD_PATH.fullmatch(other) is None, other
    assert UPLOAD_PATH.fullmatch(REPORT_PATH) is None
    assert UPLOAD_PATH.fullmatch(POLICY_PATH) is None
    assert len("UNREAD_PATH") <= 12


async def test_the_body_limit_still_counts_the_bytes_of_a_report_request() -> None:
    limited = BodyLimitMiddleware(downstream_that_reads, max_bytes=64)

    wire = await run(limited, REPORT_PATH, b"z" * 200, chunks=4)

    assert wire.status == 413
    assert body_limit.UPLOAD_PATH.pattern == UPLOAD_PATH.pattern


def test_the_text_guard_file_did_not_grow_and_names_the_report_path() -> None:
    lines = TEXT_GUARD.read_text(encoding="utf-8").splitlines()
    assert len(lines) <= 496
    assert "UNREAD_PATH.fullmatch(scope" in lines[479]
    assert len(lines[479]) <= 100
    assert "report" in lines[15]

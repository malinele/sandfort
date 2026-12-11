# ruff: noqa: F401, F811  (the fixtures imported by name are used by name)
"""B206: the policy routes check the header before one body byte is read, and cap the read.

Both ``/internal/egress/v1/policies`` and ``/v2/policies`` go through ``create_app()`` as one ASGI
call whose ``receive`` counts calls and bytes (the harness of the report route tests), so a body
read by any layer shows, the text guard included. ``Request.body`` is never patched. The cap is
64 KiB: a legitimate body is about 10 KiB with up to 256 sandbox ids.
"""

import asyncio
import json
import time

import pytest

from sandfort.api.routes import egress_policy
from sandfort.egress.policy_wire import (
    POLICY_PATH,
    POLICY_PATH_V2,
    request_key,
    sign_request,
)
from test_egress_report_route_b5 import (
    SECRET,
    AppFactory,
    Wire,
    assert_unsigned,
    call,
    make_app,
)

CAP = 64 * 1024  # the requirement: a streamed read stops past 64 KiB
CHUNK = 4 * 1024
BODY = b'{"nonce":"bm9uY2U","sandbox_ids":["sbx_x"]}'
PATHS = [POLICY_PATH, POLICY_PATH_V2]


def signed_header(body: bytes, path: str, at: int | None = None) -> str:
    stamp = int(time.time()) if at is None else at
    return sign_request(request_key(SECRET), body, stamp, path)


def pieces(total: int, size: int = CHUNK) -> list[bytes]:
    return [b"x" * size for _ in range(total // size)]


@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize("case", ["missing", "stale", "future", "garbage"])
async def test_an_unsigned_policy_request_reads_no_body_byte(
    make_app: AppFactory, path: str, case: str
) -> None:
    app = make_app()
    chunks = pieces(16 * CHUNK)
    now = int(time.time())
    header = {
        "missing": None,
        "stale": signed_header(BODY, path, now - 33),
        "future": signed_header(BODY, path, now + 33),
        "garbage": "not a header",
    }[case]

    wire = await call(app, b"".join(chunks), header, path=path, chunks=chunks)

    assert_unsigned(wire, 401, reads=0)
    assert wire.bytes == 0
    assert json.loads(wire.body) == {"detail": "unauthorized"}


@pytest.mark.parametrize("path", PATHS)
async def test_a_declared_length_over_the_cap_with_a_fresh_header_is_a_413_without_a_read(
    make_app: AppFactory, path: str
) -> None:
    app = make_app()
    chunks = pieces(CAP + 8 * CHUNK)

    wire = await call(app, b"".join(chunks), signed_header(BODY, path), path=path, chunks=chunks)

    assert_unsigned(wire, 413, reads=0)


@pytest.mark.parametrize("path", PATHS)
async def test_a_streamed_body_over_the_cap_is_a_413_and_the_read_stops_at_the_cap(
    make_app: AppFactory, path: str
) -> None:
    app = make_app()
    chunks = pieces(CAP * 4)

    wire = await call(
        app, b"", signed_header(BODY, path), path=path, chunks=chunks, length=False
    )

    assert_unsigned(wire, 413, reads=None)
    assert CAP < wire.bytes <= CAP + CHUNK  # stopped at the first chunk that crossed the cap


@pytest.mark.parametrize("path", PATHS)
async def test_a_stalled_body_is_a_408(
    make_app: AppFactory, monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    monkeypatch.setattr(egress_policy, "BODY_READ_TIMEOUT_S", 0.05)
    app = make_app()

    wire = await call(
        app, BODY, signed_header(BODY, path), path=path, chunks=[BODY[:10]], stall=True,
        length=False,
    )

    assert_unsigned(wire, 408, reads=None)


@pytest.mark.parametrize("path", PATHS)
async def test_a_signed_request_in_several_chunks_is_still_answered_200(
    make_app: AppFactory, path: str
) -> None:
    app = make_app()
    chunks = [BODY[:10], BODY[10:25], BODY[25:]]

    wire = await call(app, BODY, signed_header(BODY, path), path=path, chunks=chunks)

    assert wire.status == 200, wire.body
    assert "x-sandfort-egress-signature" in wire.headers
    assert wire.bytes == len(BODY)


@pytest.mark.parametrize("path", PATHS)
async def test_a_body_at_exactly_the_cap_is_read_not_refused(
    make_app: AppFactory, path: str
) -> None:
    app = make_app()
    head = b'{"nonce":"bm9uY2U","sandbox_ids":["a"],"pad":"'
    body = head + b"p" * (CAP - len(head) - 2) + b'"}'
    assert len(body) == CAP

    wire = await call(app, body, signed_header(body, path), path=path)

    assert wire.status == 422, wire.body  # read and MAC-checked, then refused for its keys
    assert wire.bytes == CAP


# --- the review of B206: a bound on reads in progress, the clock after the read, the ids -----


@pytest.mark.parametrize("path", PATHS)
async def test_a_read_in_progress_holds_a_place_and_the_next_request_without_one_is_a_503(
    make_app: AppFactory, monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    monkeypatch.setattr(egress_policy, "BODY_READ_PLACES", 1)
    app = make_app()
    slow = asyncio.create_task(
        call(app, BODY, signed_header(BODY, path), path=path, chunks=[BODY[:10]], stall=True,
             length=False)
    )
    await asyncio.sleep(0.2)  # the first request holds the only place, stalled in its body

    refused = await call(app, BODY, signed_header(BODY, path), path=path)
    slow.cancel()
    await asyncio.gather(slow, return_exceptions=True)
    again = await call(app, BODY, signed_header(BODY, path), path=path)

    assert_unsigned(refused, 503, reads=0)
    assert json.loads(refused.body) == {"detail": "busy"}
    assert again.status == 200, again.body  # the place was given back when the read was cut off


@pytest.mark.parametrize("path", PATHS)
async def test_a_header_that_went_stale_while_the_body_trickled_is_a_401(
    make_app: AppFactory, monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    now = int(time.time())
    readings = iter([now, now + 40])  # before the read, after it (the window is 30 s)
    monkeypatch.setattr(egress_policy, "wall_seconds", lambda: next(readings))
    app = make_app()

    wire = await call(app, BODY, signed_header(BODY, path, now), path=path)

    assert_unsigned(wire, 401, reads=None)


@pytest.mark.parametrize("path", PATHS)
async def test_deep_nesting_in_a_signed_body_is_a_422_not_a_500(
    make_app: AppFactory, path: str
) -> None:
    app = make_app()
    body = b"[" * (CAP - 1024)

    wire = await call(app, body, signed_header(body, path), path=path)

    assert wire.status == 422, wire.body
    assert "x-sandfort-egress-signature" not in wire.headers


@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize(
    "bad_id", ["sbx_a\u0000b", "sbx_\ud800", "sbx a", "s" * 65, "sbx_\u00e9"],
    ids=["nul", "lone-surrogate", "space", "too-long", "non-ascii"],
)
async def test_an_id_outside_the_id_form_is_a_422(
    make_app: AppFactory, path: str, bad_id: str
) -> None:
    app = make_app()
    body = json.dumps({"nonce": "bm9uY2U", "sandbox_ids": [bad_id]}, separators=(",", ":")).encode()

    wire = await call(app, body, signed_header(body, path), path=path)

    assert wire.status == 422, wire.body

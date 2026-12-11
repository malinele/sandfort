"""B5 phase 2b: ``POST /internal/egress/v1/reports`` against ``create_app()`` (design note 4.3).

Every request goes through the full middleware stack as one ASGI call whose ``receive`` counts
its calls and bytes, so a body read by any layer shows. ``Request.body`` is never patched. The
harness here is shared by the other route test files.
"""

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import time
from collections.abc import AsyncIterator, Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from sqlalchemy import text

from sandfort.api.app import create_app
from sandfort.api.egress_report_guard import report_guard
from sandfort.config import Settings
from sandfort.egress.report_ack import parse_report_ack, parse_report_reject
from sandfort.egress.report_wire import (
    REPORT_PATH,
    encode_report,
    report_response_key,
    verify_report_response,
)
from test_egress_report_apply_b5 import INSTANCE, World, buckets, entry, report, reporter, seed

ROOT = Path(__file__).resolve().parents[1]
SECRET = "e" * 40
AUTH, SIGNATURE = "X-Sandfort-Egress-Auth", "X-Sandfort-Egress-Signature"
UNSIGNED_401 = {"detail": "unauthorized"}
REQUEST_LABEL = "sandfort/egress/report/request/v1"
AppFactory = Callable[..., FastAPI]


def derived(label: str) -> bytes:
    return hmac.new(SECRET.encode(), label.encode(), hashlib.sha256).digest()


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def sign(body: bytes, at: int | None = None, label: str = REQUEST_LABEL) -> str:
    """The request header, computed here from the documented labels, not by the code under test."""
    stamp = int(time.time()) if at is None else at
    digest = hashlib.sha256(body).hexdigest()
    message = f"POST\n{REPORT_PATH}\n{stamp}\n{digest}".encode()
    mac = hmac.new(derived(label), message, hashlib.sha256).digest()
    return f"t={stamp},d={digest},s={b64url(mac)}"


@dataclass
class Wire:
    """An ASGI ``receive`` that hands out ``chunks`` and counts calls and bytes."""

    chunks: Sequence[bytes]
    stall: bool = False  # after the chunks, wait forever instead of ending the body
    calls: int = 0
    bytes: int = 0
    sent: list[dict[str, Any]] = field(default_factory=list)

    async def receive(self) -> dict[str, Any]:
        self.calls += 1
        index = self.calls - 1
        if index < len(self.chunks):
            chunk = self.chunks[index]
            self.bytes += len(chunk)
            more = self.stall or index < len(self.chunks) - 1
            return {"type": "http.request", "body": chunk, "more_body": more}
        if self.stall:
            await asyncio.Event().wait()
        await asyncio.sleep(3600)  # a finished request: like a server, only a disconnect follows
        return {"type": "http.disconnect"}

    async def send(self, message: dict[str, Any]) -> None:
        self.sent.append(message)

    @property
    def status(self) -> int:
        return int(next(m for m in self.sent if m["type"] == "http.response.start")["status"])

    @property
    def headers(self) -> dict[str, str]:
        start = next(m for m in self.sent if m["type"] == "http.response.start")
        return {k.decode().lower(): v.decode() for k, v in start["headers"]}

    @property
    def body(self) -> bytes:
        return b"".join(m.get("body", b"") for m in self.sent if m["type"] == "http.response.body")


async def call(
    app: FastAPI,
    body: bytes,
    header: str | None,
    *,
    path: str = REPORT_PATH,
    chunks: Sequence[bytes] | None = None,
    stall: bool = False,
    length: bool = True,
    extra: Sequence[tuple[str, str]] = (),
    client: str = "10.0.0.7",
) -> Wire:
    headers = [("content-type", "application/json"), *extra]
    if length:
        headers.append(("content-length", str(len(body))))
    if header is not None:
        headers.append((AUTH.lower(), header))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "headers": [(k.encode(), v.encode()) for k, v in headers],
        "client": (client, 40000),
        "server": ("api.test", 8000),
        "extensions": {},
    }
    wire = Wire([body] if chunks is None else chunks, stall)
    await app(scope, wire.receive, wire.send)
    return wire


def assert_unsigned(wire: Wire, status: int, *, reads: int | None = 0) -> None:
    assert wire.status == status, wire.body
    assert SIGNATURE.lower() not in wire.headers
    if reads is not None:
        assert wire.calls == reads


def signed(wire: Wire, request: bytes) -> bytes:
    header = wire.headers[SIGNATURE.lower()]
    assert verify_report_response(
        report_response_key(SECRET), header, request, wire.body, int(time.time())
    )
    return wire.body


@pytest.fixture
async def make_app(tmp_path: Path) -> AsyncIterator[AppFactory]:
    pytest.importorskip("aiosqlite")
    built: list[FastAPI] = []

    def build(**overrides: Any) -> FastAPI:
        url = f"sqlite+aiosqlite:///{tmp_path / 'report-route.db'}"
        config = Config(str(ROOT / "alembic.ini"))
        config.set_main_option("sqlalchemy.url", url)
        command.upgrade(config, "head")
        values: dict[str, Any] = {
            "driver": "fake",
            "database_url": url,
            "api_key_pepper": "test-pepper",
            "autostop_enabled": False,
            "egress_secret": SECRET,
            "egress_report_route_enabled": True,
            "egress_policy_route_enabled": True,
        }
        app = create_app(Settings(**{**values, **overrides}))
        built.append(app)
        return app

    yield build
    for app in built:
        await app.state.engine.dispose()


@pytest.fixture
async def ready(make_app: AppFactory) -> tuple[FastAPI, World]:
    app = make_app()
    return app, await seed(app.state.session_factory)


# --- the 200 ---------------------------------------------------------------------------


async def test_a_signed_report_is_applied_and_answered_with_a_signed_ack(
    ready: tuple[FastAPI, World],
) -> None:
    app, world = ready
    body = encode_report(report(1, [entry(world.live, allowed=3)]))

    wire = await call(app, body, sign(body))

    assert wire.status == 200
    ack = parse_report_ack(signed(wire, body))
    assert (ack.seq, ack.applied, ack.conflict) == (1, True, False)
    assert sum(row["allowed"] for row in (await buckets(world.factory)).values()) == 3
    assert report_guard(app).body_reads.in_use == 0 and report_guard(app).applies.in_use == 0


async def test_a_conflict_is_answered_not_applied(ready: tuple[FastAPI, World]) -> None:
    app, world = ready
    first = encode_report(report(1, [entry(world.live, allowed=3)]))
    await call(app, first, sign(first))
    other = encode_report(report(1, [entry(world.live, allowed=4)], nonce="b3RoZXI"))

    wire = await call(app, other, sign(other))

    ack = parse_report_ack(signed(wire, other))
    assert (ack.applied, ack.conflict) == (False, True)


# --- refused before the body ------------------------------------------------------------


@pytest.mark.parametrize(
    "case", ["missing", "policy-keyed", "stale", "future", "wrong-mac", "garbage", "old-form"]
)
async def test_an_unsigned_request_reads_no_body(ready: tuple[FastAPI, World], case: str) -> None:
    app, _ = ready
    body = encode_report(report(1))
    now = int(time.time())
    header = {
        "missing": None,
        "policy-keyed": sign(body, label="sandfort/egress/policy/request/v1"),
        "stale": sign(body, now - 31),
        "future": sign(body, now + 60),  # +31 passed once the clock ticked a second (flaky)
        "wrong-mac": sign(body)[:-2] + ("AA" if not sign(body).endswith("AA") else "BB"),
        "garbage": "Bear" + "er x",  # a scheme word with a token, from parts
        "old-form": f"t={now},s={sign(body).rsplit(',s=', 1)[1]}",
    }[case]

    wire = await call(app, body, header)

    assert_unsigned(wire, 401)
    assert json.loads(wire.body) == UNSIGNED_401
    assert await reporter(app.state.session_factory) is None


async def test_a_valid_header_with_another_body_is_refused(ready: tuple[FastAPI, World]) -> None:
    app, world = ready
    honest = encode_report(report(1, [entry(world.live, allowed=1)]))
    forged = encode_report(report(1, [entry(world.live, allowed=900)]))

    wire = await call(app, forged, sign(honest))

    assert_unsigned(wire, 401, reads=None)
    assert await buckets(world.factory) == {}
    assert report_guard(app).body_reads.in_use == 0


async def test_the_same_header_a_second_time_reads_nothing(ready: tuple[FastAPI, World]) -> None:
    app, world = ready
    body = encode_report(report(1, [entry(world.live, allowed=1)]))
    header = sign(body)
    assert (await call(app, body, header)).status == 200

    again = await call(app, body, header)

    assert_unsigned(again, 401)
    assert report_guard(app).body_reads.in_use == 0


async def test_a_second_spelling_of_a_seen_header_is_refused(ready: tuple[FastAPI, World]) -> None:
    app, _ = ready
    body = encode_report(report(1))
    header = sign(body)
    assert (await call(app, body, header)).status == 200
    mac = header.rsplit(",s=", 1)[1]
    alphabet = "AEIMQUYcgkosw048"  # 43rd characters whose two spare bits are zero
    other = next(c for c in alphabet if c != mac[-1])
    respelled = [
        header.replace("t=", "t=0", 1),
        header + " ",
        " " + header,
        header[:-1] + chr(ord(mac[-1]) + 1),  # the spare bits set: not canonical base64url
        header[:-1] + other,
    ]

    for variant in respelled:
        assert_unsigned(await call(app, body, variant), 401)


# --- signed rejects ------------------------------------------------------------------------


def raw_body(**changes: Any) -> bytes:
    document = json.loads(encode_report(report(1, [entry("sbx_x", allowed=1)])))
    document.update(changes)
    return json.dumps(document, separators=(",", ":")).encode()


BAD = {
    "seq-0": raw_body(seq=0),
    "negative": raw_body(unattributed_lost=-1),
    "bad-class": raw_body(sandboxes=[{"sandbox_id": "a", "allowed": 0, "dropped": 0,
                                      "denied": {"Bad-Class": 1}, "lost": 0}]),
    "1025": raw_body(sandboxes=[{"sandbox_id": f"s{n}", "allowed": 0, "dropped": 0,
                                 "denied": {}, "lost": 0} for n in range(1025)]),
    "v2": raw_body(v=2),
}


@pytest.mark.parametrize("name", sorted(BAD))
async def test_a_verified_body_outside_the_shape_gets_a_signed_reject(
    ready: tuple[FastAPI, World], name: str
) -> None:
    app, _ = ready
    body = BAD[name]

    wire = await call(app, body, sign(body))

    assert wire.status == 422
    parse_report_reject(signed(wire, body))
    assert await reporter(app.state.session_factory) is None  # seq 0 makes no row either


async def test_a_refused_body_of_a_known_instance_extends_its_loss(
    ready: tuple[FastAPI, World],
) -> None:
    app, world = ready
    good = encode_report(report(1, [entry(world.live, allowed=1)]))
    await call(app, good, sign(good))
    bad = raw_body(instance=INSTANCE, v=2)

    wire = await call(app, bad, sign(bad))

    assert wire.status == 422
    stored = await reporter(app.state.session_factory)
    assert stored is not None and len(stored.loss_intervals) == 1 and stored.loss_events == 1


@pytest.mark.parametrize("version", ["x" * 40, 10**30, -1, 2])
async def test_the_refused_body_log_line_names_v_only_as_a_small_integer(
    ready: tuple[FastAPI, World], caplog: pytest.LogCaptureFixture, version: Any
) -> None:
    app, _ = ready
    bad = raw_body(instance="inst-log", v=version)
    with caplog.at_level(logging.WARNING, logger="sandfort.api.egress_report_guard"):
        assert (await call(app, bad, sign(bad))).status == 422
    lines = [r.getMessage() for r in caplog.records if "refused after" in r.getMessage()]
    assert len(lines) == 1
    expected = "v=2" if version == 2 else "v=None"
    assert f"inst-log {expected}" in lines[0]
    assert "xxxx" not in lines[0] and str(10**30) not in lines[0]


# --- mounting and volume -------------------------------------------------------------------


@pytest.mark.parametrize(
    "overrides", [{"egress_report_route_enabled": False}, {"egress_secret": ""}]
)
async def test_the_route_answers_404_when_off(make_app: AppFactory, overrides: Any) -> None:
    app = make_app(**overrides)
    body = encode_report(report(1))

    assert_unsigned(await call(app, body, sign(body)), 404, reads=None)


async def test_the_2000th_new_instance_is_applied(ready: tuple[FastAPI, World]) -> None:
    app, world = ready
    async with app.state.session_factory() as session:
        for n in range(1999):
            await session.execute(
                text(
                    "INSERT INTO egress_reporters (instance_id, last_seq, acked_until,"
                    " first_seen_at, last_seen_at, loss_unattributed, loss_events)"
                    " VALUES (:i, 1, :t, :t, :t, 0, 0)"
                ),
                {"i": f"old-{n}", "t": "2026-12-07 12:00:00"},
            )
        await session.commit()
    body = encode_report(report(1, [entry(world.live, allowed=1)], instance="inst-2000"))

    wire = await call(app, body, sign(body))

    assert wire.status == 200
    assert parse_report_ack(signed(wire, body)).applied is True

"""Round 115 (B13-prep): the CONNECT credential step moved from ``EgressProxy`` into ``auth``.

``auth.authenticate_connect`` holds what ``EgressProxy._authenticate`` did (verify the header,
then log a legacy v1 token once per sandbox), so ``proxy.py`` has room for phase 1f. No
behaviour changes: the helper is tested directly and through ``EgressProxy.handle`` on loopback
with a v1 and a v2 token, and the legacy note is still logged once per sandbox.
"""

import asyncio
import base64
import json
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest

from sandfort.egress import auth
from sandfort.egress.policy_client import PolicyClient
from sandfort.egress.policy_wire import SIGNATURE_HEADER, response_key, sign_response
from sandfort.egress.proxy import EgressProxy
from sandfort.egress.relay import Deny
from sandfort.egress.tokens import LEGACY_TOKEN_CUTOVER, mint_egress_token
from sandfort.egress.tokens_v2 import mint_egress_token_v2

SECRET = "test-egress-secret"
SANDBOX = "sbx_1"
OTHER = "sbx_2"
NAME = "echo.test"
WEEK_S = 7 * 86400
NOW_UNIX = 1_795_000_000
IO_TIMEOUT_S = 5.0
NOTE = "accepted legacy egress token"


@pytest.fixture(autouse=True)
def _log_level(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger="sandfort.egress")


def _header(user: str, token: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{token}".encode()).decode("ascii")


def _legacy(sandbox_id: str = SANDBOX) -> str:
    """A v1 token issued before the cut-over that outlives the week limit (accepted, noted)."""
    old = LEGACY_TOKEN_CUTOVER - timedelta(days=10)
    return mint_egress_token(
        SECRET, sandbox_id=sandbox_id, allowlist=[NAME], now=old, ttl_s=34_560_000
    )


def _fresh_v1(sandbox_id: str = SANDBOX) -> str:
    return mint_egress_token(SECRET, sandbox_id=sandbox_id, allowlist=[NAME], now=datetime.now(UTC))


def _notes(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if NOTE in r.getMessage()]


def test_authenticate_connect_returns_the_credential_and_notes_a_legacy_token_once(
    caplog: pytest.LogCaptureFixture,
) -> None:
    noted: set[str] = set()
    for _ in range(3):
        credential = auth.authenticate_connect(
            SECRET,
            _header(SANDBOX, _legacy()),
            noted,
            max_lifetime_s=WEEK_S,
            cutover=LEGACY_TOKEN_CUTOVER,
        )

    assert (credential.sandbox_id, credential.version) == (SANDBOX, 1)
    assert noted == {SANDBOX}
    [message] = _notes(caplog)
    assert f"sandbox={SANDBOX}" in message


def test_authenticate_connect_notes_each_sandbox_once(caplog: pytest.LogCaptureFixture) -> None:
    noted: set[str] = set()
    for sandbox_id in (SANDBOX, OTHER, SANDBOX, OTHER):
        auth.authenticate_connect(
            SECRET,
            _header(sandbox_id, _legacy(sandbox_id)),
            noted,
            max_lifetime_s=WEEK_S,
            cutover=LEGACY_TOKEN_CUTOVER,
        )

    assert noted == {SANDBOX, OTHER} and len(_notes(caplog)) == 2


def test_authenticate_connect_applies_the_lifetime_and_cutover_it_is_given() -> None:
    noted: set[str] = set()
    header = _header(SANDBOX, _legacy())

    # Without the cut-over the old token is a plain over-lifetime token: refused, not noted.
    with pytest.raises(Deny) as raised:
        auth.authenticate_connect(SECRET, header, noted, max_lifetime_s=WEEK_S, cutover=None)

    assert (raised.value.status, raised.value.detail) == (407, "invalid token")
    assert noted == set()


def test_authenticate_connect_does_not_note_without_a_lifetime_limit(
    caplog: pytest.LogCaptureFixture,
) -> None:
    noted: set[str] = set()
    auth.authenticate_connect(
        SECRET, _header(SANDBOX, _legacy()), noted, max_lifetime_s=None, cutover=None
    )

    assert noted == set() and _notes(caplog) == []


def test_authenticate_connect_does_not_note_a_fresh_token(
    caplog: pytest.LogCaptureFixture,
) -> None:
    noted: set[str] = set()
    auth.authenticate_connect(
        SECRET,
        _header(SANDBOX, _fresh_v1()),
        noted,
        max_lifetime_s=WEEK_S,
        cutover=LEGACY_TOKEN_CUTOVER,
    )

    assert noted == set() and _notes(caplog) == []


@pytest.mark.parametrize(
    ("header", "detail"),
    [
        (None, "no credential"),
        ("Bearer abc", "credential is not basic"),
        (_header(SANDBOX, "garbage"), "invalid token"),
        (_header(OTHER, mint_egress_token(SECRET, sandbox_id=SANDBOX, allowlist=[NAME],
                                          now=datetime.now(UTC))),
         "username does not match the token"),
    ],
)  # fmt: skip
def test_authenticate_connect_refuses_with_a_407_and_notes_nothing(
    header: str | None, detail: str
) -> None:
    noted: set[str] = set()
    with pytest.raises(Deny) as raised:
        auth.authenticate_connect(
            SECRET, header, noted, max_lifetime_s=WEEK_S, cutover=LEGACY_TOKEN_CUTOVER
        )

    assert (raised.value.status, raised.value.detail) == (407, detail)
    assert noted == set()


def _policy_client() -> PolicyClient:
    """A signed policy route that admits ``NAME`` for ``SANDBOX`` at epoch 3."""

    def handler(request: httpx.Request) -> httpx.Response:
        ids = json.loads(request.content)["sandbox_ids"]
        records = [
            {"sandbox_id": i, "found": True, "generation": 1, "epoch": 3, "rules": [NAME]}
            for i in ids
        ]
        body = json.dumps({"issued_at": NOW_UNIX, "policies": records}).encode()
        signature = sign_response(response_key(SECRET), request.content, body, NOW_UNIX)
        return httpx.Response(200, content=body, headers={SIGNATURE_HEADER: signature})

    return PolicyClient(
        "http://policy.test",
        SECRET,
        now=lambda: NOW_UNIX,
        transport=httpx.MockTransport(handler),
        cache_s=5.0,
        timeout_s=2.0,
        max_stale_s=60.0,
    )


@asynccontextmanager
async def _serving(*, policy: bool, **kwargs: Any) -> AsyncIterator[tuple[EgressProxy, int, int]]:
    async def resolve(host: str) -> list[str]:
        return ["127.0.0.1"]

    async def idle_upstream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.read()
        writer.close()

    proxy = EgressProxy(
        SECRET,
        resolver=resolve,
        checker=lambda address: None,
        policy_client=_policy_client() if policy else None,
        **kwargs,
    )
    server = await proxy.start("127.0.0.1", 0)
    upstream = await asyncio.start_server(idle_upstream, "127.0.0.1", 0)
    try:
        yield proxy, server.sockets[0].getsockname()[1], upstream.sockets[0].getsockname()[1]
    finally:
        await proxy.aclose()
        for listener in (server, upstream):
            listener.close()
            await listener.wait_closed()


async def _connect(port: int, upstream_port: int, user: str, token: str) -> int:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        auth_value = _header(user, token)
        head = f"CONNECT {NAME}:{upstream_port} HTTP/1.1\r\nProxy-Authorization: {auth_value}"
        writer.write(f"{head}\r\n\r\n".encode())
        answer = await asyncio.wait_for(reader.read(1024), IO_TIMEOUT_S)
        return int(answer.split(b" ", 2)[1]) if answer else 0
    finally:
        writer.close()


async def test_a_v1_token_authenticates_through_handle_on_loopback() -> None:
    async with _serving(policy=False) as (_, port, upstream_port):
        assert await _connect(port, upstream_port, SANDBOX, _fresh_v1()) == 200
        assert await _connect(port, upstream_port, SANDBOX, "garbage") == 407


async def test_a_v2_token_authenticates_through_handle_on_loopback() -> None:
    v2 = mint_egress_token_v2(SECRET, sandbox_id=SANDBOX, epoch=3, now=datetime.now(UTC))
    async with _serving(policy=True) as (_, port, upstream_port):
        assert await _connect(port, upstream_port, SANDBOX, v2) == 200
        assert await _connect(port, upstream_port, OTHER, v2) == 407


async def test_the_proxy_passes_its_lifetime_and_cutover_to_the_helper(
    caplog: pytest.LogCaptureFixture,
) -> None:
    async with _serving(
        policy=False, max_token_lifetime_s=WEEK_S, legacy_cutover=LEGACY_TOKEN_CUTOVER
    ) as (proxy, port, upstream_port):
        statuses = [await _connect(port, upstream_port, SANDBOX, _legacy()) for _ in range(2)]

    assert statuses == [200, 200]
    [message] = _notes(caplog)
    assert f"sandbox={SANDBOX}" in message
    assert proxy._legacy_noted == {SANDBOX}  # the proxy keeps the once-per-sandbox set


async def test_without_the_cutover_the_proxy_refuses_the_over_lifetime_token(
    caplog: pytest.LogCaptureFixture,
) -> None:
    async with _serving(policy=False, max_token_lifetime_s=WEEK_S) as (_, port, upstream_port):
        assert await _connect(port, upstream_port, SANDBOX, _legacy()) == 407

    assert _notes(caplog) == []

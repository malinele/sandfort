"""Shared constants, helpers and fixtures of the B13 phase 1d egress policy read tests.

Not a test module. ``tests/test_egress_policy_v2_read_b13.py`` (the policy route reads, the wire
parsing of ``tls`` and the cache entry), ``tests/test_egress_policy_v2_read_proxy_b13.py`` (the
proxy side: admission, tunnels, review fixes, size pins) and
``tests/test_egress_policy_v2_read_e2e_b13.py`` (the real v2 route through ``make_app``) import
from here. The definitions moved unchanged from the single test module.
"""

import base64
import hashlib
import hmac
import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from typing import Any

import httpx
import pytest

import sandfort.egress.admission as adm
from sandfort.egress.auth import EgressCredential
from sandfort.egress.policy_client import PolicyClient
from sandfort.egress.tunnels import TunnelRegistry

SECRET = "test-egress-secret"
NOW = 1_795_000_000
SANDBOX = "sbx_tls"
A, B = "a.example.com", "b.example.com"
V2_PATH = "/internal/egress/v2/policies"
TLS_REASON = "host needs TLS termination, not available on this proxy"
K_REQ = hmac.new(SECRET.encode(), b"sandfort/egress/policy/request/v1", hashlib.sha256).digest()
K_RESP = hmac.new(SECRET.encode(), b"sandfort/egress/policy/response/v1", hashlib.sha256).digest()
ISSUED = datetime(2026, 12, 1, tzinfo=UTC)
CONNECTED = ip_address("198.51.100.8")


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _signed(request_body: bytes, body: bytes) -> str:
    digests = f"{hashlib.sha256(request_body).hexdigest()}\n{hashlib.sha256(body).hexdigest()}"
    return f"t={NOW},s={_b64(hmac.new(K_RESP, f'{NOW}\n{digests}'.encode(), 'sha256').digest())}"


class Route:
    """A policy route that answers ``records`` (a sandbox id -> record fields) signed, or not."""

    def __init__(self) -> None:
        self.records: dict[str, dict[str, Any]] = {}
        self.sent: list[httpx.Request] = []
        self.unsigned_status: int | None = None
        self.now = 0.0  # the client's monotonic clock

    def set(self, rules: list[str], tls: Any, generation: int = 1, epoch: int = 1) -> None:
        self.records[SANDBOX] = {"generation": generation, "epoch": epoch, "rules": rules}
        self.records[SANDBOX]["tls"] = tls

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.sent.append(request)
        if self.unsigned_status is not None:
            return httpx.Response(self.unsigned_status, json={"detail": "Not Found"})
        ids = json.loads(request.content)["sandbox_ids"]
        policies = [
            {"sandbox_id": i, "found": i in self.records, **self.records.get(i, {})} for i in ids
        ]
        body = json.dumps({"issued_at": NOW, "policies": policies}).encode()
        headers = {"X-Sandfort-Egress-Signature": _signed(request.content, body)}
        return httpx.Response(200, content=body, headers=headers)


@pytest.fixture
async def route() -> AsyncIterator[tuple[Route, PolicyClient]]:
    fake = Route()
    client = PolicyClient(
        "http://policy.test",
        SECRET,
        cache_s=5.0,
        timeout_s=2.0,
        max_stale_s=60.0,
        transport=httpx.MockTransport(fake.handler),
        clock=lambda: fake.now,
        now=lambda: NOW,
    )
    yield fake, client
    await client.aclose()


def _body(tls: Any, rules: list[str] | None = None, *, with_tls: bool = True) -> bytes:
    record: dict[str, Any] = {"sandbox_id": SANDBOX, "found": True, "generation": 1, "epoch": 2}
    record["rules"] = [A, B] if rules is None else rules
    if with_tls:
        record["tls"] = tls
    return json.dumps({"issued_at": NOW, "policies": [record]}).encode()


def _v2(epoch: int = 1) -> EgressCredential:
    return EgressCredential(SANDBOX, 2, (), epoch, ISSUED, ISSUED + timedelta(days=1))


class Steps:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def take_slot(self) -> None:
        self.calls.append("slot")

    async def dial(self) -> tuple[Any, list[Any]]:
        self.calls.append("dial")
        return (object(), _Writer()), [CONNECTED]


class _Writer:  # the upstream writer: admission only asks it for the connected address
    def get_extra_info(self, name: str, default: object = None) -> object:
        return (str(CONNECTED), 443) if name == "peername" else default


async def _admit(
    client: PolicyClient,
    host: str,
    seen: adm.Seen,
    steps: Steps,
    cred: EgressCredential | None = None,
) -> Any:
    return await adm.admit_target(
        cred or _v2(), seen, policy=client, tunnels=TunnelRegistry(), host=host, address=None,
        port=443, take_slot=steps.take_slot, dial=steps.dial,
    )  # fmt: skip

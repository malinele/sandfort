"""SDK round 109 (B60): the offline audit verifiers stop failing open.

1. The ``client.audit`` facades default ``expected_org_id`` to the caller's org, read once from
   ``GET /v1/auth/whoami``, so a genuine export of another org fails ``expected_org_mismatch``.
   ``ANY_ORG`` is the explicit way to check another org's file.
2. The free functions keep the old result without an org but emit ``UnboundOrgWarning`` (a
   ``UserWarning``): sandfort-sdk 0.2.0 requires the org.
3. A signed, dated head without a content binding (beta.65 and beta.66) fails
   ``not_content_bound`` unless ``require_content_bound=False``.

Kept apart from ``test_sdk_audit_export_r63.py``, which is over the line limit.
"""

import json
import sys
import warnings
from datetime import UTC, datetime
from pathlib import Path

SDK_SRC = Path(__file__).resolve().parents[1] / "sdk" / "python" / "src"
sys.path.insert(0, str(SDK_SRC))

import httpx  # noqa: E402
import pytest  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from sandfort_sdk import ANY_ORG, AsyncAudit, Audit, UnboundOrgWarning  # noqa: E402
from sandfort_sdk._transport import AsyncTransport, SyncTransport, client_kwargs  # noqa: E402
from sandfort_sdk.audit_export import export_result, scan_export, verify_export  # noqa: E402
from sandfort_sdk.audit_head import verify_head  # noqa: E402
from sandfort_sdk.exceptions import InvalidResponseError  # noqa: E402

from sandfort.audit_signing import HeadSigner, public_key_text  # noqa: E402
from sandfort.services.audit_chain_head import sign_head  # noqa: E402
from test_sdk_audit_export_r63 import (  # noqa: E402
    Signer,
    b64,
    chain,
    compact,
    export,
    head,
    public_text,
    row,
    row_lines,
)

BASE = "http://sandfort.test"
WHOAMI = "/v1/auth/whoami"
OWN_ORG = "org_1"
OTHER_ORG = "org_2"
MAC_KEY = b"k" * 32
SIGNED_AT = datetime(2026, 11, 11, 4, 0, tzinfo=UTC)


@pytest.fixture
def signer() -> Signer:
    return Ed25519PrivateKey.generate()


@pytest.fixture
def key(signer: Signer) -> str:
    return public_text(signer)


def foreign_export(signer: Signer) -> list[str]:
    """A genuine export of ``org_2``: its rows and its head name that org."""
    rows = [row(n, org_id=OTHER_ORG) for n in (1, 2, 3)]
    return export(rows, signer, pre={"org_id": OTHER_ORG})


def unbound_head(signer: Signer, *, dated: bool = True) -> str:
    """A head the server's own code signs without a content binding (beta.65, beta.66)."""
    rows = chain(3)
    head_signer = HeadSigner(signer, public_key_text(signer))
    line = sign_head(
        MAC_KEY, OWN_ORG, rows[-1]["id"], rows[-1]["hash"], head_signer, SIGNED_AT, None
    ).to_line()
    if dated:
        return line
    # A beta.60 to beta.64 head: signed without signed_at (re-signed here, as those servers did).
    record = {k: v for k, v in json.loads(line).items() if k not in ("signed_at", "signature")}
    signed = {k: v for k, v in record.items() if k != "hmac"}
    record["signature"] = b64(signer.sign(compact(signed).encode()))
    return compact(record)


def unbound_export(signer: Signer) -> list[str]:
    return [*row_lines(chain(3)), unbound_head(signer) + "\n"]


class Server:
    """Answers ``GET /v1/auth/whoami`` with ``org_1`` and counts the calls."""

    def __init__(self) -> None:
        self.paths: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.paths.append(request.url.path)
        if request.url.path != WHOAMI:
            raise AssertionError(f"unexpected request {request.url.path}")
        data = {"org_id": OWN_ORG, "key_id": "key_1", "scopes": ["audit:read"]}
        return httpx.Response(200, json={"success": True, "data": data})


def sync_audit(server: Server) -> Audit:
    transport = SyncTransport(BASE, "sf_test", 30.0, max_retries=0)
    transport._http.close()
    transport._http = httpx.Client(
        transport=httpx.MockTransport(server), **client_kwargs(BASE, "sf_test", 30.0)
    )
    return Audit(transport)


def async_audit(server: Server) -> AsyncAudit:
    transport = AsyncTransport(BASE, "sf_test", 30.0, max_retries=0)
    transport._http = httpx.AsyncClient(
        transport=httpx.MockTransport(server), **client_kwargs(BASE, "sf_test", 30.0)
    )
    return AsyncAudit(transport)


# --- 1. the facades default the org to the caller's ----------------------------------------------


def test_the_sync_facade_refuses_another_orgs_file_and_passes_its_own(
    signer: Signer, key: str
) -> None:
    server = Server()
    audit = sync_audit(server)

    foreign = audit.verify_export(foreign_export(signer), key)
    own = audit.verify_export(export(chain(3), signer), key)
    own_head = audit.verify_head(head(signer, chain(2)), key)

    assert not foreign.ok and foreign.reason == "expected_org_mismatch"
    assert foreign.org_id == OTHER_ORG
    assert own.ok and own_head.ok
    assert server.paths == [WHOAMI]  # read once, then kept


async def test_the_async_facade_refuses_another_orgs_file_and_passes_its_own(
    signer: Signer, key: str
) -> None:
    server = Server()
    audit = async_audit(server)

    foreign = await audit.verify_export(foreign_export(signer), key)
    foreign_head = await audit.verify_head(foreign_export(signer)[-1], key)
    own = await audit.verify_export(export(chain(3), signer), key)

    assert foreign.reason == "expected_org_mismatch"
    assert foreign_head.reason == "expected_org_mismatch"
    assert own.ok
    assert server.paths == [WHOAMI]


def test_any_org_accepts_the_foreign_file_without_asking_the_server(
    signer: Signer, key: str
) -> None:
    server = Server()
    audit = sync_audit(server)

    result = audit.verify_export(foreign_export(signer), key, expected_org_id=ANY_ORG)
    head_result = audit.verify_head(foreign_export(signer)[-1], key, expected_org_id=ANY_ORG)

    assert result.ok and result.org_id == OTHER_ORG and head_result.ok
    assert server.paths == []


def test_an_explicit_org_on_the_facade_makes_no_whoami_request(signer: Signer, key: str) -> None:
    server = Server()

    result = sync_audit(server).verify_export(
        foreign_export(signer), key, expected_org_id=OTHER_ORG
    )

    assert result.ok and server.paths == []


def test_a_bad_line_fails_on_the_facade_before_the_whoami_request(key: str) -> None:
    server = Server()

    with pytest.raises(ValueError):
        sync_audit(server).verify_head("{nope", key)

    assert server.paths == []


# --- 2. the free functions warn without an org ---------------------------------------------------


def test_the_free_functions_keep_the_old_result_and_warn_without_an_org(
    signer: Signer, key: str
) -> None:
    lines = foreign_export(signer)

    with pytest.warns(UnboundOrgWarning, match="0.2.0") as exported:
        result = verify_export(lines, key)
    with pytest.warns(UnboundOrgWarning, match="expected_org_id"):
        head_result = verify_head(lines[-1], key)

    assert issubclass(UnboundOrgWarning, UserWarning)
    assert result.ok and result.org_id == OTHER_ORG and head_result.ok
    assert len(exported) == 1  # one warning per call, not one per layer
    assert exported[0].filename == __file__  # it points at the caller


def test_the_free_functions_do_not_warn_with_an_org_or_any_org(signer: Signer, key: str) -> None:
    lines = foreign_export(signer)

    with warnings.catch_warnings():
        warnings.simplefilter("error")
        named = verify_export(lines, key, expected_org_id=OTHER_ORG)
        anyone = verify_export(lines, key, expected_org_id=ANY_ORG)
        head_anyone = verify_head(lines[-1], key, expected_org_id=ANY_ORG)
        scanned = export_result(scan_export(lines), key, expected_org_id=ANY_ORG)

    assert named.ok and anyone.ok and head_anyone.ok and scanned.ok


def test_export_result_warns_without_an_org_too(signer: Signer, key: str) -> None:
    with pytest.warns(UnboundOrgWarning):
        export_result(scan_export(export(chain(2), signer)), key)


# --- 3. a head without a content binding ---------------------------------------------------------


def test_a_signed_dated_unbound_head_fails_not_content_bound_by_default(
    signer: Signer, key: str
) -> None:
    result = verify_head(unbound_head(signer), key, expected_org_id=OWN_ORG)

    assert not result.ok and result.reason == "not_content_bound"
    assert result.signed_at == SIGNED_AT  # the signature and the date hold


def test_require_content_bound_false_accepts_the_unbound_head(signer: Signer, key: str) -> None:
    lenient = verify_head(
        unbound_head(signer), key, expected_org_id=OWN_ORG, require_content_bound=False
    )
    exported = verify_export(
        unbound_export(signer), key, expected_org_id=OWN_ORG, require_content_bound=False
    )

    assert lenient.ok and exported.ok and not exported.content_bound


def test_verify_export_fails_an_unbound_export_before_the_file_checks(
    signer: Signer, key: str
) -> None:
    result = verify_export(unbound_export(signer), key, expected_org_id=OWN_ORG)

    assert not result.ok and result.reason == "not_content_bound"
    assert not result.content_bound


def test_an_undated_unbound_head_keeps_the_reason_undated(signer: Signer, key: str) -> None:
    result = verify_head(unbound_head(signer, dated=False), key, expected_org_id=OWN_ORG)

    assert result.reason == "undated"


def test_another_org_outranks_not_content_bound(signer: Signer, key: str) -> None:
    result = verify_head(unbound_head(signer), key, expected_org_id=OTHER_ORG)

    assert result.reason == "expected_org_mismatch"


def test_the_facades_pass_require_content_bound(signer: Signer, key: str) -> None:
    audit = sync_audit(Server())

    strict = audit.verify_export(unbound_export(signer), key)
    lenient = audit.verify_export(unbound_export(signer), key, require_content_bound=False)
    head_lenient = audit.verify_head(unbound_head(signer), key, require_content_bound=False)

    assert strict.reason == "not_content_bound"
    assert lenient.ok and head_lenient.ok


async def test_the_async_facade_passes_require_content_bound(signer: Signer, key: str) -> None:
    audit = async_audit(Server())

    strict = await audit.verify_head(unbound_head(signer), key)
    lenient = await audit.verify_export(unbound_export(signer), key, require_content_bound=False)

    assert strict.reason == "not_content_bound" and lenient.ok


@pytest.mark.parametrize("data", [{"key_id": "key_1"}, {"key_id": "key_1", "org_id": ""}])
def test_whoami_without_an_org_id_is_an_invalid_response(
    signer: Signer, key: str, data: dict[str, str]
) -> None:
    def broken(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"success": True, "data": data})

    transport = SyncTransport(BASE, "sf_test", 30.0, max_retries=0)
    transport._http.close()
    transport._http = httpx.Client(
        transport=httpx.MockTransport(broken), **client_kwargs(BASE, "sf_test", 30.0)
    )

    with pytest.raises(InvalidResponseError, match="org_id"):
        Audit(transport).verify_export(export(chain(2), signer), key)

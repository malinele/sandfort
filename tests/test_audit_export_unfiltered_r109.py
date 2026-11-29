"""Round 109 (B59 follow-up): a head over an export with no filter is marked ``unfiltered``.

The ``filtered`` marker alone fails open: a head with no marker was also what every server before
round 109 signed for a ``from`` or ``to`` export. Since round 109 a head that binds content carries
exactly one marker: ``filtered: true`` with its ``filters``, or ``unfiltered: true``. The marker is
covered by the HMAC and the Ed25519 signature, so a reader who requires the complete log can fail
a head that carries neither (signed before round 109) instead of accepting it.
"""

import json
import sys
from pathlib import Path
from typing import Any

SDK_SRC = Path(__file__).resolve().parents[1] / "sdk" / "python" / "src"
sys.path.insert(0, str(SDK_SRC))

import httpx  # noqa: E402
import pytest  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from sandfort_sdk import verify_export  # noqa: E402

from sandfort import admin_cli  # noqa: E402
from sandfort.config import Settings  # noqa: E402
from sandfort.services.audit_chain_head import (  # noqa: E402
    HEAD_TYPE,
    HeadSignatureError,
    parse_heads,
    sign_head,
    verify_head_signature,
)
from test_audit_export_digest_r63 import (  # noqa: E402
    APP_KEY,
    CHAIN_ENV,
    CHAIN_KEY,
    HASH,
    MAC_KEY,
    ORG,
    PEPPER,
    ROW,
    app,
    b64,
    bound_head,
    client,
    database,
    export_body,
    org_id,
    raw_private,
    raw_public,
    root_key,
    split,
)

pytestmark = pytest.mark.usefixtures("reads_unaudited")
__all__ = ["app", "client", "database", "org_id", "root_key"]  # fixtures of the round 63 module
CUT = "2026-01-01T00:00:00+00:00"


def test_a_bound_head_without_filters_is_marked_unfiltered() -> None:
    record = bound_head().to_record()

    assert record["unfiltered"] is True
    assert "filtered" not in record and "filters" not in record


def test_a_filtered_head_carries_no_unfiltered_marker() -> None:
    record = bound_head(filters={"to": CUT}).to_record()

    assert record["filtered"] is True and "unfiltered" not in record


def test_a_legacy_head_carries_no_marker() -> None:
    record = sign_head(MAC_KEY, ORG, ROW, HASH).to_record()

    assert "unfiltered" not in record and "filtered" not in record


def test_the_marker_parses_back_and_the_hmac_validates() -> None:
    head = bound_head()

    (parsed,) = parse_heads([head.to_line()])

    assert parsed.unfiltered is True and parsed.filtered is None
    assert parsed.valid(MAC_KEY)
    assert parsed.to_record() == head.to_record()


def test_the_hmac_covers_the_unfiltered_marker() -> None:
    record = json.loads(bound_head().to_line())
    del record["unfiltered"]

    (stripped,) = parse_heads([json.dumps(record)])

    assert stripped.unfiltered is None
    assert not stripped.valid(MAC_KEY)


def test_the_signature_covers_the_unfiltered_marker() -> None:
    key = Ed25519PrivateKey.generate()
    record = json.loads(bound_head(key).to_line())
    verify_head_signature(json.dumps(record), raw_public(key))
    del record["unfiltered"]

    with pytest.raises(HeadSignatureError):
        verify_head_signature(json.dumps(record), raw_public(key))


@pytest.mark.parametrize(
    "change",
    [
        {"unfiltered": False},
        {"unfiltered": "true"},
        {"unfiltered": 1},
        {"filtered": True, "filters": {"to": CUT}},
    ],
)
def test_a_malformed_unfiltered_marker_is_refused(change: dict[str, Any]) -> None:
    record = json.loads(bound_head().to_line()) | change

    with pytest.raises(ValueError, match="unfiltered marker"):
        parse_heads([json.dumps(record)])


def test_an_unfiltered_marker_without_the_binding_is_refused() -> None:
    record = {"type": HEAD_TYPE, "org_id": ORG, "row_id": ROW, "hash": HASH, "hmac": "a" * 64}
    record |= {"unfiltered": True}

    with pytest.raises(ValueError, match="unfiltered marker"):
        parse_heads([json.dumps(record)])


async def test_a_rest_export_without_filters_is_signed_unfiltered(
    client: httpx.AsyncClient, root_key: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(CHAIN_ENV, CHAIN_KEY)

    rows, trailer = split(await export_body(client, root_key))
    body = "".join([*rows, json.dumps(trailer) + "\n"])
    result = verify_export(body, b64(raw_public(APP_KEY)), require_unfiltered=True)

    assert trailer["unfiltered"] is True and "filtered" not in trailer
    (parsed,) = parse_heads([json.dumps(trailer)])
    assert parsed.valid(CHAIN_KEY.encode())
    assert result.ok and result.unfiltered and not result.filtered


async def test_a_rest_window_export_carries_no_unfiltered_marker(
    client: httpx.AsyncClient, root_key: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(CHAIN_ENV, CHAIN_KEY)

    rows, trailer = split(await export_body(client, root_key, {"from": CUT}))
    body = "".join([*rows, json.dumps(trailer) + "\n"])
    result = verify_export(body, b64(raw_public(APP_KEY)), require_unfiltered=True)

    assert trailer["filtered"] is True and "unfiltered" not in trailer
    assert result.reason == "filtered_export" and not result.unfiltered


async def test_the_operator_export_head_is_marked_unfiltered(
    client: httpx.AsyncClient,
    root_key: str,
    database: str,
    org_id: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(CHAIN_ENV, CHAIN_KEY)
    await export_body(client, root_key)
    written: list[str] = []
    settings = Settings(
        driver="fake",
        database_url=database,
        api_key_pepper=PEPPER,
        audit_chain_key=CHAIN_KEY,
        audit_signing_key=b64(raw_private(APP_KEY)),
    )

    await admin_cli._audit_export_async(settings, org_id, written.append)

    record = json.loads(written[-1])
    assert record["unfiltered"] is True and "filtered" not in record
    verify_head_signature(written[-1], raw_public(APP_KEY))
    (parsed,) = parse_heads([written[-1]])
    assert parsed.valid(CHAIN_KEY.encode())

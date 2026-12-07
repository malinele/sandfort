"""B79: the SDK verifies a Standard Webhooks delivery the way the server signs it.

The vectors in ``tests/fixtures/webhook_vectors_b79.json`` come from
``sandfort.webhooks.signing.sign_headers``. The TypeScript SDK test reads the same file, so both
receivers are held to one set of signatures.
"""

import base64
import json
import sys
from pathlib import Path
from typing import Any

SDK_SRC = Path(__file__).resolve().parents[1] / "sdk" / "python" / "src"
sys.path.insert(0, str(SDK_SRC))

import pytest  # noqa: E402
import sandfort_sdk  # noqa: E402
from sandfort_sdk import SandfortSDKError, WebhookVerificationError, verify_signature  # noqa: E402

from sandfort.webhooks.signing import sign_headers  # noqa: E402

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "webhook_vectors_b79.json"
DATA: dict[str, Any] = json.loads(FIXTURE.read_text(encoding="utf-8"))
SECRET: str = DATA["secret"]
NOW: int = DATA["now"]
VECTORS: list[dict[str, Any]] = DATA["vectors"]
OTHER_SECRET = "whsec_" + base64.b64encode(bytes(range(40, 72))).decode()


def first() -> dict[str, Any]:
    return VECTORS[0]


def check(vector: dict[str, Any], **overrides: Any) -> None:
    args: dict[str, Any] = {
        "secret": SECRET,
        "headers": vector["headers"],
        "body": vector["body"].encode(),
        "now": NOW,
    }
    args.update(overrides)
    verify_signature(args.pop("secret"), args.pop("headers"), args.pop("body"), **args)


@pytest.mark.parametrize("vector", VECTORS, ids=[v["name"] for v in VECTORS])
def test_every_vector_verifies(vector: dict[str, Any]) -> None:
    assert verify_signature(SECRET, vector["headers"], vector["body"].encode(), now=NOW) is None


def test_the_fixture_equals_a_fresh_server_signature() -> None:
    for vector in VECTORS:
        fresh = sign_headers(
            SECRET, vector["message_id"], vector["timestamp"], vector["body"].encode()
        )
        assert vector["headers"] == fresh


def test_a_text_body_is_taken_as_utf8() -> None:
    vector = VECTORS[1]
    check(vector, body=vector["body"])


def test_header_names_are_case_insensitive() -> None:
    shouted = {name.upper(): value for name, value in first()["headers"].items()}
    check(first(), headers=shouted)


def test_any_one_of_several_signature_entries_may_match() -> None:
    headers = dict(first()["headers"])
    good = headers["webhook-signature"]
    headers["webhook-signature"] = "v1,AAAA " + good + " v2,zzzz"
    check(first(), headers=headers)
    headers["webhook-signature"] = good + " v1,AAAA"
    check(first(), headers=headers)


def test_a_timestamp_exactly_at_the_tolerance_passes() -> None:
    edge = VECTORS[2]
    assert NOW - edge["timestamp"] == 300
    check(edge)
    check(edge, now=edge["timestamp"] + 300)


def test_a_custom_tolerance_is_honoured() -> None:
    check(first(), tolerance_s=5)
    with pytest.raises(WebhookVerificationError):
        check(first(), tolerance_s=4)


def test_the_error_is_a_sdk_error() -> None:
    assert issubclass(WebhookVerificationError, SandfortSDKError)
    assert sandfort_sdk.WebhookVerificationError is WebhookVerificationError


def test_a_one_byte_body_change_is_refused() -> None:
    body = bytearray(first()["body"].encode())
    body[0] ^= 1
    with pytest.raises(WebhookVerificationError):
        check(first(), body=bytes(body))


def test_a_wrong_secret_is_refused() -> None:
    with pytest.raises(WebhookVerificationError):
        check(first(), secret=OTHER_SECRET)


@pytest.mark.parametrize("missing", ["webhook-id", "webhook-timestamp", "webhook-signature"])
def test_a_missing_header_is_refused(missing: str) -> None:
    headers = {k: v for k, v in first()["headers"].items() if k != missing}
    with pytest.raises(WebhookVerificationError):
        check(first(), headers=headers)


def test_a_timestamp_301_seconds_old_or_ahead_is_refused() -> None:
    stamp = first()["timestamp"]
    for now in (stamp + 301, stamp - 301):
        with pytest.raises(WebhookVerificationError):
            check(first(), now=now)


@pytest.mark.parametrize("stamp", ["", "abc", "1.5", "-1", "1_7", " 17", "١٢"])
def test_a_malformed_timestamp_is_refused(stamp: str) -> None:
    headers = {**first()["headers"], "webhook-timestamp": stamp}
    with pytest.raises(WebhookVerificationError):
        check(first(), headers=headers)


def test_the_signed_timestamp_in_non_ascii_digits_is_refused() -> None:
    """int() reads these digits as the signed value, so only an explicit ASCII check refuses."""
    arabic_indic = str.maketrans("0123456789", "".join(chr(0x0660 + n) for n in range(10)))
    stamp = str(first()["timestamp"]).translate(arabic_indic)
    assert int(stamp) == first()["timestamp"]
    headers = {**first()["headers"], "webhook-timestamp": stamp}
    with pytest.raises(WebhookVerificationError):
        check(first(), headers=headers)


def test_a_signed_message_id_swap_is_refused() -> None:
    headers = {**first()["headers"], "webhook-id": "msg_other"}
    with pytest.raises(WebhookVerificationError):
        check(first(), headers=headers)


def test_an_empty_or_non_ascii_signature_header_is_refused() -> None:
    for value in ("", "   ", "v1,éé", "v1,"):
        headers = {**first()["headers"], "webhook-signature": value}
        with pytest.raises(WebhookVerificationError):
            check(first(), headers=headers)


def test_an_unusable_secret_is_refused_without_echoing_it() -> None:
    bad = "whsec_not base64 !!"
    with pytest.raises(WebhookVerificationError) as caught:
        check(first(), secret=bad)
    assert bad not in str(caught.value) and bad not in repr(caught.value)


def test_a_negative_tolerance_is_a_caller_error() -> None:
    with pytest.raises(ValueError):
        check(first(), tolerance_s=-1)


def test_errors_never_carry_the_secret_or_the_signature() -> None:
    signature = first()["headers"]["webhook-signature"]
    digest = signature.split(",", 1)[1]
    cases: list[dict[str, Any]] = [
        {"secret": OTHER_SECRET},
        {"body": b"tampered"},
        {"now": first()["timestamp"] + 10_000},
        {"headers": {k: v for k, v in first()["headers"].items() if k != "webhook-id"}},
    ]
    for overrides in cases:
        with pytest.raises(WebhookVerificationError) as caught:
            check(first(), **overrides)
        shown = str(caught.value) + repr(caught.value) + "".join(map(str, caught.value.args))
        for secret in (SECRET, OTHER_SECRET):
            assert secret not in shown
            assert secret.removeprefix("whsec_") not in shown
        assert signature not in shown and digest not in shown


@pytest.mark.parametrize("secret", ["", "whsec_"])
def test_an_empty_secret_is_refused_even_for_a_forged_empty_key_signature(secret: str) -> None:
    """An unset secret must not turn into an empty HMAC key that anyone can sign with."""
    body = b'{"evil":1}'
    forged = sign_headers(secret, "msg_x", NOW, body)
    with pytest.raises(WebhookVerificationError) as caught:
        verify_signature(secret, forged, body, now=NOW)
    assert "empty" in str(caught.value)


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf")])
def test_a_non_finite_now_is_a_caller_error(bad: float) -> None:
    with pytest.raises(ValueError):
        check(first(), now=bad)


@pytest.mark.parametrize("bad", [float("nan"), float("inf")])
def test_a_non_finite_tolerance_is_a_caller_error(bad: float) -> None:
    stale = {"now": first()["timestamp"] + 1_000_000}
    with pytest.raises(ValueError):
        check(first(), tolerance_s=bad, **stale)


class MultiHeaders:
    """A multi-value header mapping: item access returns the first value, items() every one."""

    def __init__(self, pairs: list[tuple[str, str]]) -> None:
        self._pairs = pairs

    def items(self) -> list[tuple[str, str]]:
        return list(self._pairs)

    def __getitem__(self, name: str) -> str:
        return next(v for k, v in self._pairs if k.lower() == name.lower())


@pytest.mark.parametrize("name", ["webhook-id", "webhook-timestamp", "webhook-signature"])
def test_a_duplicated_header_is_refused(name: str) -> None:
    """A replay could add a fresh webhook-id in front of the real one and slip past dedupe."""
    real = list(first()["headers"].items())
    value = dict(real)[name]
    for pairs in ([(name, value + "x"), *real], [*real, (name.upper(), value)]):
        with pytest.raises(WebhookVerificationError) as caught:
            verify_signature(SECRET, MultiHeaders(pairs), first()["body"].encode(), now=NOW)  # type: ignore[arg-type]
        assert "duplicate" in str(caught.value)


def test_a_single_valued_multi_header_mapping_verifies() -> None:
    pairs = list(first()["headers"].items())
    headers = MultiHeaders(pairs)
    assert verify_signature(SECRET, headers, first()["body"].encode(), now=NOW) is None  # type: ignore[arg-type]


def test_a_starlette_headers_object_with_a_second_webhook_id_is_refused() -> None:
    starlette = pytest.importorskip("starlette.datastructures")
    real = [(k.encode(), v.encode()) for k, v in first()["headers"].items()]
    headers = starlette.Headers(raw=[(b"webhook-id", b"msg_attacker_fresh"), *real])
    assert headers["webhook-id"] == "msg_attacker_fresh"
    with pytest.raises(WebhookVerificationError):
        verify_signature(SECRET, headers, first()["body"].encode(), now=NOW)


@pytest.mark.parametrize("stamp", ["9" * 13, "9" * 400, "9" * 5000])
def test_an_oversized_timestamp_is_a_verification_error_not_an_overflow(stamp: str) -> None:
    headers = {**first()["headers"], "webhook-timestamp": stamp}
    with pytest.raises(WebhookVerificationError):
        check(first(), headers=headers, now=float(NOW))  # a float clock is the real-time case


def test_an_unencodable_message_id_or_signature_is_a_verification_error() -> None:
    for name, value in (("webhook-id", "\udc80"), ("webhook-signature", "v1,\udc80")):
        headers = {**first()["headers"], name: value}
        with pytest.raises(WebhookVerificationError):
            check(first(), headers=headers)

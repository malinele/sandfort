"""SDK round 113 (B84), boundaries: the exact age limit, the upper ``max_age_s`` limit and the
rules of the ``since_head`` watch, pinned on both sides (Python).

Expected values come from the documented rules: a head signed exactly ``max_age_s`` seconds ago is
fresh and one microsecond older is ``stale_head``; ``max_age_s`` up to ``MAX_AGE_LIMIT_S`` is
accepted and above it refused; the saved row is found when an event row with that id and that
hash is in the file (a later row never undoes it, a row with another id never counts).
"""

import base64
import hashlib
import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

SDK_SRC = Path(__file__).resolve().parents[1] / "sdk" / "python" / "src"
sys.path.insert(0, str(SDK_SRC))

import pytest  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402
from sandfort_sdk import audit_since_head as module  # noqa: E402
from sandfort_sdk.audit_head import HeadVerification  # noqa: E402
from sandfort_sdk.audit_since_head import (  # noqa: E402
    MAX_AGE_LIMIT_S,
    REASON_STALE_HEAD,
    SinceHead,
    SinceWatch,
    apply_max_age,
    check_max_age,
    verify_head,
)

ORG = "org_1"
SIGNED_AT = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
ENTRY = hashlib.sha256(b"row-3").hexdigest()
MICRO = timedelta(microseconds=1)


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode()


def compact(record: dict[str, Any]) -> str:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def signed_head(private: Ed25519PrivateKey) -> tuple[str, str]:
    """A content-bound head line signed at ``SIGNED_AT`` and the matching public key."""
    head: dict[str, Any] = {
        "type": "audit_head",
        "row_id": "aud_003",
        "hash": ENTRY,
        "alg": "ed25519",
        "public_key": b64(private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)),
        "signed_at": SIGNED_AT.isoformat(),
        "org_id": ORG,
        "row_count": 3,
        "first_row_id": "aud_001",
        "export_sha256": hashlib.sha256(b"x").hexdigest(),
    }
    head["signature"] = b64(private.sign(compact(head).encode()))
    head["hmac"] = "cd" * 32
    return compact(head) + "\n", str(head["public_key"])


@pytest.fixture
def verified() -> tuple[HeadVerification, str, str]:
    line, key = signed_head(Ed25519PrivateKey.generate())
    result = verify_head(line, key, expected_org_id=ORG)
    assert result.ok and result.signed_at == SIGNED_AT
    return result, line, key


# --- the exact age boundary, pinned clock -------------------------------------------------------


def test_a_head_exactly_max_age_old_is_fresh(verified: tuple[HeadVerification, str, str]) -> None:
    result = apply_max_age(verified[0], 60, now=SIGNED_AT + timedelta(seconds=60))

    assert result.ok and result.reason is None


def test_a_head_one_microsecond_past_max_age_is_stale(
    verified: tuple[HeadVerification, str, str],
) -> None:
    result = apply_max_age(verified[0], 60, now=SIGNED_AT + timedelta(seconds=60) + MICRO)

    assert not result.ok and result.reason == REASON_STALE_HEAD == "stale_head"


def test_the_age_boundary_through_verify_head_with_a_pinned_clock(
    verified: tuple[HeadVerification, str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _, line, key = verified
    now = {"value": SIGNED_AT + timedelta(seconds=60)}

    class Pinned(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:  # type: ignore[override]
            return now["value"]

    monkeypatch.setattr(module, "datetime", Pinned)

    assert verify_head(line, key, expected_org_id=ORG, max_age_s=60).ok
    now["value"] = SIGNED_AT + timedelta(seconds=60) + MICRO
    stale = verify_head(line, key, expected_org_id=ORG, max_age_s=60)
    assert not stale.ok and stale.reason == "stale_head"


# --- the upper limit of max_age_s ---------------------------------------------------------------


def test_max_age_at_the_limit_is_accepted() -> None:
    check_max_age(MAX_AGE_LIMIT_S)
    check_max_age(float(MAX_AGE_LIMIT_S))


@pytest.mark.parametrize(
    "over", [MAX_AGE_LIMIT_S + 1, MAX_AGE_LIMIT_S * 10, float(MAX_AGE_LIMIT_S) * 1.5]
)
def test_max_age_above_the_limit_is_refused(over: float) -> None:
    with pytest.raises(ValueError, match="max_age_s"):
        check_max_age(over)


def test_verify_head_takes_the_limit_and_refuses_one_above(
    verified: tuple[HeadVerification, str, str],
) -> None:
    _, line, key = verified

    assert verify_head(line, key, expected_org_id=ORG, max_age_s=MAX_AGE_LIMIT_S).ok
    with pytest.raises(ValueError, match="max_age_s"):
        verify_head(line, key, expected_org_id=ORG, max_age_s=MAX_AGE_LIMIT_S + 1)


# --- the watch: which line settles the saved row -------------------------------------------------


def row(row_id: str, entry: str, **extra: Any) -> str:
    return compact({"id": row_id, "hash": entry, **extra}) + "\n"


def test_a_later_row_with_the_same_id_and_another_hash_does_not_undo_the_match() -> None:
    # Rule (docstring): the row is found when an event row with that id and that hash is in the
    # file. A later line cannot remove that fact.
    watch = SinceWatch(SinceHead("aud_003", ENTRY))
    watch.feed(row("aud_003", ENTRY))
    assert watch.matched

    watch.feed(row("aud_003", "f" * 64))

    assert watch.matched


def test_the_same_id_with_another_hash_first_then_the_right_hash_matches() -> None:
    watch = SinceWatch(SinceHead("aud_003", ENTRY))
    watch.feed(row("aud_003", "f" * 64))
    assert not watch.matched

    watch.feed(row("aud_003", ENTRY))

    assert watch.matched


def test_a_row_of_another_id_that_names_the_saved_id_does_not_match() -> None:
    watch = SinceWatch(SinceHead("aud_003", ENTRY))

    watch.feed(row("aud_999", ENTRY, details={"ref": "aud_003"}))
    watch.feed(row("aud_999", ENTRY, prev_hash="aud_003"))

    assert not watch.matched


# --- continues(): every input of the decision ---------------------------------------------------


def matched_watch(saved: datetime | None) -> SinceWatch:
    watch = SinceWatch(SinceHead("aud_003", ENTRY, saved))
    watch.feed(row("aud_003", ENTRY))
    assert watch.matched
    return watch


def test_continues_needs_the_row_and_a_content_bound_head() -> None:
    unmatched = SinceWatch(SinceHead("aud_003", ENTRY, SIGNED_AT))

    assert not unmatched.continues(SIGNED_AT, True)
    assert not matched_watch(SIGNED_AT).continues(SIGNED_AT, False)


def test_continues_compares_the_dates_with_equal_allowed() -> None:
    watch = matched_watch(SIGNED_AT)

    assert watch.continues(SIGNED_AT, True)
    assert watch.continues(SIGNED_AT + MICRO, True)
    assert not watch.continues(SIGNED_AT - MICRO, True)


def test_continues_without_a_saved_date_skips_the_date_check() -> None:
    assert matched_watch(None).continues(SIGNED_AT - timedelta(days=9), True)
    assert matched_watch(None).continues(None, True)


def test_continues_with_an_undated_new_head_is_not_a_date_failure() -> None:
    # "not dated before the saved one": an undated head is not dated before it. (check_head
    # refuses undated heads, so this is unreachable through verify_export.)
    assert matched_watch(SIGNED_AT).continues(None, True)

"""SDK round 113 (B84): ``since_head`` and ``max_age_s`` for audit verification.

``since_head`` is the head an auditor saved after an earlier successful check (row id, entry hash,
``signed_at``). A later export continues it when the row it names is still in the export with the
same hash, and the new head is not dated before the saved one; otherwise the reason is
``"not_a_continuation"``. ``max_age_s`` fails a head signed longer ago as ``"stale_head"``.
"""

import asyncio
import base64
import hashlib
import json
import math
import sys
from collections.abc import AsyncIterator, Iterable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

SDK_SRC = Path(__file__).resolve().parents[1] / "sdk" / "python" / "src"
sys.path.insert(0, str(SDK_SRC))

import functools  # noqa: E402

import pytest  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402
from sandfort_sdk.audit_export import verify_export as _verify_export  # noqa: E402
from sandfort_sdk.audit_head import verify_head as plain_verify_head  # noqa: E402
from sandfort_sdk.audit_org import ANY_ORG, UnboundOrgWarning  # noqa: E402
from sandfort_sdk.audit_since_head import (  # noqa: E402
    REASON_NOT_A_CONTINUATION,
    REASON_STALE_HEAD,
    TRAILER_TYPES,
    SinceHead,
    SinceWatch,
)
from sandfort_sdk.audit_since_head import verify_head as _verify_head  # noqa: E402
from sandfort_sdk.audit_verify import AsyncAuditVerifyMixin, AuditVerifyMixin  # noqa: E402

SEED_PREV = "00" * 32
ORG = "org_1"
Signer = Ed25519PrivateKey
verify_export = functools.partial(_verify_export, expected_org_id=ORG)
verify_head = functools.partial(_verify_head, expected_org_id=ORG)


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode()


def public_text(private: Signer) -> str:
    return b64(private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))


def compact(record: dict[str, Any]) -> str:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def row_hash(n: int, salt: str = "") -> str:
    return hashlib.sha256(f"row-{n}{salt}".encode()).hexdigest()


def make_rows(count: int, rewrite: int | None = None) -> list[dict[str, Any]]:
    """Rows 1..count; with ``rewrite`` row ``n`` and every later link carry other hashes."""

    def hash_of(n: int) -> str:
        return row_hash(n, "-rewritten" if rewrite is not None and n >= rewrite else "")

    return [
        {
            "id": f"aud_{n:03d}",
            "org_id": "org_1",
            "actor_type": "api_key",
            "actor_id": "key_1",
            "action": "sandbox.create",
            "outcome": "success",
            "occurred_at": "2026-11-11T03:00:00+00:00",
            "details": {"n": n},
            "prev_hash": SEED_PREV if n == 1 else hash_of(n - 1),
            "hash": hash_of(n),
        }
        for n in range(1, count + 1)
    ]


def signed_export(
    private: Signer,
    rows: list[dict[str, Any]],
    signed_at: datetime | None = None,
    bound: bool = True,
) -> list[str]:
    lines = [compact(record) + "\n" for record in rows]
    moment = signed_at or datetime.now(UTC)
    head: dict[str, Any] = {
        "type": "audit_head",
        "row_id": rows[-1]["id"],
        "hash": rows[-1]["hash"],
        "alg": "ed25519",
        "public_key": public_text(private),
        "signed_at": moment.isoformat(),
        "org_id": "org_1",
        "row_count": len(lines),
        "first_row_id": rows[0]["id"],
        "export_sha256": hashlib.sha256("".join(lines).encode("utf-8")).hexdigest(),
    }
    if not bound:  # a head of beta.65/66: signed and dated, no content binding
        for name in ("row_count", "first_row_id", "export_sha256"):
            del head[name]
    head["signature"] = b64(private.sign(compact(head).encode()))
    head["hmac"] = "cd" * 32
    return [*lines, compact(head) + "\n"]


@pytest.fixture
def signer() -> Signer:
    return Ed25519PrivateKey.generate()


def saved_head(signer: Signer, rows: int = 3, age: timedelta = timedelta(hours=1)) -> SinceHead:
    first = verify_export(
        signed_export(signer, make_rows(rows), datetime.now(UTC) - age), public_text(signer)
    )
    assert first.ok
    return SinceHead.from_verification(first)


def test_a_longer_export_continues_the_saved_head(signer: Signer) -> None:
    since = saved_head(signer, rows=3)
    later = verify_export(
        signed_export(signer, make_rows(5)), public_text(signer), since_head=since
    )
    assert later.ok and later.reason is None
    assert later.since_ok is True


def test_the_same_export_continues_its_own_head(signer: Signer) -> None:
    now = datetime.now(UTC)
    lines = signed_export(signer, make_rows(3), now)
    first = verify_export(lines, public_text(signer))
    again = verify_export(lines, public_text(signer), since_head=SinceHead.from_verification(first))
    assert again.ok


def test_a_rewritten_head_row_is_not_a_continuation(signer: Signer) -> None:
    since = saved_head(signer, rows=3)
    rewritten = verify_export(
        signed_export(signer, make_rows(3, rewrite=3)), public_text(signer), since_head=since
    )
    assert not rewritten.ok
    assert rewritten.reason == REASON_NOT_A_CONTINUATION == "not_a_continuation"
    assert rewritten.since_ok is False


def test_a_rewrite_below_the_head_row_is_not_a_continuation(signer: Signer) -> None:
    since = saved_head(signer, rows=3)
    # Row 2 and everything above it carry other hashes, the file is signed and consistent.
    rewritten = verify_export(
        signed_export(signer, make_rows(5, rewrite=2)), public_text(signer), since_head=since
    )
    assert rewritten.reason == REASON_NOT_A_CONTINUATION


def test_an_older_export_without_the_head_row_is_not_a_continuation(signer: Signer) -> None:
    since = saved_head(signer, rows=3)
    older = verify_export(
        signed_export(signer, make_rows(2)), public_text(signer), since_head=since
    )
    assert older.reason == REASON_NOT_A_CONTINUATION


def test_a_head_dated_before_the_saved_one_is_not_a_continuation(signer: Signer) -> None:
    since = saved_head(signer, rows=3, age=timedelta(minutes=10))
    dated_earlier = signed_export(signer, make_rows(5), datetime.now(UTC) - timedelta(hours=2))
    result = verify_export(dated_earlier, public_text(signer), since_head=since)
    assert result.reason == REASON_NOT_A_CONTINUATION


def test_a_trailer_line_naming_the_row_is_not_the_row() -> None:
    # A trailer line can carry the saved row's id and hash (an old head names it), but it is not
    # an event row: only an event row with both settles the watch.
    entry = row_hash(3)
    watch = SinceWatch(SinceHead("aud_003", entry))
    assert TRAILER_TYPES  # the exclusion below is only worth testing while there are trailers
    for trailer_type in TRAILER_TYPES:
        watch.feed(compact({"type": trailer_type, "id": "aud_003", "hash": entry}) + "\n")
        assert not watch.matched, trailer_type
    watch.feed(compact({"id": "aud_003", "hash": "other"}) + "\n")
    assert not watch.matched
    watch.feed(compact({"id": "aud_003", "hash": entry}) + "\n")
    assert watch.matched


def test_a_head_that_binds_no_content_is_never_a_continuation(signer: Signer) -> None:
    # The lines of a legacy head are unsigned: the saved row can be spliced into another history
    # (the next row's prev_hash fixed) and the file still verifies with the legacy escape on.
    since = saved_head(signer, rows=3)
    rows = make_rows(5, rewrite=2)
    rows[2]["hash"], rows[3]["prev_hash"] = since.entry_hash, since.entry_hash
    spliced = signed_export(signer, rows, bound=False)
    key = public_text(signer)
    plain = verify_export(spliced, key, require_content_bound=False)
    assert plain.ok and not plain.content_bound  # without since_head the legacy export passes
    result = verify_export(spliced, key, require_content_bound=False, since_head=since)
    assert not result.ok and result.reason == REASON_NOT_A_CONTINUATION
    assert result.since_ok is False and not result.content_bound
    honest = signed_export(signer, make_rows(5), bound=False)
    result = verify_export(honest, key, require_content_bound=False, since_head=since)
    assert result.reason == REASON_NOT_A_CONTINUATION  # even an honest legacy export


def test_the_head_wrapper_takes_every_argument_of_the_plain_function(signer: Signer) -> None:
    key = public_text(signer)
    old = signed_export(signer, make_rows(3), datetime.now(UTC) - timedelta(hours=2))[-1]
    legacy = signed_export(signer, make_rows(3), bound=False)[-1]
    assert _verify_head(old, key, expected_org_id=ANY_ORG).ok
    assert _verify_head(old, key, expected_org_id=ANY_ORG, max_age_s=60).reason == "stale_head"
    wrong = _verify_head(old, key, expected_org_id="org_2", max_age_s=60)
    assert wrong.reason == "expected_org_mismatch"
    assert _verify_head(legacy, key, expected_org_id=ORG, max_age_s=60).reason == (
        "not_content_bound"
    )
    assert _verify_head(legacy, key, expected_org_id=ORG, require_content_bound=False).ok
    with pytest.warns(UnboundOrgWarning):
        assert _verify_head(old, key).ok
    with pytest.raises(ValueError, match="expected_org_id"):
        _verify_head(old, key, expected_org_id="")


def test_other_failures_keep_their_reason(signer: Signer) -> None:
    since = saved_head(signer, rows=3)
    lines = signed_export(signer, make_rows(5))
    lines[1] = lines[1].replace('"n":2', '"n":9')  # edited row: content_mismatch comes first
    result = verify_export(lines, public_text(signer), since_head=since)
    assert result.reason == "content_mismatch"


def test_since_head_and_previous_work_together(signer: Signer) -> None:
    earlier = signed_export(signer, make_rows(3), datetime.now(UTC) - timedelta(hours=1))
    since = SinceHead.from_verification(verify_export(earlier, public_text(signer)))
    result = verify_export(
        signed_export(signer, make_rows(5)),
        public_text(signer),
        previous=earlier,
        since_head=since,
    )
    assert result.ok and result.new_rows == 2


def test_max_age_fails_an_old_head_as_stale(signer: Signer) -> None:
    old = signed_export(signer, make_rows(3), datetime.now(UTC) - timedelta(hours=2))
    stale = verify_export(old, public_text(signer), max_age_s=60)
    assert not stale.ok and stale.reason == REASON_STALE_HEAD == "stale_head"
    assert stale.signed_at is not None
    fresh = verify_export(old, public_text(signer), max_age_s=3 * 3600)
    assert fresh.ok
    assert verify_export(old, public_text(signer)).ok  # no limit: unchanged behaviour


def test_stale_head_is_a_head_level_reason_before_the_file_checks(signer: Signer) -> None:
    old = signed_export(signer, make_rows(3), datetime.now(UTC) - timedelta(hours=2))
    old[0] = old[0].replace('"n":1', '"n":7')
    result = verify_export(old, public_text(signer), max_age_s=60)
    assert result.reason == REASON_STALE_HEAD


def test_max_age_on_verify_head(signer: Signer) -> None:
    old_head = signed_export(signer, make_rows(3), datetime.now(UTC) - timedelta(hours=2))[-1]
    key = public_text(signer)
    result = verify_head(old_head, key, max_age_s=60)
    assert not result.ok and result.reason == "stale_head"
    assert verify_head(old_head, key, max_age_s=86400).ok
    assert verify_head(old_head, key).ok
    assert plain_verify_head(
        old_head, key, expected_org_id=ORG
    ).ok  # the original function is unchanged


def test_a_future_head_is_still_future_not_stale(signer: Signer) -> None:
    future = signed_export(signer, make_rows(3), datetime.now(UTC) + timedelta(hours=1))[-1]
    assert verify_head(future, public_text(signer), max_age_s=60).reason == "future_signed_at"


@pytest.mark.parametrize("bad", [0, -1, math.nan, math.inf, True, "60"])
def test_max_age_must_be_a_positive_finite_number(signer: Signer, bad: Any) -> None:
    lines = signed_export(signer, make_rows(3))
    with pytest.raises(ValueError, match="max_age_s"):
        verify_export(lines, public_text(signer), max_age_s=bad)
    with pytest.raises(ValueError, match="max_age_s"):
        verify_head(lines[-1], public_text(signer), max_age_s=bad)


def test_since_head_accepts_a_tuple_a_mapping_and_round_trips(signer: Signer) -> None:
    since = saved_head(signer, rows=3)
    as_tuple = (since.row_id, since.entry_hash, since.signed_at)
    as_mapping = since.to_dict()
    assert set(as_mapping) == {"row_id", "entry_hash", "signed_at"}
    assert SinceHead.from_dict(json.loads(json.dumps(as_mapping))) == since
    lines = signed_export(signer, make_rows(5))
    for form in (as_tuple, as_mapping, since):
        assert verify_export(lines, public_text(signer), since_head=form).ok


@pytest.mark.parametrize(
    "bad",
    [
        ("", "h", None),
        ("r", "", None),
        ("r", "h"),
        ("r", "h", "not a date"),
        ("r", "h", "2026-11-11T03:00:00"),  # no UTC offset
        (1, "h", None),
        {"row_id": "r"},
        "aud_001",
    ],
)
def test_a_malformed_since_head_is_refused(signer: Signer, bad: Any) -> None:
    with pytest.raises(ValueError, match="since_head"):
        verify_export(signed_export(signer, make_rows(3)), public_text(signer), since_head=bad)


def test_a_since_head_needs_a_verified_result() -> None:
    signer = Ed25519PrivateKey.generate()
    other = Ed25519PrivateKey.generate()
    bad = verify_export(signed_export(signer, make_rows(3)), public_text(other))
    assert not bad.ok
    with pytest.raises(ValueError, match="verification that passed"):
        SinceHead.from_verification(bad)


def test_a_since_head_without_a_date_skips_the_date_check(signer: Signer) -> None:
    since = saved_head(signer, rows=3)
    undated = ("aud_003", since.entry_hash, None)
    older_dated = signed_export(signer, make_rows(5), datetime.now(UTC) - timedelta(hours=5))
    assert verify_export(older_dated, public_text(signer), since_head=undated).ok


class _Facade(AuditVerifyMixin):
    def __init__(self, key: str | None) -> None:
        self._key = key

    def public_key(self) -> str | None:
        return self._key

    def caller_org(self) -> str:
        return ORG


class _AsyncFacade(AsyncAuditVerifyMixin):
    def __init__(self, key: str | None) -> None:
        self._key = key

    async def public_key(self) -> str | None:
        return self._key

    async def caller_org(self) -> str:
        return ORG


def test_the_sync_facade_takes_both_options(signer: Signer) -> None:
    key = public_text(signer)
    facade = _Facade(key)
    since = saved_head(signer, rows=3)
    assert facade.verify_export(signed_export(signer, make_rows(5)), "status", since_head=since).ok
    bad = facade.verify_export(
        signed_export(signer, make_rows(3, rewrite=3)), key, since_head=since
    )
    assert bad.reason == REASON_NOT_A_CONTINUATION
    old = signed_export(signer, make_rows(3), datetime.now(UTC) - timedelta(hours=2))
    assert facade.verify_head(old[-1], "status", max_age_s=60).reason == "stale_head"
    assert facade.verify_export(old, key, max_age_s=60).reason == "stale_head"


def test_the_async_facade_takes_both_options_and_async_lines(signer: Signer) -> None:
    key = public_text(signer)
    facade = _AsyncFacade(key)
    since = saved_head(signer, rows=3)

    async def stream(lines: Iterable[str]) -> AsyncIterator[str]:
        for line in lines:
            yield line

    async def run() -> tuple[Any, Any, Any]:
        good = await facade.verify_export(
            stream(signed_export(signer, make_rows(5))), key, since_head=since
        )
        bad = await facade.verify_export(
            stream(signed_export(signer, make_rows(3, rewrite=3))), key, since_head=since
        )
        old = signed_export(signer, make_rows(3), datetime.now(UTC) - timedelta(hours=2))
        stale = await facade.verify_head(old[-1], "status", max_age_s=60)
        return good, bad, stale

    good, bad, stale = asyncio.run(run())
    assert good.ok
    assert bad.reason == REASON_NOT_A_CONTINUATION
    assert stale.reason == "stale_head"

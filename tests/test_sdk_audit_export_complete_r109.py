"""SDK round 109 (B59 follow-up): ``require_unfiltered`` fails closed, and results copy and pickle.

Since round 109 the server marks a head over an export with no filter ``unfiltered: true``, signed
like ``filtered``. ``require_unfiltered=True`` accepts only that marker: a head marked filtered
fails with ``filtered_export``, and a head with neither marker (signed before round 109, when a
``from`` or ``to`` export carried no marker either) fails with ``completeness_unknown``. The
signed ``filters`` of a result are sorted ``(name, value)`` pairs, so every result goes through
``dataclasses.asdict``, ``copy.deepcopy`` and ``pickle``.
"""

import copy
import json
import pickle
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

SDK_SRC = Path(__file__).resolve().parents[1] / "sdk" / "python" / "src"
sys.path.insert(0, str(SDK_SRC))

import pytest  # noqa: E402
from sandfort_sdk import audit_export, verify_export  # noqa: E402
from sandfort_sdk.audit_head import parse_head  # noqa: E402

from test_sdk_audit_export_r63 import (  # noqa: E402
    Signer,
    async_audit,
    chain,
    compact,
    export,
    head,
    key,
    legacy_head,
    row_lines,
    signer,
    sync_audit,
)

UNFILTERED = {"unfiltered": True}
FROM = "2026-11-01T00:00:00+00:00"
TO = "2026-11-11T03:00:00+00:00"
WINDOW = {"filtered": True, "filters": {"to": TO, "from": FROM}}
__all__ = ["key", "signer"]  # fixtures re-used from the round 63 module


def complete_export(private: Signer) -> list[str]:
    """Three chained rows under a head marked unfiltered, as a round 109 server signs it."""
    return export(chain(3), private, pre=UNFILTERED)


def unmarked_export(private: Signer) -> list[str]:
    """Three chained rows under a bound head with no marker, as a server before round 109 signs
    any export without ``request_id`` or ``outcome`` (also one cut by ``from`` or ``to``)."""
    return export(chain(3), private)


def test_reason_constant_is_completeness_unknown() -> None:
    assert audit_export.REASON_COMPLETENESS_UNKNOWN == "completeness_unknown"


def test_a_head_marked_unfiltered_is_reported(signer: Signer, key: str) -> None:
    result = verify_export(complete_export(signer), key)

    assert result.ok and result.unfiltered is True
    assert result.filtered is False and result.filters is None


def test_require_unfiltered_accepts_a_head_marked_unfiltered(signer: Signer, key: str) -> None:
    result = verify_export(complete_export(signer), key, require_unfiltered=True)

    assert result.ok and result.reason is None and result.unfiltered


def test_an_unmarked_head_still_verifies_without_the_option(signer: Signer, key: str) -> None:
    result = verify_export(unmarked_export(signer), key)

    assert result.ok and result.unfiltered is False and result.filtered is False


def test_require_unfiltered_fails_a_head_with_neither_marker(signer: Signer, key: str) -> None:
    result = verify_export(unmarked_export(signer), key, require_unfiltered=True)

    assert result.ok is False and result.reason == "completeness_unknown"
    assert result.unfiltered is False and result.filtered is False


def test_require_unfiltered_fails_a_legacy_head(signer: Signer, key: str) -> None:
    rows = chain(3)
    lines = [*row_lines(rows), compact(legacy_head(signer, 3)) + "\n"]

    result = verify_export(
        lines, key, expected_org_id="org_1", require_unfiltered=True, require_content_bound=False
    )

    assert result.reason == "completeness_unknown" and not result.content_bound


def test_completeness_unknown_comes_after_the_content_checks(signer: Signer, key: str) -> None:
    rows = chain(3)
    cut = [*row_lines(rows[:2]), compact(head(signer, rows)) + "\n"]

    result = verify_export(cut, key, require_unfiltered=True)

    assert result.reason == "count_mismatch"


def test_stripping_the_unfiltered_marker_breaks_the_signature(signer: Signer, key: str) -> None:
    rows = chain(3)
    signed = head(signer, rows, pre=UNFILTERED)
    del signed["unfiltered"]

    result = verify_export([*row_lines(rows), compact(signed) + "\n"], key)

    assert result.ok is False and result.reason == "signature"


@pytest.mark.parametrize(
    "change",
    [
        {"unfiltered": False},
        {"unfiltered": 1},
        {"unfiltered": "true"},
        {"unfiltered": True, "filtered": True, "filters": {"to": TO}},
    ],
)
def test_a_malformed_unfiltered_marker_is_not_a_usable_head(
    change: dict[str, Any], signer: Signer
) -> None:
    record = head(signer, chain(3)) | change

    with pytest.raises(ValueError, match="unfiltered marker"):
        parse_head(compact(record))


def test_an_unfiltered_marker_without_the_binding_is_not_a_usable_head(signer: Signer) -> None:
    with pytest.raises(ValueError, match="unfiltered marker"):
        parse_head(compact(legacy_head(signer, 3, unfiltered=True)))


def test_the_signed_filters_are_sorted_name_value_pairs(signer: Signer, key: str) -> None:
    result = verify_export(export(chain(3), signer, pre=WINDOW), key)

    assert result.filters == (("from", FROM), ("to", TO))
    assert dict(result.filters) == {"from": FROM, "to": TO}


@pytest.mark.parametrize("pre", [WINDOW, UNFILTERED, None])
def test_a_result_survives_asdict_deepcopy_and_pickle(
    pre: dict[str, Any] | None, signer: Signer, key: str
) -> None:
    result = verify_export(export(chain(3), signer, pre=pre), key)

    as_dict = asdict(result)
    json.dumps(as_dict, default=str)
    assert as_dict["filters"] == result.filters
    assert copy.deepcopy(result) == result
    assert pickle.loads(pickle.dumps(result)) == result
    assert hash(result) == hash(copy.deepcopy(result))


def test_the_sync_facade_fails_an_unmarked_head(signer: Signer, key: str) -> None:
    audit = sync_audit()

    strict = audit.verify_export(
        unmarked_export(signer), key, expected_org_id="org_1", require_unfiltered=True
    )
    complete = audit.verify_export(
        complete_export(signer), key, expected_org_id="org_1", require_unfiltered=True
    )

    assert strict.reason == "completeness_unknown"
    assert complete.ok and complete.unfiltered


async def test_the_async_facade_fails_an_unmarked_head(signer: Signer, key: str) -> None:
    strict = await async_audit().verify_export(
        unmarked_export(signer), key, expected_org_id="org_1", require_unfiltered=True
    )
    complete = await async_audit().verify_export(
        complete_export(signer), key, expected_org_id="org_1", require_unfiltered=True
    )

    assert strict.reason == "completeness_unknown"
    assert complete.ok and complete.unfiltered

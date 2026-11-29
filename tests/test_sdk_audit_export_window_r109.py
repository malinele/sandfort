"""SDK round 109 (B59): a window export reports its filters, and a caller can require the whole log.

Since round 109 the server marks the head ``filtered`` for any of ``from``, ``to``, ``request_id``
or ``outcome``. ``verify_export`` returns the signed ``filters`` with the result, and with
``require_unfiltered=True`` a filtered export fails with reason ``filtered_export``, after every
other check has passed. The facades pass the option through. The filters come back as sorted
``(name, value)`` pairs.
"""

import sys
from pathlib import Path
from typing import Any

SDK_SRC = Path(__file__).resolve().parents[1] / "sdk" / "python" / "src"
sys.path.insert(0, str(SDK_SRC))

import pytest  # noqa: E402
from sandfort_sdk import verify_export  # noqa: E402
from sandfort_sdk.audit_export import REASON_FILTERED_EXPORT, ExportVerification  # noqa: E402

from test_sdk_audit_export_r63 import (  # noqa: E402
    Signer,
    async_audit,
    chain,
    compact,
    export,
    head,
    key,
    public_text,
    row_lines,
    signer,
    sync_audit,
)

CUT = "2026-11-11T03:00:00+00:00"
WINDOW = {"to": CUT}
SIGNED = (("to", CUT),)
MARKED = {"filtered": True, "filters": WINDOW}
__all__ = ["key", "signer"]  # fixtures re-used from the round 63 module


def window_export(private: Signer) -> list[str]:
    """Three chained rows under a head marked filtered by a ``to`` bound, as the server signs it."""
    return export(chain(3), private, pre=MARKED)


def test_reason_constant_is_filtered_export() -> None:
    assert REASON_FILTERED_EXPORT == "filtered_export"


def test_a_to_cut_export_verifies_and_reports_its_filters(signer: Signer, key: str) -> None:
    result = verify_export(window_export(signer), key)

    assert result.ok and result.reason is None
    assert result.filtered is True and result.filters == SIGNED
    assert result.first_break is None


def test_an_unfiltered_export_has_no_filters(signer: Signer, key: str) -> None:
    result = verify_export(export(chain(3), signer), key)

    assert result.ok and result.filtered is False and result.filters is None


def test_require_unfiltered_refuses_a_window_export(signer: Signer, key: str) -> None:
    result = verify_export(window_export(signer), key, require_unfiltered=True)

    assert result.ok is False and result.reason == "filtered_export"
    assert result.filtered is True and result.filters == SIGNED


def test_require_unfiltered_accepts_an_unfiltered_export(signer: Signer, key: str) -> None:
    lines = export(chain(3), signer, pre={"unfiltered": True})

    result = verify_export(lines, key, require_unfiltered=True)

    assert result.ok and result.reason is None


def test_require_unfiltered_comes_after_the_signature_check(signer: Signer) -> None:
    other = Signer.generate()

    result = verify_export(window_export(signer), public_text(other), require_unfiltered=True)

    assert result.reason == "key_mismatch"


def test_require_unfiltered_comes_after_the_expected_org_check(signer: Signer, key: str) -> None:
    result = verify_export(
        window_export(signer), key, require_unfiltered=True, expected_org_id="org_other"
    )

    assert result.reason == "expected_org_mismatch"


def test_require_unfiltered_comes_after_the_content_checks(signer: Signer, key: str) -> None:
    rows = chain(3)
    signed = head(signer, rows, pre=MARKED)
    cut = [*row_lines(rows[:2]), compact(signed) + "\n"]

    result = verify_export(cut, key, require_unfiltered=True)

    assert result.reason == "count_mismatch"


def test_positional_construction_of_the_result_still_works() -> None:
    result = ExportVerification(True, "aud_1", "ab", "key", None)

    assert result.filters is None and result.filtered is False


def test_the_filters_of_the_result_cannot_be_changed(signer: Signer, key: str) -> None:
    result = verify_export(window_export(signer), key)
    assert result.filters is not None

    with pytest.raises(TypeError):
        result.filters["to"] = "2030-01-01T00:00:00+00:00"  # type: ignore[index]


def test_the_sync_facade_passes_require_unfiltered(signer: Signer, key: str) -> None:
    audit = sync_audit()

    plain = audit.verify_export(window_export(signer), key, expected_org_id="org_1")
    strict = audit.verify_export(
        window_export(signer), key, expected_org_id="org_1", require_unfiltered=True
    )

    assert plain.ok and plain.filters == SIGNED
    assert strict.reason == "filtered_export"


async def test_the_async_facade_passes_require_unfiltered(signer: Signer, key: str) -> None:
    async def lines_() -> Any:
        for line in window_export(signer):
            yield line

    strict = await async_audit().verify_export(
        lines_(), key, expected_org_id="org_1", require_unfiltered=True
    )
    plain = await async_audit().verify_export(window_export(signer), key, expected_org_id="org_1")

    assert strict.reason == "filtered_export" and strict.filters == SIGNED
    assert plain.ok

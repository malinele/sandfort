"""Review fixes for the egress report wire: UTF-8 only, the seq limit, class and sum bounds.

Split from ``test_egress_report_wire_b5.py`` to keep both files under 400 lines.
"""

import json
from typing import Any

import pytest

from sandfort.egress.report_wire import (
    MAX_CLASSES,
    MAX_COUNT,
    MAX_SEQ,
    Report,
    ReportEntry,
    ReportWireError,
    encode_report,
    parse_report,
)


def _raw(**overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "v": 1,
        "nonce": "nonce_1",
        "instance": "inst_1",
        "seq": 42,
        "final": False,
        "span_s": 60,
        "age_s": 3,
        "unattributed_lost": 0,
        "lost_age_s": 0,
        "sandboxes": [],
    }
    return {**body, **overrides}


def _raw_entry(**overrides: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {"sandbox_id": "sbx_1", "allowed": 1, "dropped": 0, "denied": {}}
    return {**entry, "lost": 0, **overrides}


def _bytes(raw: object) -> bytes:
    return json.dumps(raw, separators=(",", ":")).encode()


def _report(entries: tuple[ReportEntry, ...] = (), **kw: Any) -> Report:
    fields: dict[str, Any] = {
        "nonce": "nonce_1",
        "instance": "inst_1",
        "seq": 42,
        "final": False,
        "span_s": 60,
        "age_s": 3,
        "unattributed_lost": 0,
        "lost_age_s": 0,
    }
    return Report(**{**fields, **kw}, sandboxes=entries)


def test_limits_added_by_the_review() -> None:
    assert (MAX_SEQ, MAX_CLASSES) == (2**62, 64)


@pytest.mark.parametrize("seq", [1, MAX_COUNT + 1, 2**62])
def test_seq_has_its_own_wider_limit(seq: int) -> None:
    assert parse_report(_bytes(_raw(seq=seq))).seq == seq
    assert parse_report(encode_report(_report(seq=seq))).seq == seq


@pytest.mark.parametrize("seq", [2**62 + 1, -1, 0])
def test_seq_outside_its_limit_is_refused(seq: int) -> None:
    with pytest.raises(ReportWireError):
        parse_report(_bytes(_raw(seq=seq)))


_VALID = _bytes(_raw()).decode()


@pytest.mark.parametrize(
    "body",
    [
        _VALID.encode("utf-16-le"),
        _VALID.encode("utf-16"),
        _VALID.encode("utf-32"),
        b"\xef\xbb\xbf" + _VALID.encode(),
    ],
    ids=["utf-16-le", "utf-16-bom", "utf-32-bom", "utf-8-bom"],
)
def test_only_plain_utf8_is_accepted(body: bytes) -> None:
    with pytest.raises(ReportWireError):
        parse_report(body)
    assert parse_report(_VALID.encode()).seq == 42


def _class_names(n: int) -> list[str]:
    letters = "abcdefghijklmnopqrstuvwxyz"
    return [a + b + c for a in letters for b in letters for c in letters][:n]


def test_64_classes_are_accepted_and_65_refused() -> None:
    def raw(n: int) -> bytes:
        denied = {name: 1 for name in _class_names(n)}
        return _bytes(_raw(sandboxes=[_raw_entry(denied=denied)]))

    assert len(parse_report(raw(MAX_CLASSES)).sandboxes[0].denied) == MAX_CLASSES
    with pytest.raises(ReportWireError):
        parse_report(raw(MAX_CLASSES + 1))


def test_the_denied_total_of_one_entry_is_bounded_by_max_count() -> None:
    def raw(a: int, b: int) -> bytes:
        return _bytes(_raw(sandboxes=[_raw_entry(denied={"allowlist": a, "other": b})]))

    assert parse_report(raw(MAX_COUNT - 1, 1)).sandboxes[0].denied["other"] == 1
    with pytest.raises(ReportWireError):
        parse_report(raw(MAX_COUNT, 1))
    entry = ReportEntry("sbx_1", 1, 0, {"a": MAX_COUNT, "b": 1})
    with pytest.raises(ReportWireError):
        encode_report(_report((entry,)))

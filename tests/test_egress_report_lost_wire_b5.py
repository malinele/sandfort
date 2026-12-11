"""B5 phase 2b body keys (design note 4.1, decision 11): ``v``, ``unattributed_lost``,
``lost_age_s`` and the per-entry ``lost``.

The top-level ``dropped`` of phase 2a is renamed ``unattributed_lost``. Per-entry ``dropped`` keeps
its phase 1 meaning. ``v`` is 1 and anything else is refused like any other shape. An entry may
carry only ``lost`` (every decision count 0). Hermetic, no I/O.
"""

import json
from typing import Any

import pytest

from sandfort.egress.report_wire import (
    MAX_COUNT,
    REPORT_VERSION,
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
    entry: dict[str, Any] = {
        "sandbox_id": "sbx_1",
        "allowed": 1,
        "dropped": 0,
        "denied": {},
        "lost": 0,
    }
    return {**entry, **overrides}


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


def test_the_version_is_one_and_is_parsed() -> None:
    assert REPORT_VERSION == 1
    assert parse_report(_bytes(_raw())).v == 1


@pytest.mark.parametrize("v", [0, 2, -1, True, 1.0, "1", None, 10**9])
def test_any_other_version_is_refused(v: object) -> None:
    with pytest.raises(ReportWireError):
        parse_report(_bytes(_raw(v=v)))


def test_a_body_without_v_is_refused() -> None:
    raw = _raw()
    del raw["v"]
    with pytest.raises(ReportWireError):
        parse_report(_bytes(raw))


def test_the_encoder_refuses_a_version_other_than_one() -> None:
    with pytest.raises(ReportWireError):
        encode_report(_report(v=2))


def test_the_old_top_level_dropped_key_is_refused() -> None:
    renamed = _raw()
    renamed["dropped"] = renamed.pop("unattributed_lost")
    both = _raw(dropped=0)
    for raw in (renamed, both):
        with pytest.raises(ReportWireError):
            parse_report(_bytes(raw))


@pytest.mark.parametrize("key", ["unattributed_lost", "lost_age_s"])
def test_the_new_top_level_keys_are_required(key: str) -> None:
    raw = _raw()
    del raw[key]
    with pytest.raises(ReportWireError):
        parse_report(_bytes(raw))


def test_an_entry_without_lost_is_refused() -> None:
    entry = _raw_entry()
    del entry["lost"]
    with pytest.raises(ReportWireError):
        parse_report(_bytes(_raw(sandboxes=[entry])))


@pytest.mark.parametrize("count", [-1, MAX_COUNT + 1, True, False, 1.0, "1", None])
def test_a_bad_lost_count_is_refused_everywhere(count: object) -> None:
    for raw in (
        _raw(sandboxes=[_raw_entry(lost=count)]),
        _raw(unattributed_lost=count),
        _raw(lost_age_s=count),
    ):
        with pytest.raises(ReportWireError):
            parse_report(_bytes(raw))


@pytest.mark.parametrize("count", [0, 1, MAX_COUNT])
def test_lost_counts_at_the_boundaries_are_accepted(count: int) -> None:
    raw = _raw(unattributed_lost=count, lost_age_s=count, sandboxes=[_raw_entry(lost=count)])
    report = parse_report(_bytes(raw))

    assert (report.unattributed_lost, report.lost_age_s) == (count, count)
    assert report.sandboxes[0].lost == count


def test_an_entry_with_only_lost_is_accepted() -> None:
    entry = _raw_entry(allowed=0, dropped=0, denied={}, lost=7)

    parsed = parse_report(_bytes(_raw(sandboxes=[entry]))).sandboxes[0]

    assert parsed == ReportEntry("sbx_1", allowed=0, dropped=0, denied={}, lost=7)


def test_per_entry_dropped_keeps_its_meaning_next_to_lost() -> None:
    entry = _raw_entry(allowed=0, dropped=3, lost=2)

    parsed = parse_report(_bytes(_raw(sandboxes=[entry]))).sandboxes[0]

    assert (parsed.dropped, parsed.lost) == (3, 2)


def test_the_encoder_writes_the_documented_key_order() -> None:
    entry = ReportEntry("sbx_1", 5, 1, {"allowlist": 2}, lost=4)
    report = _report((entry,), unattributed_lost=6, lost_age_s=90)

    assert encode_report(report) == (
        b'{"v":1,"nonce":"nonce_1","instance":"inst_1","seq":42,"final":false,"span_s":60,'
        b'"age_s":3,"unattributed_lost":6,"lost_age_s":90,"sandboxes":[{"sandbox_id":"sbx_1",'
        b'"allowed":5,"dropped":1,"denied":{"allowlist":2},"lost":4}]}'
    )


def test_encode_parse_round_trip_with_losses() -> None:
    entries = (ReportEntry("sbx_1", 0, 0, {}, lost=9), ReportEntry("sbx_2", 3, 0, {}))
    report = _report(entries, unattributed_lost=2, lost_age_s=400, final=True)

    assert parse_report(encode_report(report)) == report


def test_the_encoder_refuses_a_lost_count_outside_the_limit() -> None:
    for report in (
        _report((ReportEntry("sbx_1", 0, 0, {}, lost=-1),)),
        _report((ReportEntry("sbx_1", 0, 0, {}, lost=MAX_COUNT + 1),)),
        _report(unattributed_lost=MAX_COUNT + 1),
        _report(lost_age_s=-1),
    ):
        with pytest.raises(ReportWireError):
            encode_report(report)


def test_seq_starts_at_1_on_the_wire() -> None:
    assert parse_report(_bytes(_raw(seq=1))).seq == 1
    with pytest.raises(ReportWireError):
        parse_report(_bytes(_raw(seq=0)))
    with pytest.raises(ReportWireError):
        encode_report(_report(seq=0))


def test_unknown_entry_keys_are_still_refused() -> None:
    with pytest.raises(ReportWireError):
        parse_report(_bytes(_raw(sandboxes=[_raw_entry(unattributed_lost=1)])))

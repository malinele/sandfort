"""B5 phase 2b answers, content digest and envelope read (design note 4.1, decisions 12 and 13).

The ack is ``{"seq": n, "applied": bool, "conflict": bool}`` and the reject ``{"rejected": true}``,
both strict compact JSON with the documented keys only, so the client can decide by the body
alone. ``report_content_digest`` ignores exactly ``nonce``, ``age_s`` and ``lost_age_s``.
``read_envelope`` reads ``v`` and ``instance`` from a verified body the strict parse refused and
never raises. Hermetic, no I/O.
"""

import dataclasses
import hashlib
import json
from typing import Any

import pytest

from sandfort.egress.report_ack import (
    ReportAck,
    encode_report_ack,
    encode_report_reject,
    parse_report_ack,
    parse_report_reject,
    read_envelope,
    report_content_digest,
)
from sandfort.egress.report_wire import MAX_SEQ, Report, ReportEntry, ReportWireError


def _bytes(raw: object) -> bytes:
    return json.dumps(raw, separators=(",", ":")).encode()


# -- ack and reject ------------------------------------------------------------------------------


def test_the_ack_is_compact_json_in_the_documented_order() -> None:
    assert encode_report_ack(7, True, False) == b'{"seq":7,"applied":true,"conflict":false}'
    assert encode_report_ack(1, False, True) == b'{"seq":1,"applied":false,"conflict":true}'


@pytest.mark.parametrize(
    ("seq", "applied", "conflict"), [(1, True, False), (MAX_SEQ, False, False), (3, False, True)]
)
def test_the_ack_round_trips(seq: int, applied: bool, conflict: bool) -> None:
    assert parse_report_ack(encode_report_ack(seq, applied, conflict)) == ReportAck(
        seq, applied, conflict
    )


@pytest.mark.parametrize("seq", [0, True, 1.0, -1, MAX_SEQ + 1, "1", None])
def test_the_ack_encoder_refuses_a_bad_seq(seq: Any) -> None:
    with pytest.raises(ReportWireError):
        encode_report_ack(seq, True, False)


def test_seq_on_the_wire_starts_at_1() -> None:
    assert parse_report_ack(encode_report_ack(1, True, False)).seq == 1
    with pytest.raises(ReportWireError):
        parse_report_ack(b'{"seq":0,"applied":true,"conflict":false}')
    with pytest.raises(ReportWireError):
        parse_report_ack(b'{"seq":0,"applied":false,"conflict":true}')


def test_an_ack_with_applied_and_conflict_both_true_is_never_made_or_accepted() -> None:
    with pytest.raises(ReportWireError):
        encode_report_ack(5, True, True)
    with pytest.raises(ReportWireError):
        parse_report_ack(b'{"seq":5,"applied":true,"conflict":true}')


def test_the_ack_encoder_refuses_non_bool_flags() -> None:
    for applied, conflict in ((1, False), (True, 0), (None, False)):
        with pytest.raises(ReportWireError):
            encode_report_ack(1, applied, conflict)  # type: ignore[arg-type]


_GOOD_ACK: dict[str, Any] = {"seq": 4, "applied": True, "conflict": False}
_BAD_ACKS: list[bytes] = [
    _bytes({**_GOOD_ACK, "seq": True}),
    _bytes({**_GOOD_ACK, "seq": 4.0}),
    _bytes({**_GOOD_ACK, "seq": -1}),
    _bytes({**_GOOD_ACK, "seq": 0}),
    _bytes({**_GOOD_ACK, "applied": True, "conflict": True}),
    _bytes({**_GOOD_ACK, "seq": MAX_SEQ + 1}),
    _bytes({**_GOOD_ACK, "seq": "4"}),
    _bytes({"seq": 4, "applied": True}),
    _bytes({"seq": 4, "conflict": False}),
    _bytes({**_GOOD_ACK, "extra": 1}),
    _bytes({**_GOOD_ACK, "rejected": True}),
    _bytes({**_GOOD_ACK, "applied": 1}),
    _bytes({**_GOOD_ACK, "conflict": "false"}),
    _bytes([4, True, False]),
    _bytes({"rejected": True}),
    b'{"seq":4,"applied":true,"conflict":false,"seq":5}',
    b'{"applied":true,"seq":4,"conflict":false}',
    b'{"seq": 4, "applied": true, "conflict": false}',
    b'{"seq":4e0,"applied":true,"conflict":false}',
    b'{"seq":4,"applied":true,"conflict":false} ',
    b"",
    b"not json",
    b"\xff",
    b"[" * 100_000,
]


@pytest.mark.parametrize("body", _BAD_ACKS)
def test_a_malformed_ack_is_refused(body: bytes) -> None:
    with pytest.raises(ReportWireError):
        parse_report_ack(body)


def test_the_reject_is_exactly_rejected_true() -> None:
    assert encode_report_reject() == b'{"rejected":true}'
    parse_report_reject(b'{"rejected":true}')


_BAD_REJECTS: list[bytes] = [
    b'{"rejected":false}',
    b'{"rejected":1}',
    b'{"rejected":true,"seq":1}',
    b'{"rejected": true}',
    b'{"rejected":true,"rejected":true}',
    b"{}",
    b"true",
    b"",
    encode_report_ack(1, False, False),
    encode_report_ack(1, False, True),
]


@pytest.mark.parametrize("body", _BAD_REJECTS)
def test_anything_but_the_reject_body_is_refused_as_a_reject(body: bytes) -> None:
    with pytest.raises(ReportWireError):
        parse_report_reject(body)


def test_an_ack_is_never_a_reject_and_a_reject_never_an_ack() -> None:
    with pytest.raises(ReportWireError):
        parse_report_reject(encode_report_ack(2, True, False))
    with pytest.raises(ReportWireError):
        parse_report_ack(encode_report_reject())


# -- content digest ------------------------------------------------------------------------------


def _report(**kw: Any) -> Report:
    fields: dict[str, Any] = {
        "nonce": "nonce_1",
        "instance": "inst_1",
        "seq": 42,
        "final": False,
        "span_s": 60,
        "age_s": 3,
        "unattributed_lost": 1,
        "lost_age_s": 70,
        "sandboxes": (ReportEntry("sbx_1", 5, 1, {"allowlist": 2}, lost=3),),
    }
    return Report(**{**fields, **kw})


def test_the_content_digest_is_sha256_of_the_body_without_the_three_resend_keys() -> None:
    canonical = (
        b'{"v":1,"instance":"inst_1","seq":42,"final":false,"span_s":60,"unattributed_lost":1,'
        b'"sandboxes":[{"sandbox_id":"sbx_1","allowed":5,"dropped":1,"denied":{"allowlist":2},'
        b'"lost":3}]}'
    )

    assert report_content_digest(_report()) == hashlib.sha256(canonical).hexdigest()


@pytest.mark.parametrize("change", [{"nonce": "other"}, {"age_s": 999}, {"lost_age_s": 5}])
def test_the_content_digest_ignores_nonce_age_and_lost_age(change: dict[str, Any]) -> None:
    assert report_content_digest(_report(**change)) == report_content_digest(_report())


_ENTRY = ReportEntry("sbx_1", 5, 1, {"allowlist": 2}, lost=3)
_CHANGES: list[dict[str, Any]] = [
    {"v": 2},
    {"instance": "inst_2"},
    {"seq": 43},
    {"final": True},
    {"span_s": 61},
    {"unattributed_lost": 2},
    {"sandboxes": ()},
    {"sandboxes": (dataclasses.replace(_ENTRY, sandbox_id="sbx_2"),)},
    {"sandboxes": (dataclasses.replace(_ENTRY, allowed=6),)},
    {"sandboxes": (dataclasses.replace(_ENTRY, dropped=2),)},
    {"sandboxes": (dataclasses.replace(_ENTRY, denied={"allowlist": 3}),)},
    {"sandboxes": (dataclasses.replace(_ENTRY, denied={"cap_sandbox": 2}),)},
    {"sandboxes": (dataclasses.replace(_ENTRY, lost=4),)},
]


@pytest.mark.parametrize("change", _CHANGES)
def test_the_content_digest_changes_with_every_other_key(change: dict[str, Any]) -> None:
    assert report_content_digest(_report(**change)) != report_content_digest(_report())


def test_the_content_digest_is_lower_case_hex() -> None:
    digest = report_content_digest(_report())

    assert len(digest) == 64 and digest == digest.lower()
    int(digest, 16)


# -- read_envelope -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ({"v": 1, "instance": "inst_1"}, (1, "inst_1")),
        ({"v": 0, "instance": "i"}, (0, "i")),
        ({"v": 999, "instance": "i" * 64}, (999, "i" * 64)),
        ({"v": 2, "instance": "inst_1", "seq": "junk", "sandboxes": 5}, (2, "inst_1")),
        ({"instance": "inst_1"}, (None, "inst_1")),
        ({"v": 1}, (1, None)),
        ({}, (None, None)),
    ],
)
def test_read_envelope_reads_v_and_instance(raw: object, expected: object) -> None:
    assert read_envelope(_bytes(raw)) == expected


@pytest.mark.parametrize("v", ["1", 1.0, 1.5, True, False, -1, 1000, 10**30, None, [1], {"a": 1}])
def test_read_envelope_returns_v_only_as_a_small_integer(v: object) -> None:
    assert read_envelope(_bytes({"v": v, "instance": "inst_1"})) == (None, "inst_1")


@pytest.mark.parametrize("instance", ["i" * 65, "i" * 300, "", "a b", "bad/id", 5, None, True, []])
def test_read_envelope_returns_instance_only_when_it_matches_the_id_pattern(
    instance: object,
) -> None:
    assert read_envelope(_bytes({"v": 1, "instance": instance})) == (1, None)


_HOSTILE: list[bytes] = [
    b"",
    b"not json",
    b"\xff\xfe\xfd",
    b"[1,2]",
    b'"text"',
    b"null",
    b"7",
    b"[" * 100_000,
    b'{"a":' * 100_000,
    b'{"v":' + b"9" * 5000 + b',"instance":"inst_1"}',
    b'{"v":1,"instance":"' + b"i" * 300 + b'"}',
    b'{"v":NaN,"instance":"inst_1"}',
    b'{"v":1e400,"instance":"inst_1"}',
]


@pytest.mark.parametrize("raw", _HOSTILE)
def test_read_envelope_never_raises(raw: bytes) -> None:
    result = read_envelope(raw)

    assert result is None or (result[0] is None or type(result[0]) is int)


@pytest.mark.parametrize("raw", [b"[" * 100_000, b"[1,2]", b"not json", b'"text"', b""])
def test_read_envelope_gives_none_for_anything_but_an_object(raw: bytes) -> None:
    assert read_envelope(raw) is None


def test_read_envelope_survives_a_5000_digit_integer() -> None:
    assert read_envelope(b'{"v":' + b"9" * 5000 + b',"instance":"inst_1"}') is None


def test_read_envelope_survives_100000_levels_of_nesting() -> None:
    assert read_envelope(b'{"v":1,"instance":"inst_1","x":' + b"[" * 100_000) is None

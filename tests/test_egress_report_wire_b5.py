"""Wire format of the internal egress report route (docs/egress-v2-design.md section 16.3).

Expected keys and MACs are recomputed here with ``hmac``/``hashlib`` from the documented labels
and message layouts, never taken from the code under test. Hermetic, no I/O.
"""

import ast
import base64
import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

import pytest

from sandfort.egress import policy_wire, report_wire
from sandfort.egress.report_wire import (
    MAX_BODY_BYTES,
    MAX_COUNT,
    MAX_ENTRIES,
    REPORT_PATH,
    Report,
    ReportEntry,
    ReportWireError,
    encode_report,
    parse_report,
    report_request_key,
    report_response_key,
    sign_report_request,
    sign_report_response,
    verify_report_request,
    verify_report_response,
)

SECRET = "test-egress-secret-report-wire"
NOW = 1_795_000_000
REQUEST_LABEL = "sandfort/egress/report/request/v1"
RESPONSE_LABEL = "sandfort/egress/report/response/v1"
BODY = b'{"nonce":"n1","instance":"i1","seq":1}'
OTHER_BODY = b'{"nonce":"n2","instance":"i1","seq":1}'
ANSWER = b'{"ok":true}'


def _derive(label: str, secret: str = SECRET) -> bytes:
    return hmac.new(secret.encode(), label.encode(), hashlib.sha256).digest()


def _sha(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def _header(key: bytes, message: str, stamp: int, digest: str = "") -> str:
    mac = hmac.new(key, message.encode("ascii"), hashlib.sha256).digest()
    d = f"d={digest}," if digest else ""
    return f"t={stamp},{d}s={base64.urlsafe_b64encode(mac).rstrip(b'=').decode('ascii')}"


def _entry(sandbox_id: str = "sbx_1", allowed: int = 1, dropped: int = 0, **kw: Any) -> ReportEntry:
    return ReportEntry(sandbox_id, allowed, dropped, kw.get("denied", {}))


def _report(sandboxes: tuple[ReportEntry, ...] = (), **kw: Any) -> Report:
    fields: dict[str, Any] = {
        "nonce": "nonce_1",
        "instance": "inst_1",
        "seq": 42,
        "final": False,
        "span_s": 60,
        "age_s": 3,
        "unattributed_lost": 0, "lost_age_s": 0,
    }
    return Report(**{**fields, **kw}, sandboxes=sandboxes)


def _raw(**overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "v": 1, "nonce": "nonce_1",
        "instance": "inst_1",
        "seq": 42,
        "final": False,
        "span_s": 60,
        "age_s": 3,
        "unattributed_lost": 0, "lost_age_s": 0,
        "sandboxes": [],
    }
    return {**body, **overrides}


def _raw_entry(**overrides: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {"sandbox_id": "sbx_1", "allowed": 1, "dropped": 0, "denied": {}}
    return {**entry, "lost": 0, **overrides}


def _bytes(raw: object) -> bytes:
    return json.dumps(raw, separators=(",", ":")).encode()


# -- keys ---------------------------------------------------------------------------------------


def test_report_keys_follow_the_documented_labels_and_differ_from_policy_keys() -> None:
    assert report_request_key(SECRET) == _derive(REQUEST_LABEL)
    assert report_response_key(SECRET) == _derive(RESPONSE_LABEL)
    keys = {
        report_request_key(SECRET),
        report_response_key(SECRET),
        policy_wire.request_key(SECRET),
        policy_wire.response_key(SECRET),
        policy_wire.token_v2_key(SECRET),
    }
    assert len(keys) == 5
    assert report_request_key(SECRET) != report_request_key(SECRET + "x")
    assert report_response_key(SECRET) != report_response_key(SECRET + "x")


# -- request MAC --------------------------------------------------------------------------------


def test_request_signature_matches_the_documented_message_and_verifies() -> None:
    key = report_request_key(SECRET)
    message = f"POST\n/internal/egress/v1/reports\n{NOW}\n{_sha(BODY)}"
    header = sign_report_request(key, BODY, NOW)
    assert REPORT_PATH == "/internal/egress/v1/reports"
    assert header == _header(_derive(REQUEST_LABEL), message, NOW, _sha(BODY))
    assert verify_report_request(key, header, BODY, NOW)
    assert not verify_report_request(key, header, OTHER_BODY, NOW)
    assert not verify_report_request(report_request_key(SECRET + "x"), header, BODY, NOW)


def test_policy_mac_fails_as_report_mac() -> None:
    key = policy_wire.request_key(SECRET)
    for path in (REPORT_PATH, policy_wire.POLICY_PATH, policy_wire.POLICY_PATH_V2):
        header = policy_wire.sign_request(key, BODY, NOW, path)
        assert not verify_report_request(report_request_key(SECRET), header, BODY, NOW)


def test_report_mac_fails_as_policy_mac_and_is_bound_to_the_report_path() -> None:
    header = sign_report_request(report_request_key(SECRET), BODY, NOW)
    for path in (policy_wire.POLICY_PATH, policy_wire.POLICY_PATH_V2, REPORT_PATH):
        policy_key = policy_wire.request_key(SECRET)
        assert not policy_wire.verify_request(policy_key, header, BODY, NOW, path)
    message = f"POST\n{policy_wire.POLICY_PATH_V2}\n{NOW}\n{_sha(BODY)}"
    other = _header(_derive(REQUEST_LABEL), message, NOW, _sha(BODY))
    assert not verify_report_request(report_request_key(SECRET), other, BODY, NOW)


@pytest.mark.parametrize(
    ("age", "ok"), [(0, True), (30, True), (-30, True), (31, False), (-31, False), (3600, False)]
)
def test_request_header_freshness_follows_the_30_second_window(age: int, ok: bool) -> None:
    key = report_request_key(SECRET)
    header = sign_report_request(key, BODY, NOW - age)
    assert verify_report_request(key, header, BODY, NOW) is ok
    assert report_wire.report_header_is_fresh(header, NOW) is ok


def test_the_window_and_header_names_are_the_policy_ones() -> None:
    assert report_wire.MAC_WINDOW_S == policy_wire.MAC_WINDOW_S == 30
    assert report_wire.AUTH_HEADER == policy_wire.AUTH_HEADER == "X-Sandfort-Egress-Auth"
    assert report_wire.SIGNATURE_HEADER == "X-Sandfort-Egress-Signature"


@pytest.mark.parametrize(
    "header",
    [None, "", "garbage", "t=abc,s=AAAA", f"t={NOW}", f"t={NOW},s=", f"t={NOW},s=!!!!"]
    + [f"s=AAAA,t={NOW}"],
)
def test_malformed_headers_are_refused(header: str | None) -> None:
    assert not verify_report_request(report_request_key(SECRET), header, BODY, NOW)
    assert not verify_report_response(report_response_key(SECRET), header, BODY, ANSWER, NOW)
    assert not report_wire.report_header_is_fresh(header, NOW)


# -- response MAC -------------------------------------------------------------------------------


def test_response_signature_matches_the_documented_message_and_binds_both_bodies() -> None:
    key = report_response_key(SECRET)
    header = sign_report_response(key, BODY, ANSWER, NOW)
    message = f"{NOW}\n{_sha(BODY)}\n{_sha(ANSWER)}"
    assert header == _header(_derive(RESPONSE_LABEL), message, NOW)
    assert verify_report_response(key, header, BODY, ANSWER, NOW)
    assert not verify_report_response(key, header, BODY, b'{"ok":false}', NOW)
    assert not verify_report_response(key, header, OTHER_BODY, ANSWER, NOW)


def test_policy_and_report_response_macs_do_not_cross_verify() -> None:
    policy = policy_wire.sign_response(policy_wire.response_key(SECRET), BODY, ANSWER, NOW)
    assert not verify_report_response(report_response_key(SECRET), policy, BODY, ANSWER, NOW)
    answer = json.dumps({"issued_at": NOW, "policies": []}).encode()
    header = sign_report_response(report_response_key(SECRET), BODY, answer, NOW)
    key = policy_wire.response_key(SECRET)
    assert not policy_wire.verify_response(key, header, BODY, answer, NOW)


def test_request_and_response_keys_do_not_cross_verify() -> None:
    header = sign_report_request(report_request_key(SECRET), BODY, NOW)
    assert not verify_report_response(report_response_key(SECRET), header, BODY, ANSWER, NOW)


@pytest.mark.parametrize(("age", "ok"), [(30, True), (31, False), (-31, False)])
def test_response_header_freshness_follows_the_window(age: int, ok: bool) -> None:
    key = report_response_key(SECRET)
    header = sign_report_response(key, BODY, ANSWER, NOW - age)
    assert verify_report_response(key, header, BODY, ANSWER, NOW) is ok


# -- encode and parse ---------------------------------------------------------------------------


def test_encoder_writes_compact_json_in_the_documented_key_order() -> None:
    denied = {"allowlist": 30, "cap_sandbox": 4}
    report = _report((_entry("sbx_1", allowed=120, dropped=1, denied=denied),))
    assert encode_report(report) == (
        b'{"v":1,"nonce":"nonce_1","instance":"inst_1","seq":42,"final":false,"span_s":60,'
        b'"age_s":3,"unattributed_lost":0,"lost_age_s":0,"sandboxes":[{"sandbox_id":"sbx_1",'
        b'"allowed":120,"dropped":1,"denied":{"allowlist":30,"cap_sandbox":4},"lost":0}]}'
    )


def test_encode_parse_round_trip_and_heartbeat() -> None:
    denied = {"allowlist": 30, "cap_sandbox": 4}
    entries = (_entry("sbx_1", 120, 1, denied=denied), _entry("sbx_2", allowed=0))
    report = _report(entries, final=True, unattributed_lost=7)
    assert parse_report(encode_report(report)) == report
    assert parse_report(encode_report(_report(()))) == _report(())


def test_limits_are_the_documented_ones() -> None:
    assert (MAX_ENTRIES, MAX_BODY_BYTES, MAX_COUNT) == (1024, 256 * 1024, 10**9)


def test_1024_entries_are_accepted_and_1025_refused() -> None:
    def raw(n: int) -> bytes:
        return _bytes(_raw(sandboxes=[_raw_entry(sandbox_id=f"sbx_{i}") for i in range(n)]))

    assert len(parse_report(raw(1024)).sandboxes) == 1024
    with pytest.raises(ReportWireError):
        parse_report(raw(1025))
    with pytest.raises(ReportWireError):
        encode_report(_report(tuple(_entry(f"sbx_{i}") for i in range(1025))))


def test_body_of_exactly_256_kib_is_accepted_and_one_more_byte_refused() -> None:
    valid = _bytes(_raw())
    padded = valid + b" " * (MAX_BODY_BYTES - len(valid))
    assert len(padded) == 256 * 1024
    assert parse_report(padded) == _report(())
    with pytest.raises(ReportWireError):
        parse_report(padded + b" ")
    with pytest.raises(ReportWireError):
        parse_report(b"[" * (MAX_BODY_BYTES + 1))


@pytest.mark.parametrize(
    "body",
    [b"[" * 200_000, b'{"a":' * 50_000, b'{"nonce":"n","instance":"i","seq":' + b"9" * 10_000],
)
def test_hostile_json_is_a_wire_error_not_a_crash(body: bytes) -> None:
    with pytest.raises(ReportWireError):
        parse_report(body)


@pytest.mark.parametrize("count", [-1, MAX_COUNT + 1, 2**63, True, 1.0, 1.5, "1", None])
def test_bad_counts_are_refused_in_every_count_field(count: object) -> None:
    for raw in (
        _raw(unattributed_lost=count),
        _raw(span_s=count),
        _raw(age_s=count),
        _raw(sandboxes=[_raw_entry(allowed=count)]),
        _raw(sandboxes=[_raw_entry(dropped=count)]),
        _raw(sandboxes=[_raw_entry(denied={"allowlist": count})]),
    ):
        with pytest.raises(ReportWireError):
            parse_report(_bytes(raw))


@pytest.mark.parametrize("count", [0, 1, MAX_COUNT])
def test_counts_at_the_boundaries_are_accepted(count: int) -> None:
    entry = _raw_entry(allowed=count, dropped=count, denied={"allowlist": count})
    raw = _raw(unattributed_lost=count, span_s=count, age_s=count, sandboxes=[entry])
    assert parse_report(_bytes(raw)).unattributed_lost == count


def test_encoder_refuses_a_negative_count_and_one_over_the_limit() -> None:
    for report in (
        _report((_entry(allowed=-1),)),
        _report((_entry(denied={"allowlist": MAX_COUNT + 1}),)),
        _report(unattributed_lost=MAX_COUNT + 1),
    ):
        with pytest.raises(ReportWireError):
            encode_report(report)


@pytest.mark.parametrize("name", ["Bad-Class", "Allowlist", "a b", "", "a1", "x" * 33, "é"])
def test_bad_class_names_are_refused(name: str) -> None:
    with pytest.raises(ReportWireError):
        parse_report(_bytes(_raw(sandboxes=[_raw_entry(denied={name: 1})])))
    with pytest.raises(ReportWireError):
        encode_report(_report((_entry(denied={name: 1}),)))


@pytest.mark.parametrize("name", ["a", "allowlist", "cap_sandbox", "_", "x" * 32])
def test_good_class_names_are_accepted(name: str) -> None:
    parsed = parse_report(_bytes(_raw(sandboxes=[_raw_entry(denied={name: 2})])))
    assert dict(parsed.sandboxes[0].denied) == {name: 2}


_BAD_BODIES: list[object] = [[], "text", None, _raw(extra=1), _raw(sandboxes={})]
_BAD_BODIES += [_raw(sandboxes=None), _raw(sandboxes=["sbx_1"])]
_BAD_BODIES += [_raw(nonce=v) for v in ("", "n" * 65, "bad nonce", 1)]
_BAD_BODIES += [_raw(instance=v) for v in ("", "i" * 65, "bad/id")]
_BAD_BODIES += [_raw(seq=v) for v in (0, -1, True, 1.0, "1", 2**62 + 1)]
_BAD_BODIES += [_raw(final=v) for v in (1, "false", None)]
_BAD_BODIES += [_raw(sandboxes=[_raw_entry(sandbox_id=v)]) for v in ("", 5, "a b", "s" * 65)]
_BAD_BODIES += [_raw(sandboxes=[_raw_entry(denied=v)]) for v in ([], None)]
_BAD_BODIES += [_raw(sandboxes=[{**_raw_entry(), "host": "example.com"}])]


@pytest.mark.parametrize("raw", _BAD_BODIES)
def test_malformed_bodies_raise_report_wire_error(raw: object) -> None:
    with pytest.raises(ReportWireError):
        parse_report(_bytes(raw))


@pytest.mark.parametrize("missing", sorted(_raw()))
def test_a_missing_top_level_key_is_refused(missing: str) -> None:
    raw = _raw()
    del raw[missing]
    with pytest.raises(ReportWireError):
        parse_report(_bytes(raw))


@pytest.mark.parametrize("missing", sorted(_raw_entry()))
def test_a_missing_entry_key_is_refused(missing: str) -> None:
    entry = _raw_entry()
    del entry[missing]
    with pytest.raises(ReportWireError):
        parse_report(_bytes(_raw(sandboxes=[entry])))


@pytest.mark.parametrize(
    "body",
    [b"", b"not json", b"\xff\xfe", b'{"nonce":', b'{"seq":NaN}', b'{"nonce":"n","nonce":"m"}'],
)
def test_non_json_nan_and_duplicate_keys_are_refused(body: bytes) -> None:
    with pytest.raises(ReportWireError):
        parse_report(body)


def test_duplicate_keys_are_refused_even_when_the_rest_is_valid() -> None:
    top = _bytes(_raw())[:-1] + b',"seq":43}'
    entry = b'{"sandbox_id":"sbx_1","allowed":1,"allowed":2,"dropped":0,"denied":{},"lost":0}'
    nested = _bytes(_raw())[:-2] + entry + b"]}"
    for body in (top, nested):
        with pytest.raises(ReportWireError):
            parse_report(body)


def test_a_duplicate_sandbox_id_in_one_body_is_refused() -> None:
    with pytest.raises(ReportWireError):
        parse_report(_bytes(_raw(sandboxes=[_raw_entry(), _raw_entry(allowed=5)])))
    with pytest.raises(ReportWireError):
        encode_report(_report((_entry("sbx_1"), _entry("sbx_1", allowed=5))))


def test_the_error_is_a_value_error_and_whitespace_is_accepted() -> None:
    assert issubclass(ReportWireError, ValueError)
    body = b" \n" + json.dumps(_raw(), indent=2).encode() + b"\n "
    assert parse_report(body) == _report(())


# -- module hygiene -----------------------------------------------------------------------------


def _imports_of(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            found.add(module)
            found.update(f"{module}.{alias.name}" for alias in node.names)
    return found


def test_the_module_imports_no_sandfort_config() -> None:
    imported = _imports_of(Path(report_wire.__file__))
    assert "sandfort.egress.policy_wire" in imported, "the AST walk found no imports"
    assert not {n for n in imported if n.split(".")[:2] == ["sandfort", "config"]}


def test_the_module_is_pure_no_io_imports() -> None:
    imported = {name.split(".")[0] for name in _imports_of(Path(report_wire.__file__))}
    assert not imported & {"socket", "asyncio", "httpx", "http", "os", "subprocess", "pathlib"}
    assert not imported & {"sqlalchemy", "fastapi"}

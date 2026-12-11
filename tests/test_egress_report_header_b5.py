"""B5 phase 2b: the report request header carries the body digest (design note 4.1, decision 11).

``X-Sandfort-Egress-Auth`` is ``t=<unix>,d=<hex sha256 of body>,s=<mac>``, so the route can check
the MAC without reading one byte of the body (``verify_report_header``) and compare the body
afterwards (``body_matches``). Expected MACs are recomputed here from the documented label and
message, never taken from the code under test. Hermetic, no I/O.
"""

import base64
import hashlib
import hmac

import pytest

from sandfort.egress import policy_wire
from sandfort.egress.report_wire import (
    MAX_REQUEST_HEADER_CHARS,
    REPORT_PATH,
    body_matches,
    report_header_is_fresh,
    report_request_key,
    sign_report_request,
    verify_report_header,
    verify_report_request,
)

SECRET = "test-egress-secret-report-header"
NOW = 1_795_000_000
REQUEST_LABEL = "sandfort/egress/report/request/v1"
BODY = b'{"v":1,"nonce":"n1"}'
OTHER_BODY = b'{"v":1,"nonce":"n2"}'


def _sha(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def _key(label: str = REQUEST_LABEL) -> bytes:
    return hmac.new(SECRET.encode(), label.encode(), hashlib.sha256).digest()


def _mac(key: bytes, stamp: int, digest: str, path: str = REPORT_PATH) -> str:
    message = f"POST\n{path}\n{stamp}\n{digest}".encode("ascii")
    raw = hmac.new(key, message, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _signed(key: bytes, stamp: int, digest: str, path: str = REPORT_PATH) -> str:
    return f"t={stamp},d={digest},s={_mac(key, stamp, digest, path)}"


def test_the_header_carries_t_d_and_s_over_the_documented_message() -> None:
    header = sign_report_request(report_request_key(SECRET), BODY, NOW)

    assert header == _signed(_key(), NOW, _sha(BODY))
    assert header.startswith(f"t={NOW},d={_sha(BODY)},s=")


def test_verify_report_header_returns_the_digest_without_the_body() -> None:
    header = sign_report_request(report_request_key(SECRET), BODY, NOW)

    assert verify_report_header(report_request_key(SECRET), header, NOW) == _sha(BODY)


def test_verify_report_header_takes_no_body_argument() -> None:
    with pytest.raises(TypeError):
        verify_report_header(report_request_key(SECRET), "x", BODY, NOW)  # type: ignore[call-arg]


def test_a_header_without_d_is_refused_even_with_a_valid_old_style_mac() -> None:
    key = report_request_key(SECRET)
    message = f"POST\n{REPORT_PATH}\n{NOW}\n{_sha(BODY)}".encode("ascii")
    mac = base64.urlsafe_b64encode(hmac.new(key, message, hashlib.sha256).digest()).rstrip(b"=")
    old = f"t={NOW},s={mac.decode('ascii')}"

    assert verify_report_header(key, old, NOW) is None
    assert not verify_report_request(key, old, BODY, NOW)
    assert not report_header_is_fresh(old, NOW)


def test_a_digest_changed_after_signing_is_refused() -> None:
    key = report_request_key(SECRET)
    header = sign_report_request(key, BODY, NOW)
    forged = header.replace(_sha(BODY), _sha(OTHER_BODY))

    assert forged != header
    assert verify_report_header(key, forged, NOW) is None
    assert not verify_report_request(key, forged, OTHER_BODY, NOW)


def test_body_matches_only_the_body_of_the_digest() -> None:
    digest = _sha(BODY)

    assert body_matches(digest, BODY)
    assert not body_matches(digest, OTHER_BODY)
    assert not body_matches(digest, BODY + b" ")
    assert not body_matches(digest.upper(), BODY)
    assert not body_matches("", b"")


@pytest.mark.parametrize("digest", ["é" * 64, "", "x", "\x00" * 64, "\ud800", "\ud800" * 64])
def test_body_matches_never_raises(digest: str) -> None:
    assert not body_matches(digest, BODY)


def test_body_matches_compares_in_constant_time(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[object, object]] = []
    real = hmac.compare_digest

    def spy(a: bytes, b: bytes) -> bool:
        calls.append((a, b))
        return real(a, b)

    monkeypatch.setattr(hmac, "compare_digest", spy)

    assert body_matches(_sha(BODY), BODY)
    assert calls, "body_matches did not use hmac.compare_digest"


def test_verify_report_request_is_header_plus_body() -> None:
    key = report_request_key(SECRET)
    header = sign_report_request(key, BODY, NOW)

    assert verify_report_request(key, header, BODY, NOW)
    assert not verify_report_request(key, header, OTHER_BODY, NOW)


def test_a_policy_keyed_header_of_the_new_form_is_refused() -> None:
    policy_key = policy_wire.request_key(SECRET)
    for path in (REPORT_PATH, policy_wire.POLICY_PATH, policy_wire.POLICY_PATH_V2):
        header = _signed(policy_key, NOW, _sha(BODY), path)
        assert verify_report_header(report_request_key(SECRET), header, NOW) is None


def test_a_report_header_bound_to_another_path_is_refused() -> None:
    header = _signed(_key(), NOW, _sha(BODY), policy_wire.POLICY_PATH_V2)

    assert verify_report_header(report_request_key(SECRET), header, NOW) is None


def test_another_secret_is_refused() -> None:
    header = sign_report_request(report_request_key(SECRET + "x"), BODY, NOW)

    assert verify_report_header(report_request_key(SECRET), header, NOW) is None


@pytest.mark.parametrize(
    ("age", "ok"), [(0, True), (30, True), (-30, True), (31, False), (-31, False), (3600, False)]
)
def test_a_stale_header_returns_no_digest(age: int, ok: bool) -> None:
    key = report_request_key(SECRET)
    header = sign_report_request(key, BODY, NOW - age)

    assert (verify_report_header(key, header, NOW) == _sha(BODY)) is ok
    assert (verify_report_header(key, header, NOW) is None) is not ok
    assert report_header_is_fresh(header, NOW) is ok


_GOOD = _signed(_key(), NOW, _sha(BODY))
_MALFORMED = [
    None,
    "",
    "garbage",
    f"t={NOW},s=AAAA",
    f"t={NOW},d={_sha(BODY)}",
    f"t={NOW},d={_sha(BODY)},s=",
    f"t={NOW},d={_sha(BODY)},s=!!!!",
    f"t={NOW},d={_sha(BODY)[:-1]},s=AAAA",
    f"t={NOW},d={_sha(BODY).upper()},s=AAAA",
    f"d={_sha(BODY)},t={NOW},s=AAAA",
    f"t=abc,d={_sha(BODY)},s=AAAA",
    _GOOD + ",x=1",
    _GOOD.replace(",d=", ",d= "),
]


@pytest.mark.parametrize("header", _MALFORMED)
def test_malformed_headers_are_refused(header: str | None) -> None:
    key = report_request_key(SECRET)

    assert verify_report_header(key, header, NOW) is None
    assert not verify_report_request(key, header, BODY, NOW)


def test_the_good_header_of_the_malformed_table_verifies() -> None:
    assert verify_report_header(report_request_key(SECRET), _GOOD, NOW) == _sha(BODY)


# -- one spelling and length caps (review L3, L4) ------------------------------------------------

_MAC_CHARS = len(base64.urlsafe_b64encode(b"\0" * hashlib.sha256().digest_size).rstrip(b"="))


def test_s_has_the_exact_length_the_encoder_writes() -> None:
    header = sign_report_request(report_request_key(SECRET), BODY, NOW)

    assert _MAC_CHARS == 43
    assert len(header.rsplit(",s=", 1)[1]) == _MAC_CHARS
    assert len(header) <= MAX_REQUEST_HEADER_CHARS == 2 + 15 + 3 + 64 + 3 + _MAC_CHARS


def test_an_s_one_character_short_or_long_is_refused() -> None:
    key = report_request_key(SECRET)
    for header in (_GOOD[:-1], _GOOD + "A", _GOOD + "AAAA"):
        assert verify_report_header(key, header, NOW) is None
        assert not report_header_is_fresh(header, NOW)


@pytest.mark.parametrize(
    "header",
    [" " + _GOOD, _GOOD + " ", "\t" + _GOOD, _GOOD + "\r\n", _GOOD.replace(f"t={NOW}", f"t=0{NOW}")]
    + [_GOOD.replace(f"t={NOW}", f"t=000{NOW}"), _GOOD.replace(f"t={NOW}", f"t=+{NOW}")],
)
def test_only_one_spelling_of_a_header_verifies(header: str) -> None:
    key = report_request_key(SECRET)

    assert header != _GOOD
    assert verify_report_header(key, header, NOW) is None
    assert not report_header_is_fresh(header, NOW)


def test_t_zero_is_the_one_spelling_of_zero() -> None:
    key = report_request_key(SECRET)
    header = sign_report_request(key, BODY, 0)

    assert header.startswith("t=0,d=")
    assert verify_report_header(key, header, 0) == _sha(BODY)
    assert verify_report_header(key, header.replace("t=0,", "t=00,"), 0) is None


@pytest.mark.parametrize("extra", [1, 100, 2_000_000])
def test_an_over_long_header_is_refused_before_any_regex(
    extra: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sandfort.egress import report_wire

    header = _GOOD + "A" * (MAX_REQUEST_HEADER_CHARS - len(_GOOD) + extra)

    class _NoRegex:
        def fullmatch(self, text: str) -> None:
            raise AssertionError("the regex ran on an over-long header")

    monkeypatch.setattr(report_wire, "_REQUEST_HEADER", _NoRegex())
    assert len(header) > MAX_REQUEST_HEADER_CHARS
    assert verify_report_header(report_request_key(SECRET), header, NOW) is None
    assert not report_header_is_fresh(header, NOW)

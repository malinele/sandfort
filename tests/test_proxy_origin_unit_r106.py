"""Round 106: unit tests of the Origin parser and the served scheme the proxy checks against."""

from pathlib import Path

import pytest

from sandfort.proxy.origins import same_origin, served_scheme
from sandfort.proxy.tokens import fetch_metadata_consistent

HOST = "8080-sbx-abc.preview.test"


@pytest.mark.parametrize(
    ("public_preview_url", "scope_scheme", "expected"),
    [
        ("", "http", "http"),
        ("", "https", "https"),
        ("", "ws", "http"),  # a websocket handshake carries the page's http(s) Origin
        ("", "wss", "https"),
        ("", None, "http"),
        ("https://preview.test", "http", "https"),  # TLS ends in front of the proxy
        ("http://preview.test:8080", "https", "http"),
    ],
)
def test_served_scheme_prefers_the_public_origin(
    public_preview_url: str, scope_scheme: str | None, expected: str
) -> None:
    assert served_scheme(public_preview_url, scope_scheme) == expected


@pytest.mark.parametrize(
    ("origin", "host", "scheme"),
    [
        (f"https://{HOST}", HOST, "https"),
        (f"https://{HOST}:443", HOST, "https"),
        (f"https://{HOST}", f"{HOST}:443", "https"),
        (f"http://{HOST}:80", HOST, "http"),
        (f"http://{HOST}:8080", f"{HOST}:8080", "http"),
        (f"HTTP://{HOST.upper()}", HOST, "http"),
        (f"HTTPS://{HOST.upper()}:8443", f"{HOST}:8443", "https"),  # case with a port too
        (f"https://{HOST}:8443", f"{HOST.upper()}:8443", "https"),
        (f"https://{HOST}:65535", f"{HOST}:65535", "https"),  # the highest port
        (f"http://{HOST}:65535", f"{HOST}:65535", "http"),
        (f"http://{HOST}:1", f"{HOST}:1", "http"),  # the lowest port
    ],
)
def test_same_origin_accepts(origin: str, host: str, scheme: str) -> None:
    assert same_origin(origin, host, scheme)


@pytest.mark.parametrize(
    ("origin", "host", "scheme"),
    [
        (f"http://{HOST}", HOST, "https"),
        (f"ws://{HOST}", HOST, "http"),
        (f"https://{HOST}/", HOST, "https"),
        (f"https://{HOST}/evil", HOST, "https"),
        (f"https://{HOST}?q", HOST, "https"),
        (f"https://{HOST}#f", HOST, "https"),
        (f"https://{HOST}:", HOST, "https"),
        (f"https://{HOST}:0", HOST, "https"),
        (f"https://{HOST}:65536", HOST, "https"),
        (f"https://{HOST}:65536", f"{HOST}:65536", "https"),  # out of range on both sides
        (f"https://{HOST}:0", f"{HOST}:0", "https"),
        (f"https://{HOST}:0443", HOST, "https"),  # a browser never serializes a leading zero
        (f"https://{HOST}:00000443", HOST, "https"),
        (f"https://{HOST}:0443", f"{HOST}:0443", "https"),
        (f"https://{HOST}:443", f"{HOST}:0443", "https"),
        (f"https://{HOST}:08080", f"{HOST}:8080", "https"),
        (f"ws://{HOST}", HOST, "ws"),  # only http and https are served schemes, no KeyError
        (f"https://{HOST}", HOST, "ws"),
        (f"https://{HOST}", HOST, "ftp"),
        (f"https://{HOST}:443", f"{HOST}:8443", "https"),
        (f"https://{HOST}", "", "https"),
        (f"https://{HOST}", f"{HOST}:", "https"),
        ("https://", HOST, "https"),
        ("null", HOST, "https"),
        (HOST, HOST, "https"),
    ],
)
def test_same_origin_refuses(origin: str, host: str, scheme: str) -> None:
    assert not same_origin(origin, host, scheme)


@pytest.mark.parametrize(
    "authority",
    [
        pytest.param(f"{HOST}\\x", id="backslash"),
        pytest.param(f"{HOST} x", id="space"),
        pytest.param(f"{HOST}\tx", id="tab"),
        pytest.param(f"u@{HOST}", id="userinfo"),
        pytest.param("[::1]", id="ipv6-brackets"),
        pytest.param(f"[{HOST}", id="open-bracket"),
        pytest.param(f"{HOST}]", id="close-bracket"),
    ],
)
def test_same_origin_refuses_a_malformed_authority_even_on_both_sides(authority: str) -> None:
    """The same value on ``Origin`` and ``Host``: only the character check can refuse it."""
    assert not same_origin(f"https://{authority}", authority, "https")


def test_fetch_metadata_needs_exactly_one_origin() -> None:
    good = (b"origin", f"https://{HOST}".encode())
    host = (b"host", HOST.encode())

    assert fetch_metadata_consistent([host, good], scheme="https")
    assert fetch_metadata_consistent([host], scheme="https")  # none: a direct request
    assert not fetch_metadata_consistent([host, good, good], scheme="https")
    assert not fetch_metadata_consistent([host, (b"origin", b"https://evil"), good], scheme="https")


def test_fetch_metadata_compares_against_the_first_host_the_one_routing_reads() -> None:
    good_origin = (b"origin", f"https://{HOST}".encode())
    good_host, evil_host = (b"host", HOST.encode()), (b"host", b"evil.example")

    assert fetch_metadata_consistent([good_host, evil_host, good_origin], scheme="https")
    assert not fetch_metadata_consistent([evil_host, good_host, good_origin], scheme="https")


def test_fetch_metadata_checks_every_sec_fetch_site_value() -> None:
    host = (b"host", HOST.encode())
    same, cross = (b"sec-fetch-site", b"same-origin"), (b"sec-fetch-site", b"cross-site")

    assert fetch_metadata_consistent([host, same], scheme="http")
    assert not fetch_metadata_consistent([host, cross, same], scheme="http")
    assert not fetch_metadata_consistent([host, same, cross], scheme="http")  # order is moot


ROUND_106_SOURCES = ("origins.py", "paths.py", "tokens.py", "hygiene.py", "streaming.py")
ROUND_106_TESTS = (
    "test_proxy_cache_targets_r106.py",
    "test_proxy_edge_control_r106.py",
    "test_proxy_handoff_dots_r106.py",
    "test_proxy_handoff_origin_r106.py",
    "test_proxy_header_query_r106.py",
    "test_proxy_look_alike_answer_r106.py",
    "test_proxy_origin_unit_r106.py",
    "test_proxy_origin_warning_r106.py",
    "test_proxy_target_r106.py",
    "test_proxy_token_variants_d.py",
    "test_proxy_token_variants_d_logs.py",
    "test_ts_sdk_version.py",
)


def test_round_106_files_stay_small() -> None:
    source = Path(__file__).resolve().parents[1] / "src" / "sandfort" / "proxy"
    paths = [source / name for name in ROUND_106_SOURCES]
    paths += [Path(__file__).with_name(name) for name in ROUND_106_TESTS]
    for path in paths:
        lines = path.read_text().splitlines()
        assert len(lines) < 400, path
        assert all(len(line) <= 100 for line in lines), path

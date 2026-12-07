"""Round 115 (B13-1g.1): the pure HTTP rules of a terminated tunnel (``egress/http_rules.py``).

docs/credential-injection-design.md sections 4.1 and 6, with the round 115 decisions: a path is
percent-decoded once and compared case-sensitively, ``%2F``, ``%5C``, ``%00``, dot segments
after decoding and ``;`` parameters are refused, the query is not matched, and a path prefix
matches on a segment boundary. The ``Host`` header matches the CONNECT host case-insensitively
with one trailing dot ignored, and a missing port equals the CONNECT port only for 443.
TRACE, TRACK and CONNECT are always refused. ``Content-Length`` with ``Transfer-Encoding``
(which h11 passes through), ``Upgrade``, ``Expect``, an in-tunnel ``Proxy-Authorization``,
absolute-form with another authority and the ``*`` target are refused. Expected values come
from those rules, not from running the module.
"""

import h11
import pytest

from sandfort.egress import http_rules as rules
from sandfort.egress.http_rules import (
    REASON_EXPECT,
    REASON_FRAMING,
    REASON_METHOD,
    REASON_NAME,
    REASON_PATH,
    REASON_PROXY_AUTHORIZATION,
    REASON_TARGET,
    REASON_UPGRADE,
    STATUS_BY_REASON,
    check_request,
    framing_problem,
    host_header_matches,
    normalize_path,
    prefix_matches,
)
from sandfort.egress.policy_wire import TlsHost

HOST = "api.example.com"
OPEN = TlsHost(HOST)
NARROW = TlsHost(HOST, methods=("GET", "POST"), path_prefixes=("/v1", "/static/"))
BASE = [(b"host", HOST.encode())]


@pytest.mark.parametrize(
    "target",
    [
        "/a%2Fb", "/a%2fb", "/a%5Cb", "/a%5cb", "/a%00", "/a%0Ab", "/a%7Fb", "/a\\b",
        "/a/../b", "/a/./b", "/..", "/a/..", "/a/.", "/a/%2e%2e/b", "/a/%2E%2E/b", "/a/.%2e/b",
        "/a/%2e/b", "/a;x=1", "/a;", "/a%3Bx", "/a%zz", "/a%2", "/a%", "/a#frag", "/café",
        "/a%ff",
        "", "*", "a/b", "?q=1", "http://api.example.com/a",
    ],
)  # fmt: skip
def test_normalize_path_refuses_ambiguous_or_non_origin_targets(target: str) -> None:
    assert normalize_path(target) is None


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("/", "/"),
        ("/v1/x", "/v1/x"),
        ("/a%252Fb", "/a%2Fb"),  # decoded once only: the %25 becomes a literal %
        ("/a%20b", "/a b"),
        ("/caf%C3%A9", "/café"),
        ("/A/b", "/A/b"),  # case is kept
        ("/v1/x?path=../../admin;x", "/v1/x"),  # the query is not matched
        ("/v1/x?", "/v1/x"),
        ("/a/.../b", "/a/.../b"),  # three dots is a name, not a dot segment
        ("/a//b", "/a//b"),
        ("/a%3Fb", "/a?b"),
    ],
)
def test_normalize_path_decodes_once_and_keeps_case(target: str, expected: str) -> None:
    assert normalize_path(target) == expected


def test_paths_are_case_sensitive() -> None:
    assert prefix_matches("/v1/x", "/v1")
    assert not prefix_matches("/V1/x", "/v1")
    assert not prefix_matches("/v1/x", "/V1")


@pytest.mark.parametrize(
    ("path", "prefix", "expected"),
    [
        ("/v1", "/v1", True),
        ("/v1/x", "/v1", True),
        ("/v1/", "/v1", True),
        ("/v10", "/v1", False),
        ("/v1x/y", "/v1", False),
        ("/v", "/v1", False),
        ("/static/a.css", "/static/", True),
        ("/static/", "/static/", True),
        ("/static", "/static/", False),
        ("/staticx", "/static/", False),
        ("/anything", "/", True),
        ("/", "/", True),
    ],
)
def test_prefix_matches_on_a_segment_boundary(path: str, prefix: str, expected: bool) -> None:
    assert prefix_matches(path, prefix) is expected


@pytest.mark.parametrize(
    ("value", "port", "expected"),
    [
        ("api.example.com", 443, True),
        ("API.example.com.", 443, True),
        ("api.example.com:443", 443, True),
        ("API.EXAMPLE.COM.:443", 443, True),
        ("api.example.com:8443", 443, False),
        ("api.example.com", 8443, False),  # a missing port is 443 only
        ("api.example.com:8443", 8443, True),
        ("api.example.com:443", 8443, False),
        ("api.example.com..", 443, False),
        ("api.example.com:", 443, False),
        ("api.example.com:44x", 443, False),
        ("api.example.com:+443", 443, False),
        ("api.example.com:0443", 443, False),  # only the canonical port text names the port
        ("api.example.com:00000000443", 443, False),
        ("api.example.com:443:443", 443, False),
        ("other.example.com", 443, False),
        ("evil.api.example.com", 443, False),
        ("", 443, False),
        (":443", 443, False),
        ("user@api.example.com", 443, False),
        ("api.example.com ", 443, False),
        ("\u00e1pi.example.com", 443, False),
        ("api\u0660.example.com", 443, False),
        ("api.example.com:\u0664\u0664\u0663", 443, False),
    ],
)
def test_host_header_matches_the_connect_host(value: str, port: int, expected: bool) -> None:
    assert host_header_matches(value, HOST, port) is expected


@pytest.mark.parametrize(
    ("value", "connect_host", "expected"),
    [
        ("[::1]", "::1", True),
        ("[::1]:443", "::1", True),
        ("[0:0::1]:443", "::1", True),
        ("[::1]", "[::1]", True),
        ("[::1]:8443", "::1", False),
        ("[::2]", "::1", False),
        ("::1", "::1", False),  # an IPv6 literal must be bracketed
        ("[::1", "::1", False),
        ("[::1]x", "::1", False),
        ("[fe80::1%25eth0]", "fe80::1", False),
        ("[api.example.com]", HOST, False),
        ("127.0.0.1:443", "127.0.0.1", True),
    ],
)
def test_host_header_handles_brackets(value: str, connect_host: str, expected: bool) -> None:
    assert host_header_matches(value, connect_host, 443) is expected


def test_the_connect_host_side_is_normalized_too() -> None:
    assert host_header_matches("api.example.com", "API.example.com.", 443)


@pytest.mark.parametrize(
    "headers",
    [
        [(b"content-length", b"5"), (b"transfer-encoding", b"chunked")],
        [(b"Transfer-Encoding", b"chunked"), (b"Content-Length", b"0")],
        [(b"content-length", b"5"), (b"content-length", b"5")],
    ],
)
def test_framing_problem_refuses_cl_with_te_and_a_repeated_length(
    headers: list[tuple[bytes, bytes]],
) -> None:
    assert framing_problem(headers) == REASON_FRAMING


@pytest.mark.parametrize(
    "headers",
    [[], [(b"content-length", b"5")], [(b"transfer-encoding", b"chunked")], BASE],
)
def test_framing_problem_accepts_one_framing(headers: list[tuple[bytes, bytes]]) -> None:
    assert framing_problem(headers) is None


def _check(
    method: bytes = b"GET",
    target: bytes = b"/v1/x",
    headers: list[tuple[bytes, bytes]] | None = None,
    *,
    rule: TlsHost = NARROW,
    port: int = 443,
) -> str | None:
    return check_request(
        method, target, BASE if headers is None else headers,
        connect_host=HOST, connect_port=port, rule=rule,
    )  # fmt: skip


def test_an_allowed_request_passes() -> None:
    assert _check() is None
    assert _check(b"POST", b"/static/app.js?v=3") is None
    assert _check(b"GET", b"/v1") is None


@pytest.mark.parametrize(
    ("extra", "reason"),
    [
        ([(b"content-length", b"5"), (b"transfer-encoding", b"chunked")], REASON_FRAMING),
        ([(b"upgrade", b"websocket"), (b"connection", b"upgrade")], REASON_UPGRADE),
        ([(b"upgrade", b"h2c")], REASON_UPGRADE),
        ([(b"Expect", b"100-continue")], REASON_EXPECT),
        ([(b"expect", b"something-else")], REASON_EXPECT),
        ([(b"proxy-authorization", b"Basic eDp5")], REASON_PROXY_AUTHORIZATION),
        ([(b"Proxy-Authorization", b"")], REASON_PROXY_AUTHORIZATION),
    ],
)
def test_refused_headers(extra: list[tuple[bytes, bytes]], reason: str) -> None:
    assert _check(headers=BASE + extra) == reason
    assert _check(headers=BASE + extra, rule=OPEN) == reason


@pytest.mark.parametrize("method", [b"TRACE", b"TRACK", b"CONNECT", b"trace", b"Track"])
def test_trace_track_and_connect_are_refused_even_with_methods_omitted(method: bytes) -> None:
    assert _check(method, rule=OPEN) == REASON_METHOD
    assert _check(method, rule=TlsHost(HOST, methods=("TRACE", "TRACK", "CONNECT"))) == (
        REASON_METHOD
    )


def test_a_method_that_is_not_ascii_is_refused() -> None:
    assert _check(b"G\xc3\x89T", rule=OPEN) == REASON_METHOD


def test_methods_are_narrowed_case_sensitively() -> None:
    assert _check(b"DELETE") == REASON_METHOD
    assert _check(b"get") == REASON_METHOD
    assert _check(b"DELETE", rule=OPEN) is None
    assert _check(b"DELETE", rule=TlsHost(HOST, path_prefixes=("/v1",))) is None


@pytest.mark.parametrize(
    "target",
    [b"/v10", b"/V1/x", b"/admin", b"/static", b"/v1/../admin", b"/v1/%2e%2e/admin",
     b"/v1%2Fx", b"/v1/a%5Cb", b"/v1/a%00", b"/v1;x=1", b"/v1/x;y", b"/?/v1"],
)  # fmt: skip
def test_paths_outside_the_prefixes_or_ambiguous_are_refused(target: bytes) -> None:
    assert _check(target=target) == REASON_PATH


def test_a_query_is_not_matched() -> None:
    assert _check(target=b"/admin?next=/v1") == REASON_PATH
    assert _check(target=b"/v1/x?next=/admin") is None


@pytest.mark.parametrize(
    ("prefixes", "target", "reason"),
    [(("/files/my%20doc",), b"/files/my%20doc/a", None),  # both sides decoded once
     (("/files/my%2520doc",), b"/files/my%2520doc", None),
     (("/p/group%2Fproject",), b"/p/group%252Fproject", REASON_PATH),  # %2F prefix: refused
     (("/v1;x",), b"/v1;x", REASON_PATH), (("/v1/../admin",), b"/admin", REASON_PATH),
     (("/v1/%2e%2e/admin",), b"/admin", REASON_PATH), (("/v1;x", "/v1"), b"/v1/x", None)],
)  # fmt: skip
def test_prefixes_are_decoded_like_paths_and_a_refused_prefix_never_matches(
    prefixes: tuple[str, ...], target: bytes, reason: str | None
) -> None:
    assert _check(target=target, rule=TlsHost(HOST, path_prefixes=prefixes)) == reason


def test_without_path_prefixes_the_path_is_not_narrowed() -> None:
    # GitLab-style %2F ids and any path pass when the rule does not narrow paths.
    assert _check(target=b"/api/v4/projects/group%2Fproject", rule=OPEN) is None
    assert _check(target=b"/admin", rule=TlsHost(HOST, methods=("GET",))) is None


@pytest.mark.parametrize("target", [b"*", b"", b"api.example.com:443", b"v1/x", b"/caf\xc3\xa9"])
def test_bad_target_forms_are_refused_whatever_the_rule(target: bytes) -> None:
    assert _check(target=target, rule=OPEN) == REASON_TARGET
    assert _check(b"OPTIONS", target, rule=OPEN) == REASON_TARGET


@pytest.mark.parametrize(
    ("target", "reason"),
    [
        (b"https://api.example.com/v1/x", None),
        (b"HTTPS://API.example.com:443/v1/x?q", None),
        (b"https://api.example.com./v1/x", None),
        (b"https://api.example.com/admin", REASON_PATH),
        (b"https://other.example.com/v1/x", REASON_NAME),
        (b"https://api.example.com:8443/v1/x", REASON_NAME),
        (b"https://api.example.com:0443/v1/x", REASON_NAME),
        (b"https://user@api.example.com/v1/x", REASON_NAME),
        (b"http://api.example.com/v1/x", REASON_NAME),
        (b"ftp://api.example.com/v1/x", REASON_TARGET),
        (b"https:///v1/x", REASON_NAME),
    ],
)
def test_absolute_form_must_name_the_connect_authority(target: bytes, reason: str | None) -> None:
    assert _check(target=target) == reason


def test_absolute_form_without_a_path_is_the_root() -> None:
    root = TlsHost(HOST, path_prefixes=("/",))
    assert _check(target=b"https://api.example.com", rule=root) is None
    assert _check(target=b"https://api.example.com?x=1", rule=root) is None
    assert _check(target=b"https://api.example.com", rule=NARROW) == REASON_PATH


@pytest.mark.parametrize(
    "headers",
    [
        [],
        [(b"host", b"other.example.com")],
        [(b"host", b"api.example.com:8443")],
        [(b"host", HOST.encode()), (b"host", HOST.encode())],
        [(b"host", b"api.example.com\xff")],
        [(b"Host", b"evil.test")],
    ],
)
def test_the_host_header_must_be_one_and_name_the_connect_host(
    headers: list[tuple[bytes, bytes]],
) -> None:
    assert _check(headers=headers) == REASON_NAME
    assert _check(headers=headers, rule=OPEN) == REASON_NAME


def test_an_upper_case_host_header_name_and_value_match() -> None:
    assert _check(headers=[(b"Host", b"API.Example.COM.:443")]) is None


def test_a_non_443_tunnel_needs_the_port_in_the_host_header() -> None:
    assert _check(headers=[(b"host", b"api.example.com:8443")], port=8443) is None
    assert _check(headers=BASE, port=8443) == REASON_NAME


def test_framing_is_checked_before_the_name_and_the_method() -> None:
    cl_te = [(b"host", b"evil.test"), (b"content-length", b"1"), (b"transfer-encoding", b"chunked")]
    assert _check(b"TRACE", headers=cl_te) == REASON_FRAMING


def test_every_reason_has_a_status() -> None:
    reasons = {
        REASON_FRAMING: 400, REASON_TARGET: 400, REASON_UPGRADE: 403, REASON_EXPECT: 403,
        REASON_PROXY_AUTHORIZATION: 403, REASON_METHOD: 403, REASON_NAME: 403, REASON_PATH: 403,
    }  # fmt: skip
    assert dict(STATUS_BY_REASON) == reasons
    assert len(set(reasons)) == 8


def _parsed(raw: bytes) -> h11.Request:
    connection = h11.Connection(h11.SERVER)
    connection.receive_data(raw)
    event = connection.next_event()
    assert isinstance(event, h11.Request)
    return event


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        (b"GET /v1/x HTTP/1.1\r\nHost: api.example.com\r\n\r\n", None),
        (b"GET /v1/x HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 3\r\n"
         b"Transfer-Encoding: chunked\r\n\r\n", REASON_FRAMING),
        (b"GET /v1/x HTTP/1.1\r\nHost: api.example.com\r\nExpect: 100-continue\r\n\r\n",
         REASON_EXPECT),
        (b"GET /v1/x HTTP/1.1\r\nHost: api.example.com\r\nUpgrade: h2c\r\n"
         b"Connection: Upgrade\r\n\r\n", REASON_UPGRADE),
        (b"TRACE /v1/x HTTP/1.1\r\nHost: api.example.com\r\n\r\n", REASON_METHOD),
        (b"GET /v1/../admin HTTP/1.1\r\nHost: api.example.com\r\n\r\n", REASON_PATH),
        (b"GET https://evil.test/v1/x HTTP/1.1\r\nHost: api.example.com\r\n\r\n", REASON_NAME),
        (b"OPTIONS * HTTP/1.1\r\nHost: api.example.com\r\n\r\n", REASON_TARGET),
        (b"GET /v1/x HTTP/1.1\r\nHost: evil.test\r\n\r\n", REASON_NAME),
    ],
)  # fmt: skip
def test_requests_parsed_by_h11_are_checked(raw: bytes, reason: str | None) -> None:
    event = _parsed(raw)
    got = check_request(
        event.method, event.target, event.headers, connect_host=HOST, connect_port=443, rule=NARROW
    )
    assert got == reason


def test_the_module_is_pure() -> None:
    """No I/O and no h11 import: the bridge (phase 1g.2) hands it h11's bytes."""
    import ast
    from pathlib import Path

    source = Path(str(rules.__file__)).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported = {
        alias.name if isinstance(node, ast.Import) else str(node.module)
        for node in ast.walk(tree)
        if isinstance(node, ast.Import | ast.ImportFrom)
        for alias in node.names
    }
    assert imported <= {
        "collections.abc", "ipaddress", "typing", "sandfort.egress.policy_wire", "types",
    }  # fmt: skip
    assert len(source.splitlines()) < 400

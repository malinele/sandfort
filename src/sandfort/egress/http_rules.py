"""HTTP rules for one request inside a terminated tunnel (B13 phase 1g.1, pure, no I/O).

docs/credential-injection-design.md sections 4.1 and 6. The bridge of phase 1g parses each
in-tunnel request with h11 and hands the method, target and header list (h11's ``bytes``) to
``check_request``, which answers ``None`` (forward it) or one of the ``REASON_*`` constants
(answer ``STATUS_BY_REASON[reason]`` and close). ``sandfort.egress.http_bridge`` checks every
request of a terminated tunnel with ``check_request`` (phase 1g.2), and
``sandfort.egress.http_forward`` adds the refusals it cannot see from these headers alone.

The checks, in order:
- framing (400): ``Content-Length`` together with ``Transfer-Encoding``, or a repeated
  ``Content-Length``. h11 0.16 passes the first through to the ``Request`` event (pinned by
  tests/test_h11_bound_b13.py), and re-serializing both framings would desync the upstream.
  h11 merges a repeated equal ``Content-Length`` into one header, refuses differing ones and
  unfolds obsolete line folding, so on h11's headers the repeated-length check covers raw
  header lists only. Design 4.1 refuses both with 400; through h11 they are neutralized
  instead, provided the bridge re-serializes each request (one length, unfolded values).
- refused headers (403): ``Upgrade`` (no WebSockets or h2c before phase 5), ``Expect`` and an
  in-tunnel ``Proxy-Authorization`` (the proxy credential is consumed by the CONNECT).
- methods TRACE, TRACK and CONNECT (403), whatever the rule says and in any letter case,
  because TRACE and TRACK reflect the request headers back to the sandbox.
- the target (400): origin-form (``/...``) or absolute-form (``https://authority/...``) in
  ASCII only, so ``*``, authority-form and an empty target are refused.
- names (403): exactly one ``Host`` header, and it and an absolute-form authority must name
  the CONNECT host and port (``host_header_matches``).
- the rule (403): ``methods`` compared case-sensitively, then ``path_prefixes`` on the path of
  ``normalize_path`` with ``prefix_matches``. Each prefix goes through ``normalize_path`` too,
  so both sides are decoded once, and a prefix it refuses (``%2F``, ``;``, a dot segment)
  never matches. A rule without ``path_prefixes`` does not normalize, so an encoded slash
  (``group%2Fproject``) is forwarded as sent there.

The ``REASON_*`` values are log reasons, not ``metrics.REASON_CLASSES``: the section 10 classes
(``http_malformed`` and the rest) are not wired, and a caller that counts a reason must map it.
"""

import ipaddress
from collections.abc import Iterable, Sequence
from types import MappingProxyType

from sandfort.egress.policy_wire import TlsHost

REASON_FRAMING = "http_framing"
REASON_TARGET = "http_target"
REASON_UPGRADE = "http_upgrade"
REASON_EXPECT = "http_expect"
REASON_PROXY_AUTHORIZATION = "http_proxy_authorization"
REASON_METHOD = "http_method"
REASON_NAME = "name_mismatch"
REASON_PATH = "http_path"

STATUS_BY_REASON = MappingProxyType(
    {
        REASON_FRAMING: 400,
        REASON_TARGET: 400,
        REASON_UPGRADE: 403,
        REASON_EXPECT: 403,
        REASON_PROXY_AUTHORIZATION: 403,
        REASON_METHOD: 403,
        REASON_NAME: 403,
        REASON_PATH: 403,
    }
)

ALWAYS_REFUSED_METHODS = frozenset({"TRACE", "TRACK", "CONNECT"})
REFUSED_HEADERS = MappingProxyType(
    {
        b"upgrade": REASON_UPGRADE,
        b"expect": REASON_EXPECT,
        b"proxy-authorization": REASON_PROXY_AUTHORIZATION,
    }
)
DEFAULT_PORT = 443  # a Host header without a port names this port only
HTTPS_SCHEME = "https://"
# A raw "/" separates segments, an encoded one (%2F) is refused. "\\" (raw or %5C), ";" (raw or
# %3B), NUL and the other control characters are refused in the decoded path.
_SLASH = 0x2F
_REFUSED_DECODED = (b";", b"\\")
_HEX = frozenset("0123456789abcdefABCDEF")


def _decoded_once(path: str) -> bytes | None:
    """``path`` with each ``%XX`` decoded once; ``None`` on a bad escape or a refused byte."""
    out = bytearray()
    index = 0
    while index < len(path):
        char = path[index]
        if char != "%":
            out.append(ord(char))
            index += 1
            continue
        escape = path[index + 1 : index + 3]
        if len(escape) != 2 or not set(escape) <= _HEX:
            return None
        value = int(escape, 16)
        if value == _SLASH:
            return None
        out.append(value)
        index += 3
    if any(byte < 0x20 or byte == 0x7F for byte in out):
        return None
    if any(refused in out for refused in _REFUSED_DECODED):
        return None
    return bytes(out)


def normalize_path(target: str) -> str | None:
    """The decoded path of an origin-form ``target``, or ``None`` when it is refused.

    The query is cut off and not matched. A target that is not ASCII, does not start with
    ``/`` or holds a ``#`` is refused, so are an encoded ``/`` or ``\\``, NUL and the other
    control characters, ``;`` (raw or encoded), a raw ``\\``, a path that is not UTF-8 once
    decoded and a ``.`` or ``..`` segment after decoding. Decoding happens once: ``%252F``
    becomes the text ``%2F``. Letter case is kept.
    """
    if not target.isascii() or not target.startswith("/") or "#" in target:
        return None
    raw = target.split("?", 1)[0]
    decoded = _decoded_once(raw)
    if decoded is None:
        return None
    try:
        path = decoded.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if any(segment in (".", "..") for segment in path.split("/")):
        return None
    return path


def prefix_matches(path: str, prefix: str) -> bool:
    """``path`` is ``prefix`` or lies under it on a segment boundary (``/v1`` is not ``/v10``)."""
    if not path.startswith(prefix):
        return False
    return len(path) == len(prefix) or prefix.endswith("/") or path[len(prefix)] == "/"


def _canonical_name(name: str) -> str:
    return name.lower().removesuffix(".")


def _same_host(name: str, connect_host: str, *, bracketed: bool) -> bool:
    connect = connect_host.removeprefix("[").removesuffix("]")
    if not bracketed:
        return bool(name) and _canonical_name(name) == _canonical_name(connect)
    if "%" in name:  # an IPv6 zone id never names an upstream
        return False
    try:
        address = ipaddress.IPv6Address(name)
        return address == ipaddress.ip_address(connect)
    except ValueError:
        return False


def host_header_matches(value: str, connect_host: str, connect_port: int) -> bool:
    """``value`` (a ``Host`` header or an authority) names ``connect_host:connect_port``.

    Host names compare case-insensitively with one trailing dot ignored. An IPv6 literal must
    be bracketed. A missing port equals the CONNECT port only when that port is 443; an empty
    or non-numeric port, a port with leading zeros, userinfo and whitespace never match.
    """
    if not value.isascii():
        return False
    if value.startswith("["):
        name, bracket, rest = value[1:].partition("]")
        if not bracket:
            return False
        bracketed = True
    else:
        name, colon, port_text = value.partition(":")
        rest = colon + port_text
        bracketed = False
    if rest:
        port_text = rest.removeprefix(":")
        if rest == port_text or not (port_text.isascii() and port_text.isdigit()):
            return False
        if port_text != str(int(port_text)):  # only the canonical text: ":0443" is not 443
            return False
        port = int(port_text)
    else:
        port = DEFAULT_PORT
    if port != connect_port:
        return False
    if not bracketed and not all(c.isalnum() or c in ".-_" for c in name):
        return False
    return _same_host(name, connect_host, bracketed=bracketed)


def framing_problem(headers: Iterable[tuple[bytes, bytes]]) -> str | None:
    """``REASON_FRAMING`` for ``Content-Length`` with ``Transfer-Encoding`` or two lengths."""
    lengths = encodings = 0
    for name, _ in headers:
        lowered = name.lower()
        lengths += lowered == b"content-length"
        encodings += lowered == b"transfer-encoding"
    if lengths > 1 or (lengths and encodings):
        return REASON_FRAMING
    return None


def header_problem(headers: Iterable[tuple[bytes, bytes]]) -> str | None:
    """The reason of the first ``Upgrade``, ``Expect`` or ``Proxy-Authorization`` header."""
    for name, _ in headers:
        reason = REFUSED_HEADERS.get(name.lower())
        if reason is not None:
            return reason
    return None


def _host_values(headers: Iterable[tuple[bytes, bytes]]) -> list[bytes]:
    return [value for name, value in headers if name.lower() == b"host"]


def _split_target(target: str, connect_host: str, connect_port: int) -> tuple[str | None, str]:
    """``(reason, origin-form target)``: an absolute-form target becomes its path and query."""
    if target.startswith("/"):
        return None, target
    if target[: len(HTTPS_SCHEME)].lower() != HTTPS_SCHEME:
        # Another scheme naming the authority is a name problem, anything else a bad target.
        scheme, sep, _ = target.partition("://")
        named = sep and scheme.lower() == "http"
        return (REASON_NAME if named else REASON_TARGET), ""
    rest = target[len(HTTPS_SCHEME) :]
    cut = min((i for i in (rest.find("/"), rest.find("?")) if i >= 0), default=len(rest))
    authority, remainder = rest[:cut], rest[cut:]
    if not host_header_matches(authority, connect_host, connect_port):
        return REASON_NAME, ""
    return None, remainder if remainder.startswith("/") else "/" + remainder


def _rule_problem(method: str, target: str, rule: TlsHost) -> str | None:
    if rule.methods is not None and method not in rule.methods:
        return REASON_METHOD
    if rule.path_prefixes is None:
        return None
    path = normalize_path(target)
    prefixes = [p for p in map(normalize_path, rule.path_prefixes) if p is not None]
    if path is None or not any(prefix_matches(path, p) for p in prefixes):
        return REASON_PATH
    return None


def check_request(
    method: bytes,
    target: bytes,
    headers: Sequence[tuple[bytes, bytes]],
    *,
    connect_host: str,
    connect_port: int,
    rule: TlsHost,
) -> str | None:
    """``None`` when the request may be forwarded, else the ``REASON_*`` of the first refusal.

    ``headers`` is h11's list of ``(name, value)`` pairs (names in any case here).
    """
    reason = framing_problem(headers) or header_problem(headers)
    if reason is not None:
        return reason
    if not method.isascii():
        return REASON_METHOD
    if not target.isascii():
        return REASON_TARGET
    method_text, target_text = method.decode("ascii"), target.decode("ascii")
    if method_text.upper() in ALWAYS_REFUSED_METHODS:
        return REASON_METHOD
    reason, origin = _split_target(target_text, connect_host, connect_port)
    if reason is not None:
        return reason
    hosts = _host_values(headers)
    if len(hosts) != 1 or not hosts[0].isascii():
        return REASON_NAME
    if not host_header_matches(hosts[0].decode("ascii"), connect_host, connect_port):
        return REASON_NAME
    return _rule_problem(method_text, origin, rule)


__all__ = [
    "ALWAYS_REFUSED_METHODS",
    "DEFAULT_PORT",
    "REASON_EXPECT",
    "REASON_FRAMING",
    "REASON_METHOD",
    "REASON_NAME",
    "REASON_PATH",
    "REASON_PROXY_AUTHORIZATION",
    "REASON_TARGET",
    "REASON_UPGRADE",
    "STATUS_BY_REASON",
    "check_request",
    "framing_problem",
    "header_problem",
    "host_header_matches",
    "normalize_path",
    "prefix_matches",
]

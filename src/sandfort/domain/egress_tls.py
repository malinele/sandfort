"""Per-host TLS rules of a sandbox (docs/credential-injection-design.md section 4.4).

``egress_tls`` lists the hosts a later proxy phase terminates TLS for. Each rule names one host
that must also be a host-form ``egress_allowlist`` entry, and may narrow it with exact HTTP
methods and path prefixes. Nothing here enforces a rule: no proxy terminates TLS yet. A current
proxy (round 114 and later) admits the plain hosts of ``egress_allowlist`` and refuses every host
listed in ``egress_tls`` with 403. The refusal compares the CONNECT name only: another admitted
name (a domain rule or another host entry), a CIDR rule or an IP-literal CONNECT, or a different
SNI or Host inside an opaque tunnel can reach the same server and is not refused. A proxy older
than round 114 reads the v1 policy record, which carries no rules for such a sandbox, and refuses
all of its traffic.
"""

import re
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from pydantic import BaseModel, ConfigDict

from sandfort.domain.egress_entries import is_cidr_candidate

DOMAIN_MARKER = "."  # a leading dot in an allowlist entry: the domain and its subdomains
MAX_METHODS = 16
MAX_PATH_PREFIXES = 32
MAX_PATH_PREFIX_LENGTH = 512
_METHOD = re.compile(r"[A-Z][A-Z-]{0,15}")
_PATH_FORBIDDEN = re.compile(
    r"[^\x21-\x7e]|[?#\\]"
)  # not printable ASCII without a space, or ? # \


class EgressTlsRule(BaseModel):
    """One terminated host; ``None`` for ``methods`` or ``path_prefixes`` means no narrowing."""

    model_config = ConfigDict(frozen=True)

    host: str
    methods: tuple[str, ...] | None = None
    path_prefixes: tuple[str, ...] | None = None


def rules_to_json(rules: Sequence[EgressTlsRule] | None) -> list[dict[str, Any]] | None:
    """The stored JSON form of ``rules`` (``None`` stays ``None``)."""
    if rules is None:
        return None
    return [rule.model_dump(mode="json") for rule in rules]


def rules_from_json(items: Sequence[Mapping[str, Any]] | None) -> tuple[EgressTlsRule, ...] | None:
    """The rules a stored JSON list holds (``None`` stays ``None``)."""
    if items is None:
        return None
    return tuple(EgressTlsRule.model_validate(item) for item in items)


def check_egress_tls(
    rules: Sequence[EgressTlsRule] | None,
    allowlist: Sequence[str] | None,
    error: Callable[[str], Exception] = ValueError,
) -> None:
    """Raise ``error(message)`` unless ``rules`` fit ``allowlist``; ``None`` always passes.

    Any list, an empty one included, needs an allowlist (the sandbox runs behind the egress
    proxy). Every host must equal a host-form allowlist entry: a domain or CIDR entry has no
    single name for a certificate, so it is refused even though it is in the allowlist. Hosts
    are unique. Methods are upper-case tokens and path prefixes start with ``/``.
    """
    if rules is None:
        return
    if allowlist is None:
        raise error("egress_tls needs an egress_allowlist that lists every terminated host")
    seen: set[str] = set()
    for rule in rules:
        _check_host(rule.host, allowlist, seen, error)
        _check_methods(rule.host, rule.methods, error)
        _check_path_prefixes(rule.host, rule.path_prefixes, error)


def _check_host(
    host: str, allowlist: Sequence[str], seen: set[str], error: Callable[[str], Exception]
) -> None:
    if host.startswith(DOMAIN_MARKER) or is_cidr_candidate(host):
        raise error(f"egress_tls host {host!r} must be a host name, not a domain or a CIDR range")
    if host not in allowlist:
        raise error(f"egress_tls host {host!r} is not an entry of egress_allowlist")
    if host in seen:
        raise error(f"egress_tls host {host!r} is listed twice")
    seen.add(host)


def _check_methods(
    host: str, methods: Sequence[str] | None, error: Callable[[str], Exception]
) -> None:
    if methods is None:
        return
    if not methods or len(methods) > MAX_METHODS:
        raise error(f"egress_tls methods of {host!r} need 1 to {MAX_METHODS} entries")
    if len(set(methods)) != len(methods):
        raise error(f"egress_tls methods of {host!r} repeat an entry")
    for method in methods:
        if _METHOD.fullmatch(method) is None:
            raise error(f"egress_tls method {method!r} of {host!r} must be an upper-case verb")


def _check_path_prefixes(
    host: str, prefixes: Sequence[str] | None, error: Callable[[str], Exception]
) -> None:
    if prefixes is None:
        return
    if not prefixes or len(prefixes) > MAX_PATH_PREFIXES:
        raise error(f"egress_tls path_prefixes of {host!r} need 1 to {MAX_PATH_PREFIXES} entries")
    if len(set(prefixes)) != len(prefixes):
        raise error(f"egress_tls path_prefixes of {host!r} repeat an entry")
    for prefix in prefixes:
        if not prefix.startswith("/") or len(prefix) > MAX_PATH_PREFIX_LENGTH:
            raise error(
                f"egress_tls path prefix {prefix!r} of {host!r} must start with / "
                f"and have at most {MAX_PATH_PREFIX_LENGTH} characters"
            )
        if _PATH_FORBIDDEN.search(prefix) is not None:
            raise error(
                f"egress_tls path prefix {prefix!r} of {host!r} must be printable ASCII "
                "without spaces, ?, # or backslash"
            )

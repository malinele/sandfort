"""The ``--egress-tls-host`` option: ``host[;methods=GET,POST][;paths=/v1/,/v2/]``.

Each value becomes one :class:`sandfort_sdk.EgressTlsRule`. Every problem found here is a usage
error (exit 2) raised before a request is made. The server stays the judge of what a rule means:
it still checks that a host is an entry of the egress allowlist, and it still bounds the lengths.
"""

import re
from collections.abc import Sequence
from typing import Annotated

import typer
from sandfort_sdk import EgressTlsRule

from sandfort_cli.sandbox_common import echo_value

OPTION = "--egress-tls-host"
SPEC_METAVAR = "SPEC"
OPTION_HELP = (
    "TLS rule for HOST, as HOST[;methods=GET,POST][;paths=/v1/,/v2/] (repeatable). "
    "A proxy that does not terminate TLS refuses these hosts with 403 (see docs/operations.md)."
)
EgressTlsHostOption = Annotated[
    list[str] | None,
    typer.Option(OPTION, metavar=SPEC_METAVAR, help=OPTION_HELP),
]

METHODS_KEY = "methods"
PATHS_KEY = "paths"
KNOWN_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})
MAX_HOST_CHARS = 253
# The characters the egress proxy accepts in a CONNECT name (admission.check_target_name).
HOST_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]*")
USERINFO_REASON = "give the host name only, without userinfo, port or query"
SHAPE = "expected HOST[;methods=GET,POST][;paths=/v1/,/v2/]"


def _bad(spec: str, reason: str, *, echo: bool = True) -> typer.BadParameter:
    shown = echo_value(spec) if echo else "value"
    return typer.BadParameter(f"invalid rule {shown}: {reason}", param_hint=OPTION)


def _check_host(spec: str, host: str) -> None:
    if "@" in host:  # userinfo is a credential: refuse it and never echo it back
        raise _bad(spec, USERINFO_REASON, echo=False)
    if not host:
        raise _bad(spec, f"the host is empty; {SHAPE}")
    if "://" in host:
        raise _bad(spec, "give the host name only, without a scheme")
    if "/" in host or "\\" in host:
        raise _bad(spec, "give the host name only, without a path")
    if any(char.isspace() for char in host):
        raise _bad(spec, "the host must not contain whitespace")
    if len(host) > MAX_HOST_CHARS or HOST_NAME.fullmatch(host) is None:
        raise _bad(
            spec,
            f"{USERINFO_REASON}, only letters, digits, dots, hyphens and underscores",
            echo=False,
        )


def _items(spec: str, key: str, value: str) -> list[str]:
    items = value.split(",")
    if not value or any(not item for item in items):
        raise _bad(spec, f"{key}= needs a comma-separated list without empty entries")
    return items


def _methods(spec: str, value: str) -> tuple[str, ...]:
    methods = _items(spec, METHODS_KEY, value)
    for method in methods:
        if method not in KNOWN_METHODS:
            known = ", ".join(sorted(KNOWN_METHODS))
            raise _bad(spec, f"unknown method {echo_value(method)}; upper-case, one of {known}")
    return tuple(methods)


def _paths(spec: str, value: str) -> tuple[str, ...]:
    prefixes = _items(spec, PATHS_KEY, value)
    for prefix in prefixes:
        if not prefix.startswith("/"):
            raise _bad(spec, f"path prefix {echo_value(prefix)} must start with /")
    return tuple(prefixes)


def parse_egress_tls_host(spec: str) -> EgressTlsRule:
    """One ``--egress-tls-host`` value as a rule; ``typer.BadParameter`` for anything else."""
    host, *settings = spec.split(";")
    _check_host(spec, host)
    found: dict[str, str] = {}
    for setting in settings:
        key, separator, value = setting.partition("=")
        if not separator or key not in (METHODS_KEY, PATHS_KEY):
            raise _bad(spec, f"unknown setting {echo_value(setting)}; {SHAPE}")
        if key in found:
            raise _bad(spec, f"{key}= is given more than once")
        found[key] = value
    return EgressTlsRule(
        host,
        _methods(spec, found[METHODS_KEY]) if METHODS_KEY in found else None,
        _paths(spec, found[PATHS_KEY]) if PATHS_KEY in found else None,
    )


def parse_egress_tls_hosts(specs: Sequence[str] | None) -> tuple[EgressTlsRule, ...] | None:
    """Every ``--egress-tls-host`` value as rules; ``None`` when the option was not given.

    A host named by two values is a usage error, because the server refuses it as well.
    """
    if not specs:
        return None
    rules = tuple(parse_egress_tls_host(spec) for spec in specs)
    seen: set[str] = set()
    for rule in rules:
        if rule.host in seen:
            raise typer.BadParameter(
                f"host {echo_value(rule.host)} is given more than once", param_hint=OPTION
            )
        seen.add(rule.host)
    return rules

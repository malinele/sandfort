"""``egress_tls``: per-host TLS rules next to the egress allowlist (design 4.4).

No egress proxy terminates TLS yet, so the server accepts a sandbox created with these rules and
stores them. A proxy of round 114 or later admits the plain hosts of the allowlist and refuses
every host listed in the rules with 403. The refusal compares the CONNECT name only: another
admitted name (a domain rule or another host entry), a CIDR rule or an IP-literal CONNECT, or a
different SNI or Host inside an opaque tunnel can reach the same server and is not refused. A
proxy older than round 114 refuses all of that sandbox's traffic.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from sandfort_sdk.exceptions import InvalidResponseError


@dataclass(frozen=True, slots=True)
class EgressTlsRule:
    """One terminated host. It must equal a plain host-name entry of the egress allowlist.

    ``methods`` are upper-case HTTP verbs and ``path_prefixes`` start with ``/``. ``None`` for
    either one means no narrowing. The server validates every value.
    """

    host: str
    methods: tuple[str, ...] | None = None
    path_prefixes: tuple[str, ...] | None = None

    def to_payload(self) -> dict[str, Any]:
        """The request form; a field left at ``None`` is not sent."""
        body: dict[str, Any] = {"host": self.host}
        if self.methods is not None:
            body["methods"] = list(self.methods)
        if self.path_prefixes is not None:
            body["path_prefixes"] = list(self.path_prefixes)
        return body

    @classmethod
    def from_payload(cls, data: Any) -> "EgressTlsRule":
        """Parse one response rule; anything but an object with a string host is refused."""
        if not isinstance(data, dict) or not isinstance(data.get("host"), str):
            raise InvalidResponseError(f"expected an egress_tls rule object, got {data!r}")
        return cls(
            data["host"],
            _strings(data.get("methods"), "egress_tls methods"),
            _strings(data.get("path_prefixes"), "egress_tls path_prefixes"),
        )


def _strings(value: Any, what: str) -> tuple[str, ...] | None:
    if value is None:
        return None
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise InvalidResponseError(f"expected a list of strings for {what}, got {value!r}")
    return tuple(value)


def rules_payload(rules: Sequence[EgressTlsRule]) -> list[dict[str, Any]]:
    """The request list of ``rules``; a bare string or ``None`` raises :class:`TypeError`.

    ``None`` would ask the server to drop the rules, which it refuses, and a string is not a
    sequence of rules.
    """
    if isinstance(rules, str | bytes) or rules is None:
        raise TypeError(f"rules must be a sequence of EgressTlsRule, not {type(rules).__name__}")
    return [rule.to_payload() for rule in rules]


def parse_rules(value: Any) -> tuple[EgressTlsRule, ...] | None:
    """The rules of a response field; ``None`` (a sandbox without the mode) stays ``None``."""
    if value is None:
        return None
    if not isinstance(value, list):
        raise InvalidResponseError(f"expected a list for sandbox egress_tls, got {value!r}")
    return tuple(EgressTlsRule.from_payload(item) for item in value)

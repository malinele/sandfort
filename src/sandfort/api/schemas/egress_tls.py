"""The ``egress_tls`` request and response models (docs/credential-injection-design.md 4.4)."""

from collections.abc import Sequence

from pydantic import BaseModel, Field, field_validator

from sandfort.api.schemas.common import RequestModel
from sandfort.api.schemas.text_checks import plain_error
from sandfort.domain.egress_tls import (
    MAX_METHODS,
    MAX_PATH_PREFIXES,
    EgressTlsRule,
)

MAX_TLS_HOST_LENGTH = 253
NOT_ENFORCED_NOTE = (
    "No proxy terminates TLS yet. A sandbox created with `egress_tls` is accepted and stored. "
    "A current egress proxy (round 114 and later) and an api that serves the v2 policy route "
    "admit the plain hosts of `egress_allowlist` and refuse every host listed in `egress_tls` "
    "with 403, and a proxy older than round 114 refuses all of the sandbox's traffic. The "
    "refusal compares the CONNECT name only: another admitted name (a domain rule or another "
    "host entry), a CIDR rule or an IP-literal CONNECT, or a different SNI or Host inside an "
    "opaque tunnel can reach the same server and is not refused."
)
EGRESS_TLS_CREATE = (
    "Opt-in per-host TLS rules next to `egress_allowlist`: a list of `{host, methods?, "
    "path_prefixes?}`. Each `host` must equal a plain host name in `egress_allowlist`, never a "
    "leading-dot domain or a CIDR range, and may appear once. `methods` are upper-case verbs and "
    "`path_prefixes` start with `/`. An empty list turns the mode on with no host. Needs an "
    "`egress_allowlist`. Omitting the field or sending null keeps today's behavior. "
    + NOT_ENFORCED_NOTE
)
EGRESS_TLS_UPDATE = (
    "Replaces the rules of a sandbox that was created with `egress_tls` (an empty list counts) "
    "and raises its egress_policy_generation by 1 when they change. A sandbox created without "
    "the field answers 409, because the trust setup cannot be added after create. Every host "
    "must be an entry of the allowlist the sandbox ends up with (the `egress_allowlist` of the "
    "same request when it is sent). null is refused with 422: the rules cannot be removed. "
    "Only the database changes, so the proxy applies the new rules within its cache window. "
    + NOT_ENFORCED_NOTE
)
EGRESS_TLS_RESPONSE = (
    "The per-host TLS rules, or null when the sandbox was created without `egress_tls`. "
    + NOT_ENFORCED_NOTE
)


class EgressTlsRuleRequest(RequestModel):
    """One terminated host; ``methods`` and ``path_prefixes`` narrow it when given."""

    host: str = Field(min_length=1, max_length=MAX_TLS_HOST_LENGTH)
    methods: list[str] | None = Field(default=None, max_length=MAX_METHODS)
    path_prefixes: list[str] | None = Field(default=None, max_length=MAX_PATH_PREFIXES)

    @field_validator("host")
    @classmethod
    def plain_host(cls, value: str) -> str:
        """A host without whitespace; the service checks it against the allowlist."""
        if any(char.isspace() for char in value):
            raise plain_error(f"egress_tls host must not contain whitespace: {ascii(value)}")
        return value


class EgressTlsRuleView(BaseModel):
    """A rule as a sandbox response reports it."""

    host: str
    methods: list[str] | None = None
    path_prefixes: list[str] | None = None


def egress_tls_rules(
    items: Sequence[EgressTlsRuleRequest] | None,
) -> tuple[EgressTlsRule, ...] | None:
    """The domain rules of a request list; ``None`` stays ``None`` (the field was not used)."""
    if items is None:
        return None
    return tuple(
        EgressTlsRule(
            host=item.host,
            methods=None if item.methods is None else tuple(item.methods),
            path_prefixes=None if item.path_prefixes is None else tuple(item.path_prefixes),
        )
        for item in items
    )


def egress_tls_views(rules: Sequence[EgressTlsRule] | None) -> list[EgressTlsRuleView] | None:
    """The response form of stored rules; ``None`` stays ``None``."""
    if rules is None:
        return None
    return [
        EgressTlsRuleView(
            host=rule.host,
            methods=None if rule.methods is None else list(rule.methods),
            path_prefixes=None if rule.path_prefixes is None else list(rule.path_prefixes),
        )
        for rule in rules
    ]

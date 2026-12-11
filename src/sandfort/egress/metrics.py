"""Decision counters for the egress proxy process (backlog B21).

Three counters, in a registry of their own: ``sandfort_egress_decisions_total`` counts every answer
to a CONNECT (``decision`` allow, deny or drop, the http ``status``, and a ``reason_class``),
``sandfort_egress_connection_cap_hits_total`` counts the refusals that hit a connection cap, by
``scope``, and ``sandfort_egress_http_denied_total`` counts the requests refused inside a
terminated tunnel (B13), by the ``reason`` of ``sandfort.egress.http_rules``. Label values come
from the constants below and nowhere else: no sandbox id, org id, host name, address, token or
digest is ever a label, and a CONNECT refusal this module does not know is counted as ``other``
(an http reason outside the eight is not counted). The proxy is a separate process, so these
counters are not part of the api's ``/metrics`` catalog (``sandfort.observability.metrics``, which
this module must not import: it pulls in the database layer).

The same registry carries the B5 report series (``REPORT_METRIC_NAMES``): report answers by
``result``, decisions moved to the lost ledger, entries waiting and the reject state. They never
change the three counters above for the same traffic.

Counting is synchronous and never raises: a failing counter is tallied in ``failures`` and logged
once, and the connection it was counting is answered as before.
"""

import logging
from collections.abc import Mapping
from typing import Final

from prometheus_client import (
    CollectorRegistry,
    Counter,
    Gauge,
    disable_created_metrics,
    generate_latest,
)

from sandfort.egress.http_rules import STATUS_BY_REASON
from sandfort.egress.relay import Deny

DECISIONS_TOTAL: Final = "sandfort_egress_decisions_total"
CAP_HITS_TOTAL: Final = "sandfort_egress_connection_cap_hits_total"
HTTP_DENIED_TOTAL: Final = "sandfort_egress_http_denied_total"
B21_METRIC_NAMES: Final = frozenset({DECISIONS_TOTAL, CAP_HITS_TOTAL, HTTP_DENIED_TOTAL})
# B5 phase 4: the report client of ``sandfort.egress.report_client`` (round 120).
REPORT_SENDS_TOTAL: Final = "sandfort_egress_report_sends_total"
REPORT_LOST_TOTAL: Final = "sandfort_egress_report_lost_decisions_total"
REPORT_QUEUE_ENTRIES: Final = "sandfort_egress_report_queue_entries"
REPORT_REJECT_STATE: Final = "sandfort_egress_report_reject_state"
REPORT_METRIC_NAMES: Final = frozenset(
    {REPORT_SENDS_TOTAL, REPORT_LOST_TOTAL, REPORT_QUEUE_ENTRIES, REPORT_REJECT_STATE}
)
REPORT_RESULTS: Final = frozenset({"acked", "conflict", "rejected", "failed"})
EGRESS_METRIC_NAMES: Final = B21_METRIC_NAMES | REPORT_METRIC_NAMES
# The ``reason`` label values: the eight ``http_rules`` refusals, nothing else (8 series at most).
HTTP_DENIED_REASONS: Final = frozenset(STATUS_BY_REASON)

ALLOW: Final = "allow"
DENY: Final = "deny"
DROP: Final = "drop"
STATUS_ALLOW: Final = "200"
STATUS_NONE: Final = "none"  # a drop has no http status: nothing was answered
OTHER: Final = "other"
CLASS_ALLOWED: Final = "allowed"
CLASS_DROP: Final = "connection_error"
DENY_STATUSES: Final = frozenset({400, 403, 405, 407, 429, 431, 502, 503})
REASON_CLASSES: Final = frozenset(
    {
        "allowed",
        "connection_error",
        "malformed",
        "method",
        "credential",
        "credential_stale",
        "policy_missing",
        "port",
        "allowlist",
        "blocked_address",
        "cap_sandbox",
        "cap_source",
        "cap_global",
        "policy_unavailable",
        "resolve",
        "upstream",
        "tls_bridge",
        "other",
    }
)
CAP_SCOPES: Final[Mapping[str, str]] = {
    "cap_sandbox": "sandbox",
    "cap_source": "source",
    "cap_global": "global",
}
POLICY_UNAVAILABLE_DETAIL: Final = "egress policy unavailable"  # == admission.POLICY_UNAVAILABLE
# == the detail relay._read_line raises on an end of stream (relay cannot import this module)
CLIENT_CLOSED_DETAIL: Final = "connection closed before the request was complete"

# (status, detail before the first colon) -> reason class. The raw head is used on purpose: the
# deny log's ``reason_of`` folds digits, which would turn "v1 token superseded" into "v# ...".
_BY_DETAIL: Final[Mapping[tuple[int, str], str]] = {
    (407, "no credential"): "credential",
    (407, "credential is not basic"): "credential",
    (407, "credential is not decodable"): "credential",
    (407, "credential has no password"): "credential",
    (407, "invalid token"): "credential",
    (407, "username does not match the token"): "credential",
    (407, "credential epoch mismatch"): "credential_stale",
    (407, "v1 token superseded"): "credential_stale",
    (407, "no policy for sandbox"): "policy_missing",
    (403, "address is not in the allowlist"): "allowlist",
    (403, "host is not in the allowlist"): "allowlist",
    (403, "blocked address"): "blocked_address",
    (429, "too many unauthenticated connections"): "cap_source",
    (429, "too many concurrent connections for sandbox"): "cap_sandbox",
    (503, "global connection ceiling reached"): "cap_global",
    (503, POLICY_UNAVAILABLE_DETAIL): "policy_unavailable",
    (502, "host does not resolve"): "resolve",
    (502, "resolver returned a non-address"): "resolve",
    (502, "upstream connection failed"): "upstream",
    (502, "upstream tls failed"): "upstream",  # == tls_bridge.UPSTREAM_TLS_FAILED (B13 1f)
    (503, "tls bridge unavailable"): "tls_bridge",  # == tls_bridge.BRIDGE_UNAVAILABLE (B13 1f)
}
_BY_STATUS: Final[Mapping[int, str]] = {400: "malformed", 431: "malformed", 405: "method"}

_log = logging.getLogger("sandfort.egress")

# Keeps the exposition to exactly the catalog, no _created samples (the function is unannotated).
disable_created_metrics()  # type: ignore[no-untyped-call]


def status_label(status: int) -> str:
    """The status as a label value; a status the proxy never sends is ``other``."""
    return str(status) if status in DENY_STATUSES else OTHER


def closed_early(deny: Deny) -> bool:
    """Whether the client closed before it sent a full request (counted as a drop, not a deny)."""
    head = deny.detail.partition(":")[0].strip()
    return deny.status == 400 and head == CLIENT_CLOSED_DETAIL


def classify(deny: Deny) -> str:
    """The bounded reason class of a refusal, from its status and the start of its detail."""
    head = deny.detail.partition(":")[0].strip()
    known = _BY_DETAIL.get((deny.status, head))
    if known is not None:
        return known
    if deny.status == 403 and head.startswith("port ") and head.endswith(" is not allowed"):
        return "port"
    return _BY_STATUS.get(deny.status, OTHER)


class EgressMetrics:
    """The proxy's counters. Every method is synchronous and swallows its own failures."""

    def __init__(self) -> None:
        self.registry = CollectorRegistry(auto_describe=True)
        self._decisions = Counter(
            DECISIONS_TOTAL,
            "Egress proxy answers by decision, status and reason class.",
            labelnames=("decision", "status", "reason_class"),
            registry=self.registry,
        )
        self._cap_hits = Counter(
            CAP_HITS_TOTAL,
            "Egress connection-cap refusals by scope.",
            labelnames=("scope",),
            registry=self.registry,
        )
        self._http_denied = Counter(
            HTTP_DENIED_TOTAL,
            "Requests refused inside a terminated tunnel, by http_rules reason.",
            labelnames=("reason",),
            registry=self.registry,
        )
        self._report_sends = Counter(
            REPORT_SENDS_TOTAL,
            "Egress report sends by the answer: acked, conflict, rejected or failed.",
            labelnames=("result",),
            registry=self.registry,
        )
        self._report_lost = Counter(
            REPORT_LOST_TOTAL,
            "Decisions the egress report client moved to its lost ledger.",
            registry=self.registry,
        )
        self._report_queue = Gauge(
            REPORT_QUEUE_ENTRIES, "Sandbox entries waiting to be reported.", registry=self.registry
        )
        self._report_reject_state = Gauge(
            REPORT_REJECT_STATE,
            "1 while the report client only probes after rejected reports.",
            registry=self.registry,
        )
        self.failures = 0

    def allowed(self) -> None:
        """Count a tunnel that was admitted (the 200 is about to be written)."""
        try:
            self._decisions.labels(ALLOW, STATUS_ALLOW, CLASS_ALLOWED).inc()
        except Exception as exc:
            self._failed(exc)

    def denied(self, deny: Deny) -> None:
        """Count a refusal; a connection-cap refusal is also counted by scope.

        A client that closed before a full request is a drop, not a refusal: it was never read,
        so a port probe or a hung-up client does not count as a ``malformed`` request.
        """
        try:
            if closed_early(deny):
                self._decisions.labels(DROP, STATUS_NONE, CLASS_DROP).inc()
                return
            reason_class = classify(deny)
            self._decisions.labels(DENY, status_label(deny.status), reason_class).inc()
            scope = CAP_SCOPES.get(reason_class)
            if scope is not None:
                self._cap_hits.labels(scope).inc()
        except Exception as exc:
            self._failed(exc)

    def http_denied(self, reason: str) -> None:
        """Count a request refused inside a terminated tunnel; another reason is skipped."""
        try:
            if reason in HTTP_DENIED_REASONS:
                self._http_denied.labels(reason).inc()
        except Exception as exc:
            self._failed(exc)

    def dropped(self, *, admitted: bool) -> None:
        """Count a connection that ended in an I/O error or timeout before any answer.

        With ``admitted`` (a tunnel was already open) the error is a tunnel ending, not a
        decision, so nothing is counted.
        """
        try:
            if not admitted:
                self._decisions.labels(DROP, STATUS_NONE, CLASS_DROP).inc()
        except Exception as exc:
            self._failed(exc)

    def report_sent(self, result: str) -> None:
        """Count one answer to a report; a result outside ``REPORT_RESULTS`` is skipped."""
        try:
            if result in REPORT_RESULTS:
                self._report_sends.labels(result).inc()
        except Exception as exc:
            self._failed(exc)

    def report_lost(self, decisions: int) -> None:
        """Count decisions the report client could not deliver per sandbox or at all."""
        try:
            if decisions > 0:
                self._report_lost.inc(decisions)
        except Exception as exc:
            self._failed(exc)

    def report_queue(self, entries: int) -> None:
        try:
            self._report_queue.set(entries)
        except Exception as exc:
            self._failed(exc)

    def report_reject_state(self, active: bool) -> None:
        try:
            self._report_reject_state.set(1 if active else 0)
        except Exception as exc:
            self._failed(exc)

    def value(self, name: str, labels: Mapping[str, str]) -> float:
        """The current value of one sample, ``0.0`` when it was never counted."""
        sample = self.registry.get_sample_value(name, dict(labels))
        return 0.0 if sample is None else sample

    def render(self) -> bytes:
        """The Prometheus text exposition of the catalog (``EGRESS_METRIC_NAMES``)."""
        return generate_latest(self.registry)

    def _failed(self, exc: Exception) -> None:
        self.failures += 1
        if self.failures == 1:
            _log.warning("egress metrics failed, counts are incomplete: %s", type(exc).__name__)

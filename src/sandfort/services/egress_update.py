"""PATCH rules for a sandbox's egress allowlist (docs/egress-v2-design.md section 3.4).

``plan_egress_update`` decides, for the sandbox as stored, whether a requested allowlist and
``egress_tls`` rules are refused (403, 409 or 422), change nothing (``None``) or replace the
stored values (docs/credential-injection-design.md section 4.4). It never
touches the driver: the new list is written to the database with the other PATCH fields and the
proxy converges within its cache window, so the 200 means the policy is stored, not applied.
The caller records ``EgressUpdate.note`` in the same unit of work as the write.
"""

from dataclasses import dataclass
from typing import Any

from sandfort.config import Settings
from sandfort.domain.egress_tls import EgressTlsRule, check_egress_tls, rules_to_json
from sandfort.domain.sandbox import Sandbox, check_egress_allowlist
from sandfort.errors import Forbidden, InvalidState, Unprocessable
from sandfort.services.sandbox_jobs import AuditNote

EGRESS_UPDATED_ACTION = "sandbox.egress_updated"
NETWORK_POLICY_MESSAGE = "network egress is disabled by operator policy"
NULL_REFUSED_MESSAGE = (
    "egress_allowlist cannot be removed from a sandbox, create a new sandbox for open egress"
)
TLS_NULL_REFUSED_MESSAGE = (
    "egress_tls cannot be removed from a sandbox, create a new sandbox without it"
)
NO_TLS_MESSAGE = (
    "the sandbox was created without egress_tls; create a new sandbox to use it, "
    "because the trust setup cannot be added after create"
)
LEGACY_RESET_MESSAGE = "reset the sandbox to upgrade its egress credential"
NO_ALLOWLIST_MESSAGE = (
    "the sandbox was created without an egress_allowlist; create a new sandbox to restrict egress"
)
BLOCKED_MESSAGE = (
    "the sandbox was created with an empty egress_allowlist (network blocked); "
    "create a new sandbox to allow hosts"
)


@dataclass(frozen=True, slots=True)
class EgressUpdate:
    """An effective allowlist change: the new list, the new generation and its audit row."""

    allowlist: tuple[str, ...]
    generation: int
    note: AuditNote
    egress_tls: tuple[EgressTlsRule, ...] | None = None


def plan_egress_update(
    current: Sandbox,
    entries: tuple[str, ...] | None,
    actor_id: str | None,
    settings: Settings,
    *,
    tls: tuple[EgressTlsRule, ...] | None = None,
) -> EgressUpdate | None:
    """The change that replaces ``current``'s allowlist and rules, or ``None`` (no-op).

    ``entries`` and ``tls`` are ``None`` when the request did not carry them: the stored value
    stays. Raises ``Forbidden`` under ``enforce_block_network``, ``InvalidState`` (409) when the
    sandbox cannot take an allowlist (none was set at create, the create stored an empty one, or
    the credential is a legacy v1 token) or was created without ``egress_tls`` while ``tls`` is
    sent, and ``Unprocessable`` when an entry or a rule is invalid, a stored rule included.
    """
    if settings.enforce_block_network:
        raise Forbidden(NETWORK_POLICY_MESSAGE)
    if tls is not None and current.egress_tls is None:
        raise InvalidState(NO_TLS_MESSAGE)
    stored = current.egress_allowlist
    if stored is None:
        raise InvalidState(NO_ALLOWLIST_MESSAGE)
    if not stored and current.network.block_all:
        raise InvalidState(BLOCKED_MESSAGE)
    if current.egress_policy_generation == 0:
        raise InvalidState(LEGACY_RESET_MESSAGE)
    new_entries = stored if entries is None else entries
    new_tls = current.egress_tls if tls is None else tls
    check_egress_allowlist(
        new_entries,
        current.network,
        settings.egress_allowlist_max_entries,
        Unprocessable,
        denied=settings.egress_denied_cidrs,
    )
    check_egress_tls(new_tls, new_entries, Unprocessable)
    if new_entries == stored and new_tls == current.egress_tls:
        return None
    generation = current.egress_policy_generation + 1
    details: dict[str, Any] = {
        "old_allowlist": list(stored),
        "new_allowlist": list(new_entries),
        "old_generation": current.egress_policy_generation,
        "new_generation": generation,
    }
    if new_tls != current.egress_tls:  # a string-only change keeps its row exactly as before
        details["old_egress_tls"] = rules_to_json(current.egress_tls)
        details["new_egress_tls"] = rules_to_json(new_tls)
    note = AuditNote(actor_id, EGRESS_UPDATED_ACTION, details)
    return EgressUpdate(new_entries, generation, note, new_tls)

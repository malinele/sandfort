"""The event types the product emits today, and how a webhook filter meets them.

One list for every consumer (the issue report and the webhook filter check). The frozen
``EventType`` catalog in ``domain/events.py`` also names types nothing emits (for example
``sandbox.auto_stopped``), so a filter is checked against this list, not against the catalog.
``EventPublisher.publish`` takes a plain string, so the issue event needs no enum member.
"""

from sandfort.domain.events import EventType
from sandfort.services.events import STATE_EVENTS

ISSUE_REPORTED_EVENT = "sandbox.issue_reported"

EMITTED_EVENT_TYPES: frozenset[str] = frozenset(
    {
        str(EventType.SANDBOX_CREATED),
        *(str(event) for event in STATE_EVENTS.values()),
        ISSUE_REPORTED_EVENT,
    }
)


def admits_any_emitted(pattern: str) -> bool:
    """True when the webhook filter ``pattern`` matches at least one emitted event type.

    The rule is the dispatcher's (``workers/webhook_dispatcher.matches``): ``*`` matches all,
    a name matches itself, and ``prefix.*`` matches every type that starts with ``prefix.``.
    """
    if pattern == "*" or pattern in EMITTED_EVENT_TYPES:
        return True
    if pattern.endswith(".*"):
        prefix = pattern[:-1]
        return any(event_type.startswith(prefix) for event_type in EMITTED_EVENT_TYPES)
    return False

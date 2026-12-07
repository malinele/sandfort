"""``/v1/webhooks/{endpoint_id}/deliveries``: delivery history and redelivery.

Part of the ``/v1/webhooks`` API. ``webhooks.py`` includes this router after its endpoint
routes, so the paths, the order and the operation ids are those of one module. Every route
needs the ``webhooks:write`` scope and a key without sandbox labels, and is org scoped.
"""

from dataclasses import dataclass
from typing import Annotated

from fastapi import APIRouter, Depends, Query

from sandfort.api.envelope import Envelope, ok
from sandfort.api.pagination import WEBHOOK_DELIVERIES, decode_cursor, encode_cursor
from sandfort.api.query_guard import KnownQuery, single_valued
from sandfort.api.routes.webhook_common import (
    Recorder,
    Uow,
    Writer,
    audit_endpoint,
    require_endpoint,
)
from sandfort.api.schemas.common import DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE, Meta
from sandfort.api.schemas.webhooks import DeliveryResponse, delivery_response
from sandfort.clock import SystemClock
from sandfort.db.models.webhooks import DeliveryState
from sandfort.db.repositories.ports import UnitOfWorkPort, WebhookDeliveryRecord
from sandfort.db.repositories.webhooks import delivery_queries
from sandfort.errors import InvalidState, NotFound
from sandfort.webhooks.delivery import redeliver as requeue

router = APIRouter()

DELIVERY_REDELIVERED = "webhook.redelivered"
REDELIVERABLE = (DeliveryState.FAILED.value, DeliveryState.DISABLED.value)
MAX_EVENT_TYPE_LENGTH = 64
SCAN_BATCH = MAX_PAGE_SIZE  # rows read per round when a filter has to skip some
SCAN_CAP = 10 * MAX_PAGE_SIZE  # rows a filtered list scans per request
_CLOCK = SystemClock()
ListOnce = Annotated[None, Depends(single_valued("event_type", "state", "cursor", "limit"))]


@dataclass(frozen=True, slots=True)
class DeliveryScan:
    """Deliveries that matched one filtered scan, and where an interrupted scan stopped."""

    rows: list[WebhookDeliveryRecord]
    resume_after: str | None  # last scanned id when the scan cap cut it short, else None


def _matches(delivery: WebhookDeliveryRecord, event_type: str | None, state: str | None) -> bool:
    return (event_type is None or delivery.event_type == event_type) and (
        state is None or delivery.state == state
    )


async def _matching(
    uow: UnitOfWorkPort,
    org_id: str,
    endpoint_id: str,
    after: str | None,
    want: int,
    event_type: str | None,
    state: str | None,
) -> DeliveryScan:
    """Up to ``want`` deliveries after ``after`` that match the filters, in id order.

    The delivery read has no filter of its own, so rows are read in batches and skipped here.
    At most ``SCAN_CAP`` rows are scanned per call; when that bound stops the scan early,
    ``resume_after`` is the id of the last scanned row so the client can continue from there.
    """
    batch = SCAN_BATCH if event_type is not None or state is not None else want
    found: list[WebhookDeliveryRecord] = []
    scanned = 0
    cursor = after
    while True:
        rows = await delivery_queries(uow).list_deliveries(
            org_id, endpoint_id, cursor=cursor, limit=batch
        )
        for row in rows:
            if _matches(row, event_type, state):
                found.append(row)
                if len(found) == want:
                    return DeliveryScan(found, None)
        scanned += len(rows)
        if len(rows) < batch:
            return DeliveryScan(found, None)
        cursor = rows[-1].id
        if scanned >= SCAN_CAP:
            return DeliveryScan(found, cursor)


@router.get("/{endpoint_id}/deliveries")
async def list_deliveries(
    endpoint_id: str,
    principal: Writer,
    uow: Uow,
    _known: KnownQuery,
    _once: ListOnce,
    event_type: Annotated[
        str | None,
        Query(
            min_length=1,
            max_length=MAX_EVENT_TYPE_LENGTH,
            description="Only deliveries of this event type, e.g. `sandbox.started`.",
        ),
    ] = None,
    state: Annotated[
        DeliveryState | None, Query(description="Only deliveries in this state.")
    ] = None,
    cursor: str | None = None,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)] = DEFAULT_PAGE_SIZE,
) -> Envelope[list[DeliveryResponse]]:
    """List the deliveries of an endpoint in id order, optionally by event type and state.

    A cursor is bound to this endpoint and to the ``event_type`` and ``state`` filters; one
    presented with another endpoint or other filters answers 422 naming the differing field.
    Rows written before the delivery detail migration carry no ``event_type`` and so never
    match that filter. The dispatcher fills it in when it loads such a delivery (a pending one
    that is due, whether it is then sent or parked); a pre-migration row that is already
    delivered, failed or parked stays without one until a redelivery makes it due again.
    The server scans at most ``10 x`` the max page size (``SCAN_CAP`` = 1000) rows per request;
    when a filter skips so many rows that the bound is reached first, the page may be short
    or empty and ``meta.next_cursor`` points at the last scanned row, so the client continues
    from the cursor until it is ``null``. A key with sandbox labels answers 403 ``FORBIDDEN``,
    because webhook endpoints are org-wide.
    """
    state_value = None if state is None else state.value
    bound = {"endpoint_id": endpoint_id, "event_type": event_type, "state": state_value}
    after = None if cursor is None else decode_cursor(cursor, bound, resource=WEBHOOK_DELIVERIES)
    async with uow:
        await require_endpoint(uow, principal.org_id, endpoint_id)
        # Fetch one extra match to learn whether another page exists.
        scan = await _matching(
            uow, principal.org_id, endpoint_id, after, limit + 1, event_type, state_value
        )
    page = scan.rows[:limit]
    last = scan.resume_after
    if last is None and len(scan.rows) > limit:
        last = page[-1].id
    next_cursor = None if last is None else encode_cursor(last, bound, resource=WEBHOOK_DELIVERIES)
    return ok([delivery_response(item) for item in page], meta=Meta(next_cursor=next_cursor))


@router.get("/{endpoint_id}/deliveries/{delivery_id}")
async def get_delivery(
    endpoint_id: str, delivery_id: str, principal: Writer, uow: Uow, _known: KnownQuery
) -> Envelope[DeliveryResponse]:
    """One delivery of an endpoint with its outcome and attempt history. A key with sandbox
    labels answers 403 ``FORBIDDEN``, because webhook endpoints are org-wide."""
    async with uow:
        await require_endpoint(uow, principal.org_id, endpoint_id)
        delivery = await delivery_queries(uow).get_delivery(
            principal.org_id, endpoint_id, delivery_id
        )
    if delivery is None:
        raise NotFound(f"webhook delivery {delivery_id} not found")
    return ok(delivery_response(delivery))


@router.post("/{endpoint_id}/deliveries/{delivery_id}/redeliver")
async def redeliver(
    endpoint_id: str, delivery_id: str, principal: Writer, uow: Uow, recorder: Recorder
) -> Envelope[DeliveryResponse]:
    """Requeue a dead (``failed``) or parked (``disabled``) delivery; a delivered one is final.

    A new cycle starts: attempts go back to 0 and the delivery is ``pending`` and due at once.
    ``next_attempt_at`` stays null: the API process clock never schedules a send (a worker
    whose clock is behind would delay it); the dispatcher stamps the time on its next attempt.
    The attempt history is kept and a ``redelivered`` entry naming the calling key is
    appended; the last status and the last error are cleared together. A key with sandbox
    labels answers 403 ``FORBIDDEN``, because webhook endpoints are org-wide.
    """
    async with uow:
        endpoint = await require_endpoint(uow, principal.org_id, endpoint_id)
        delivery = await delivery_queries(uow).get_delivery(
            principal.org_id, endpoint_id, delivery_id
        )
        if delivery is None:
            raise NotFound(f"webhook delivery {delivery_id} not found")
        if delivery.state not in REDELIVERABLE:
            raise InvalidState(
                f"delivery is {delivery.state}; only failed deliveries can be redelivered",
                details={"state": delivery.state},
            )
        if not endpoint.enabled:
            raise InvalidState("webhook endpoint is disabled; enable it first")
        requeued = requeue(delivery, actor_id=principal.key_id, now=_CLOCK.now())
        saved = await uow.webhooks.update_delivery_state(requeued)
        if saved is None:
            raise NotFound(f"webhook delivery {delivery_id} not found")
        details = {"delivery_id": delivery_id}
        await audit_endpoint(recorder, uow, principal, DELIVERY_REDELIVERED, endpoint_id, details)
        await uow.commit()
    return ok(delivery_response(saved))

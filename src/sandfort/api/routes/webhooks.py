"""``/v1/webhooks``: endpoint management, delivery history and redelivery.

Every route needs the ``webhooks:write`` scope and a key without sandbox labels, and is org
scoped. Endpoints are org-wide (one receives the events of every sandbox in the org), so a
label-scoped key gets 403 on every route, with one ``request.denied`` audit row. Another org's
endpoint is a 404. Endpoint URLs are vetted by the SSRF guard on create and on every URL change,
before the unit of work opens (the dispatcher vets again on each delivery attempt). The signing
secret is generated here, sealed with the configured ``SecretBox`` before it is stored, and
returned in plaintext by the create call only; apart from a rotation's new secret
(``webhook_rotate.py``, B78) no other route returns a secret. Without
``SANDFORT_WEBHOOK_SECRET_KEY`` the secret is stored as is, which the ``prod`` environment
refuses. Updating an endpoint seals a legacy plaintext secret when a key is configured.
``PATCH`` writes only the columns its body names (``endpoint_patches``), so a failure count or
an automatic disable the dispatcher commits between the PATCH's read and its write is kept, and
a re-enable resets the count only when the row is still disabled when the PATCH writes (B176,
B185, the PATCH side). The audit details describe the change against the row as PATCH read it.
``GET``, list and ``PATCH`` answers carry ``previous_secret_expires_at`` while a rotation window
is open and null otherwise (B170), read from the rotation columns of the same unit of work.

The delivery history and redelivery routes live in ``webhook_deliveries.py`` and are included
at the end of this router, and the dependencies both modules share are in ``webhook_common.py``.
"""

from dataclasses import replace
from datetime import datetime

from fastapi import APIRouter

from sandfort.api.envelope import Envelope, ok
from sandfort.api.query_guard import KnownQuery
from sandfort.api.routes.webhook_common import (
    WEBHOOKS_LABEL_SCOPED_MESSAGE as WEBHOOKS_LABEL_SCOPED_MESSAGE,  # re-exported
)
from sandfort.api.routes.webhook_common import (
    Config,
    Recorder,
    Uow,
    Writer,
    audit_endpoint,
    require_endpoint,
    secret_box_for,
)
from sandfort.api.routes.webhook_deliveries import router as deliveries_router
from sandfort.api.routes.webhook_rotate import router as rotate_router
from sandfort.api.schemas.webhooks import (
    CreateEndpointRequest,
    EndpointResponse,
    EndpointWithSecretResponse,
    UpdateEndpointRequest,
    created_endpoint_response,
    endpoint_response,
)
from sandfort.clock import SystemClock
from sandfort.db.repositories.ports import UnitOfWorkPort, WebhookEndpointRecord
from sandfort.db.repositories.webhook_endpoint_state import NO_ROTATION
from sandfort.db.repositories.webhooks import endpoint_patches, secret_rotations
from sandfort.errors import DnsUnavailable, NotFound, Unprocessable
from sandfort.ids import WEBHOOK, new_id
from sandfort.webhooks.secret_box import SecretBox
from sandfort.webhooks.signing import generate_secret
from sandfort.webhooks.ssrf import HostNotResolved, ResolverUnavailable, UrlRejected, vet_url

router = APIRouter(prefix="/v1/webhooks", tags=["webhooks"])

ENDPOINT_CREATED = "webhook.endpoint_created"
ENDPOINT_UPDATED = "webhook.endpoint_updated"
ENDPOINT_DELETED = "webhook.endpoint_deleted"
NOT_RESOLVED_REASON = "not_resolved"
DNS_UNAVAILABLE_MESSAGE = "could not verify the webhook host: DNS lookup failed; try again"
_CLOCK = SystemClock()


async def _admit(url: str) -> None:
    """Raise 422 unless the SSRF guard admits ``url``; 503 when the host could not be checked.

    Only a resolver answer of "no such host" is a 422 ``not_resolved``. A resolver that failed
    (after one retry in the guard) is no verdict on the URL: 503 ``DNS_UNAVAILABLE``.
    """
    try:
        await vet_url(url)
    except HostNotResolved as exc:
        raise Unprocessable(
            f"webhook url rejected: {exc}", details={"reason": NOT_RESOLVED_REASON}
        ) from None
    except UrlRejected as exc:
        raise Unprocessable(f"webhook url rejected: {exc}") from None
    except ResolverUnavailable:
        raise DnsUnavailable(DNS_UNAVAILABLE_MESSAGE) from None


@router.post("", status_code=201)
async def create_endpoint(
    body: CreateEndpointRequest, principal: Writer, uow: Uow, recorder: Recorder, config: Config
) -> Envelope[EndpointWithSecretResponse]:
    box = secret_box_for(config)
    await _admit(body.url)
    plaintext = generate_secret()
    endpoint = WebhookEndpointRecord(
        id=new_id(WEBHOOK),
        org_id=principal.org_id,
        url=body.url,
        secret=box.encrypt(plaintext),
        enabled=body.enabled,
        failure_count=0,
        event_types=list(body.event_types),
        created_at=_CLOCK.now(),
    )
    details = {"event_types": list(endpoint.event_types), "enabled": endpoint.enabled}
    async with uow:
        await uow.webhooks.add_endpoint(endpoint)
        await audit_endpoint(recorder, uow, principal, ENDPOINT_CREATED, endpoint.id, details)
        await uow.commit()
    return ok(created_endpoint_response(replace(endpoint, secret=plaintext)))


@router.get("")
async def list_endpoints(
    principal: Writer, uow: Uow, _known: KnownQuery
) -> Envelope[list[EndpointResponse]]:
    now = _CLOCK.now()
    async with uow:
        endpoints = await uow.webhooks.list_endpoints(principal.org_id)
        rotations = await secret_rotations(uow).rotations_of(principal.org_id)
    return ok(
        [
            endpoint_response(endpoint, rotations.get(endpoint.id, NO_ROTATION).open_until(now))
            for endpoint in endpoints
        ]
    )


@router.get("/{endpoint_id}")
async def get_endpoint(endpoint_id: str, principal: Writer, uow: Uow) -> Envelope[EndpointResponse]:
    async with uow:
        endpoint = await require_endpoint(uow, principal.org_id, endpoint_id)
        window_ends = await _window_end(uow, principal.org_id, endpoint_id)
    return ok(endpoint_response(endpoint, window_ends))


async def _window_end(uow: UnitOfWorkPort, org_id: str, endpoint_id: str) -> datetime | None:
    """The end of the endpoint's open rotation window, else None (B170)."""
    rotation = await secret_rotations(uow).rotation(org_id, endpoint_id)
    return (rotation or NO_ROTATION).open_until(_CLOCK.now())


def _changed_fields(current: WebhookEndpointRecord, updated: WebhookEndpointRecord) -> list[str]:
    """Names of the fields a PATCH changed. Values stay out: a URL may carry a credential."""
    names = ("enabled", "event_types", "url")
    return [name for name in names if getattr(current, name) != getattr(updated, name)]


@router.patch("/{endpoint_id}")
async def update_endpoint(
    endpoint_id: str,
    body: UpdateEndpointRequest,
    principal: Writer,
    uow: Uow,
    recorder: Recorder,
    config: Config,
) -> Envelope[EndpointResponse]:
    box = SecretBox(config.webhook_secret_key)
    if body.url is not None:
        await _admit(body.url)  # the lookup can take seconds: it runs before the transaction opens
    async with uow:
        current = await require_endpoint(uow, principal.org_id, endpoint_id)
        re_enabled = body.enabled is True and not current.enabled
        updated = replace(
            current,
            url=current.url if body.url is None else body.url,
            enabled=current.enabled if body.enabled is None else body.enabled,
            event_types=current.event_types if body.event_types is None else body.event_types,
        )
        written = await endpoint_patches(uow).patch_endpoint(
            principal.org_id,
            endpoint_id,
            secret=box.reseal(current.secret),  # lazy: a legacy plaintext secret is sealed here
            url=body.url,
            enabled=body.enabled,
            event_types=body.event_types,
        )
        saved = await uow.webhooks.get_endpoint(principal.org_id, endpoint_id)
        if not written or saved is None:
            raise NotFound(f"webhook endpoint {endpoint_id} not found")
        details = {
            "changed": _changed_fields(current, updated),
            "failure_count_reset": re_enabled and current.failure_count != 0,
        }
        await audit_endpoint(recorder, uow, principal, ENDPOINT_UPDATED, endpoint_id, details)
        window_ends = await _window_end(uow, principal.org_id, endpoint_id)
        await uow.commit()
    return ok(endpoint_response(saved, window_ends))


@router.delete("/{endpoint_id}")
async def delete_endpoint(
    endpoint_id: str, principal: Writer, uow: Uow, recorder: Recorder
) -> Envelope[EndpointResponse]:
    async with uow:
        endpoint = await require_endpoint(uow, principal.org_id, endpoint_id)
        if not await uow.webhooks.delete_endpoint(principal.org_id, endpoint_id):
            raise NotFound(f"webhook endpoint {endpoint_id} not found")
        await audit_endpoint(recorder, uow, principal, ENDPOINT_DELETED, endpoint_id, {})
        await uow.commit()
    return ok(endpoint_response(endpoint))


# Last, so the delivery routes follow the endpoint routes exactly as they did in one module, and
# the rotation route (B78) follows them.
router.include_router(deliveries_router)
router.include_router(rotate_router)

"""``POST /v1/webhooks/{endpoint_id}/rotate-secret``: replace the signing secret (B78).

Included by ``webhooks.py`` after the delivery routes, so it shares the ``/v1/webhooks`` prefix,
the ``webhooks:write`` scope and the refusal of a key with sandbox labels (403, one
``request.denied`` row). Another org's endpoint is a 404. The work is in
``services/webhook_rotation.py``; this module validates the body, runs the swap and the audit row
in one unit of work and returns the new secret, the only answer apart from create that does.
"""

from fastapi import APIRouter

from sandfort.api.envelope import Envelope, ok
from sandfort.api.routes.webhook_common import (
    Config,
    Recorder,
    Uow,
    Writer,
    audit_endpoint,
    require_endpoint,
    secret_box_for,
)
from sandfort.api.schemas.webhooks import (
    RotatedSecretResponse,
    RotateSecretRequest,
    rotated_secret_response,
)
from sandfort.clock import SystemClock
from sandfort.services.webhook_rotation import (
    SECRET_ROTATED,
    audit_details,
    rotate_endpoint_secret,
)

router = APIRouter()
_CLOCK = SystemClock()


@router.post("/{endpoint_id}/rotate-secret")
async def rotate_secret(
    endpoint_id: str,
    principal: Writer,
    uow: Uow,
    recorder: Recorder,
    config: Config,
    body: RotateSecretRequest | None = None,
) -> Envelope[RotatedSecretResponse]:
    """Replaces the endpoint's signing secret and returns the new one once.

    The replaced (previous) secret keeps signing for `expires_in_s` seconds (default 86400, at
    most 604800): until `previous_secret_expires_at` every delivery carries two `v1` entries in
    `webhook-signature`, the new secret's first, so a receiver that holds either secret
    verifies it. From that moment on only the new secret signs. `expires_in_s` 0 switches at
    once and keeps no previous secret. A rotation while a window is open replaces it: the
    secret in use becomes the previous one and the older one stops signing. No later answer
    returns the secret. An unknown endpoint, or one of another org, answers 404. A rotation
    that races another one answers 409 `CONFLICT` with reason `concurrent_update`; retry it.
    A key with sandbox labels answers 403 `FORBIDDEN`, because webhook endpoints are
    org-wide. Audited as `webhook.secret_rotated` without the secret.
    """
    request = body or RotateSecretRequest()
    box = secret_box_for(config)
    now = _CLOCK.now()
    async with uow:
        endpoint = await require_endpoint(uow, principal.org_id, endpoint_id)
        rotation = await rotate_endpoint_secret(
            uow, box, endpoint, expires_in_s=request.expires_in_s, now=now
        )
        details = audit_details(rotation, request.expires_in_s)
        await audit_endpoint(recorder, uow, principal, SECRET_ROTATED, endpoint_id, details)
        await uow.commit()
    return ok(
        rotated_secret_response(
            rotation.endpoint, rotation.secret, rotation.previous_secret_expires_at
        )
    )

"""Dependencies and helpers shared by the ``/v1/webhooks`` route modules.

``webhooks.py`` (endpoint management), ``webhook_deliveries.py`` (delivery history and
redelivery) and ``webhook_rotate.py`` (secret rotation) need the org-wide writer dependency, the
unit of work, recorder and settings annotations, the endpoint lookup, the endpoint audit row and
the secret box. They live here so no route module imports another.
"""

from typing import Annotated, Any

from fastapi import Depends

from sandfort.api.deps import get_audit_recorder, get_settings, get_uow
from sandfort.auth.label_scope import current_label_scope
from sandfort.auth.principal import Principal
from sandfort.auth.scopes import require_scopes
from sandfort.config import PROD_ENVIRONMENT, Settings
from sandfort.db.repositories.ports import UnitOfWorkPort, WebhookEndpointRecord
from sandfort.domain.events import ActorType
from sandfort.domain.org import Scope
from sandfort.errors import Forbidden, InternalError, NotFound
from sandfort.services.audit import AuditRecorder
from sandfort.webhooks.secret_box import SecretBox

WEBHOOKS_LABEL_SCOPED_MESSAGE = (
    "webhook endpoints are org-wide, use an API key without sandbox labels"
)


async def org_wide_writer(
    principal: Annotated[Principal, Depends(require_scopes(Scope.WEBHOOKS_WRITE))],
) -> Principal:
    """The principal, unless its key is limited to some sandboxes by labels (403)."""
    # Endpoints and their deliveries are org-wide: an endpoint receives the events of every
    # sandbox in the org, so a key limited to some sandboxes must not read or change them.
    if current_label_scope() is not None:
        raise Forbidden(WEBHOOKS_LABEL_SCOPED_MESSAGE)
    return principal


Writer = Annotated[Principal, Depends(org_wide_writer)]
Uow = Annotated[UnitOfWorkPort, Depends(get_uow)]
Recorder = Annotated[AuditRecorder, Depends(get_audit_recorder)]
Config = Annotated[Settings, Depends(get_settings)]


def secret_box_for(settings: Settings) -> SecretBox:
    """The box for the configured key; ``prod`` refuses to store a secret without one."""
    box = SecretBox(settings.webhook_secret_key)
    if settings.environment == PROD_ENVIRONMENT and not box.enabled:
        raise InternalError("SANDFORT_WEBHOOK_SECRET_KEY is required in the prod environment")
    return box


async def audit_endpoint(
    recorder: AuditRecorder,
    uow: UnitOfWorkPort,
    principal: Principal,
    action: str,
    endpoint_id: str,
    details: dict[str, Any],
) -> None:
    await recorder.record(
        uow,
        org_id=principal.org_id,
        actor_type=ActorType.API_KEY,
        actor_id=principal.key_id,
        action=action,
        target_type="webhook_endpoint",
        target_id=endpoint_id,
        details=details,
    )


async def require_endpoint(
    uow: UnitOfWorkPort, org_id: str, endpoint_id: str
) -> WebhookEndpointRecord:
    endpoint = await uow.webhooks.get_endpoint(org_id, endpoint_id)
    if endpoint is None:
        raise NotFound(f"webhook endpoint {endpoint_id} not found")
    return endpoint

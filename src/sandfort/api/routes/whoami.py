"""``GET /v1/auth/whoami``: the caller's org id, key id and scopes.

Any valid key may read it, an ``audit:read``-only key included, so the audit facades of the SDKs
can default ``expected_org_id`` to the caller's own org when they check a signed export offline.
A query parameter answers 422, as on every guarded GET route. It reads nothing but the
authenticated principal: no database query beyond authentication, and
no audit row (a read of the caller's own credentials, like a failed authentication, is not
recorded).
"""

from typing import Annotated

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from sandfort.api.envelope import Envelope, ok
from sandfort.api.query_guard import KnownQuery
from sandfort.auth.authenticate import authenticate
from sandfort.auth.principal import Principal

router = APIRouter(prefix="/v1/auth", tags=["auth"])

Caller = Annotated[Principal, Depends(authenticate)]

DESCRIPTION = (
    "The org, key id and scopes of the key that makes the call. Any valid key may call it, "
    "an `audit:read`-only key included, and no audit row is written. The audit facades of "
    "the SDKs read `org_id` here to default the expected org of an offline export check. "
    "For a user session token `key_id` is the session's id."
)


class WhoamiResponse(BaseModel):
    org_id: str = Field(description="The org the key belongs to.")
    key_id: str = Field(description="The id of the key (or user session) that made the call.")
    scopes: list[str] = Field(description="The key's scopes, sorted.")


@router.get("/whoami", description=DESCRIPTION)
async def whoami(principal: Caller, _known: KnownQuery) -> Envelope[WhoamiResponse]:
    return ok(
        WhoamiResponse(
            org_id=principal.org_id,
            key_id=principal.key_id,
            scopes=sorted(scope.value for scope in principal.scopes),
        )
    )

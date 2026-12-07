"""Narrow writes and reads of the ``webhook_endpoints`` row that the frozen port does not carry.

``SqlWebhookRepository`` mixes ``EndpointStateQueries`` in. Callers reach the methods through
``endpoint_health``, ``endpoint_patches`` and ``secret_rotations`` in ``webhooks.py``.

* ``reset_failure_count`` and ``count_failure`` (B176, B185) are the dispatcher's only endpoint
  writes. Each touches the failure count and, at the threshold, ``enabled`` alone, and reads
  nothing first, so a PATCH of ``url``, ``enabled`` or ``event_types`` that commits while an
  attempt runs is never written back over. The count is incremented in SQL, so a re-enable that
  reset it meanwhile is counted from. ``count_failure`` reports ``disabled`` only when its own
  conditional UPDATE switched an enabled endpoint off, so an operator's disable is never
  audited as an automatic one.
* ``patch_endpoint`` (B176, B185, the PATCH side) is the PATCH route's write. It sets only the
  columns the body names and reads nothing first, so a failure count or an automatic disable
  that the dispatcher commits between the PATCH's read and its write is kept. A re-enable
  resets the count only when the row is still disabled at the moment of the write, decided in
  SQL. ``secret`` goes through ``stored_secret``: a stored plaintext secret is sealed, any other
  secret is kept, so a stale read cannot undo a rotation.
* ``clear_expired_previous_secrets`` (B184) is the sweep of the gc and the dispatcher. It clears
  both rotation columns of every row whose window ended at or before ``now``, in every org, and
  never touches ``secret``, so the compare-and-swap of a rotation is unchanged. A rotation that
  opens a new window moves ``previous_secret_expires_at`` past ``now``, so a sweep racing it
  leaves that row alone.
* ``rotations_of`` (B170) reads the rotation columns of all endpoints of one org at once.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol

from sqlalchemy import ColumnElement, case, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import InstrumentedAttribute

from sandfort.db.models.webhooks import WebhookEndpointRow
from sandfort.db.support import as_utc, opt_utc, rowcount

# ``webhooks.secret_box.SECRET_MARKER``: the db layer may not import the webhooks layer.
SEALED_PREFIX = "enc1:"


def stored_secret(given: str) -> ColumnElement[str] | InstrumentedAttribute[str]:
    """The ``secret`` value an endpoint update writes: a seal of a plaintext secret, or no change.

    A sealed ``given`` replaces a stored plaintext secret only (the lazy reseal of PATCH). Any
    other write keeps the stored secret, so a record read before a rotation cannot undo it.
    """
    stored = WebhookEndpointRow.secret
    if not given.startswith(SEALED_PREFIX):
        return stored
    return case((stored.startswith(SEALED_PREFIX, autoescape=True), stored), else_=given)


@dataclass(frozen=True, slots=True)
class SecretRotation:
    """The rotation columns of one endpoint row; both ``None`` when no window was opened."""

    previous_secret: str | None
    previous_secret_expires_at: datetime | None

    def open_secret(self, now: datetime) -> str | None:
        """The previous secret while its window is open (strictly before its end), else None."""
        ends = self.previous_secret_expires_at
        if self.previous_secret is None or ends is None or as_utc(now) >= ends:
            return None
        return self.previous_secret

    def open_until(self, now: datetime) -> datetime | None:
        """The end of the window while it is open at ``now``, else None (B170)."""
        return None if self.open_secret(now) is None else self.previous_secret_expires_at


NO_ROTATION = SecretRotation(None, None)


@dataclass(frozen=True, slots=True)
class FailureCount:
    failure_count: int  # the stored count after this failure
    disabled: bool  # this call switched the endpoint off (it was enabled and hit the threshold)


class EndpointStateQueries:
    _session: AsyncSession

    async def reset_failure_count(self, org_id: str, endpoint_id: str) -> None:
        """Set the failure count to 0 after a success; no write when it is already 0."""
        await self._session.execute(
            update(WebhookEndpointRow)
            .where(
                WebhookEndpointRow.org_id == org_id,
                WebhookEndpointRow.id == endpoint_id,
                WebhookEndpointRow.failure_count != 0,
            )
            .values(failure_count=0)
            .execution_options(synchronize_session=False)
        )

    async def count_failure(
        self, org_id: str, endpoint_id: str, *, disable_at: int
    ) -> FailureCount | None:
        """Add one failure; switch an enabled endpoint off once the count reaches ``disable_at``.

        ``None`` when the endpoint is gone.
        """
        scope = (WebhookEndpointRow.org_id == org_id, WebhookEndpointRow.id == endpoint_id)
        bumped = await self._session.execute(
            update(WebhookEndpointRow)
            .where(*scope)
            .values(failure_count=WebhookEndpointRow.failure_count + 1)
            .returning(WebhookEndpointRow.failure_count)
            .execution_options(synchronize_session=False)
        )
        count = bumped.scalar_one_or_none()
        if count is None:
            return None
        if count < disable_at:
            return FailureCount(count, disabled=False)
        switched = await self._session.execute(
            update(WebhookEndpointRow)
            .where(*scope, WebhookEndpointRow.enabled.is_(True))
            .values(enabled=False)
            .execution_options(synchronize_session=False)
        )
        return FailureCount(count, disabled=rowcount(switched) > 0)

    async def patch_endpoint(
        self,
        org_id: str,
        endpoint_id: str,
        *,
        secret: str,
        url: str | None = None,
        enabled: bool | None = None,
        event_types: Sequence[str] | None = None,
    ) -> bool:
        """Write the columns a PATCH names (``None`` keeps a column); False when there is no row."""
        row = WebhookEndpointRow
        values: dict[str, Any] = {"secret": stored_secret(secret)}
        if url is not None:
            values["url"] = url
        if event_types is not None:
            values["event_types"] = list(event_types)
        if enabled is not None:
            values["enabled"] = enabled
        if enabled is True:  # a re-enable of a row that is disabled now starts a fresh count
            values["failure_count"] = case((row.enabled.is_(False), 0), else_=row.failure_count)
        result = await self._session.execute(
            update(row)
            .where(row.org_id == org_id, row.id == endpoint_id)
            .values(values)
            .execution_options(synchronize_session=False)
        )
        return rowcount(result) > 0

    async def clear_expired_previous_secrets(self, now: datetime) -> int:
        """Clear the rotation columns of every row whose window ended by ``now``; the count."""
        ends = WebhookEndpointRow.previous_secret_expires_at
        result = await self._session.execute(
            update(WebhookEndpointRow)
            .where(ends.is_not(None), ends <= as_utc(now))
            .values(previous_secret=None, previous_secret_expires_at=None)
            .execution_options(synchronize_session=False)
        )
        return rowcount(result)

    async def rotations_of(self, org_id: str) -> Mapping[str, SecretRotation]:
        """The rotation columns of every endpoint of ``org_id``, by endpoint id."""
        stmt = select(
            WebhookEndpointRow.id,
            WebhookEndpointRow.previous_secret,
            WebhookEndpointRow.previous_secret_expires_at,
        ).where(WebhookEndpointRow.org_id == org_id)
        rows = (await self._session.execute(stmt)).all()
        return {row[0]: SecretRotation(row[1], opt_utc(row[2])) for row in rows}


class EndpointHealth(Protocol):
    async def reset_failure_count(self, org_id: str, endpoint_id: str) -> None: ...

    async def count_failure(
        self, org_id: str, endpoint_id: str, *, disable_at: int
    ) -> FailureCount | None: ...

    async def clear_expired_previous_secrets(self, now: datetime) -> int: ...


class EndpointPatches(Protocol):
    async def patch_endpoint(
        self,
        org_id: str,
        endpoint_id: str,
        *,
        secret: str,
        url: str | None = None,
        enabled: bool | None = None,
        event_types: Sequence[str] | None = None,
    ) -> bool: ...

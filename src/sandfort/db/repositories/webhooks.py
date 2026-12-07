"""SQLAlchemy ``WebhookRepository``.

* endpoint methods are org scoped in SQL; a cross-org read or write yields ``None``/``False``.
* ``secret`` is persisted exactly as given; this layer neither encrypts nor decrypts. The
  caller seals it with ``webhooks.secret_box.SecretBox`` (``enc1:`` + fernet token) when
  ``SANDFORT_WEBHOOK_SECRET_KEY`` is set, so a row may hold either that sealed form or legacy
  plaintext written before a key existed. The dispatcher unseals it right before signing.
* ``record_delivery`` raises ``Conflict`` for a second row with the same (endpoint, event).
* ``due_deliveries`` is a system path: ``pending`` rows whose ``next_attempt_at`` is ``NULL``
  or not after ``now``, oldest first.
* ``update_delivery_state`` persists state, attempts, next_attempt_at, last_status, updated_at
  and the delivery detail (event_type, payload_sha256, last_error, attempt_history) of the given
  record; ``None`` when the delivery does not exist.

The delivery reads the API needs (``list_deliveries``, ``get_delivery``) live on the SQL class
and are reached through ``delivery_queries`` because the frozen port does not carry them.

Secret rotation (B78) is reached the same way, through ``secret_rotations``. ``rotate_secret``
is a compare-and-swap on the current secret, so two rotations that read the same secret cannot
both win. ``previous_secret`` is the replaced secret while its window is open (strictly before
``previous_secret_expires_at``), else ``None``. ``endpoint_with_rotation`` (B183) returns the
endpoint and its rotation columns from one SELECT of one row, so a signer never pairs the
secret of one moment with the previous secret of another. ``update_endpoint`` never replaces a
secret with another one: it only seals a plaintext secret (a sealed value for a stored
plaintext one) and otherwise keeps the stored value, so a stale record cannot put an old secret
back. The dispatcher's failure count writes and the sweep of expired previous secrets are in
``webhook_endpoint_state.py`` and reached through ``endpoint_health``, the narrow PATCH write
through ``endpoint_patches``.
"""

from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Protocol

from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from sandfort.db.models.webhooks import DeliveryState, WebhookDeliveryRow, WebhookEndpointRow
from sandfort.db.repositories.ports import (
    UnitOfWorkPort,
    WebhookDeliveryRecord,
    WebhookEndpointRecord,
)
from sandfort.db.repositories.webhook_endpoint_state import (
    NO_ROTATION,
    EndpointHealth,
    EndpointPatches,
    EndpointStateQueries,
    SecretRotation,
    stored_secret,
)
from sandfort.db.support import as_utc, flush_or_conflict, opt_utc, rowcount
from sandfort.errors import InternalError

MAX_BATCH_SIZE = 500


def _endpoint(row: WebhookEndpointRow) -> WebhookEndpointRecord:
    return WebhookEndpointRecord(
        id=row.id,
        org_id=row.org_id,
        url=row.url,
        secret=row.secret,
        enabled=row.enabled,
        failure_count=row.failure_count,
        event_types=list(row.event_types),
        created_at=as_utc(row.created_at),
    )


def _delivery(row: WebhookDeliveryRow) -> WebhookDeliveryRecord:
    return WebhookDeliveryRecord(
        id=row.id,
        endpoint_id=row.endpoint_id,
        event_id=row.event_id,
        state=row.state,
        attempts=row.attempts,
        next_attempt_at=opt_utc(row.next_attempt_at),
        last_status=row.last_status,
        created_at=as_utc(row.created_at),
        updated_at=as_utc(row.updated_at),
        event_type=row.event_type,
        payload_sha256=row.payload_sha256,
        last_error=row.last_error,
        attempt_history=tuple(row.attempt_history or ()),
    )


class SqlWebhookRepository(EndpointStateQueries):
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def add_endpoint(self, endpoint: WebhookEndpointRecord) -> None:
        self._session.add(
            WebhookEndpointRow(
                id=endpoint.id,
                org_id=endpoint.org_id,
                url=endpoint.url,
                secret=endpoint.secret,
                enabled=endpoint.enabled,
                failure_count=endpoint.failure_count,
                event_types=list(endpoint.event_types),
                created_at=as_utc(endpoint.created_at),
            )
        )
        await flush_or_conflict(
            self._session, "webhook endpoint id already exists, or its org does not exist"
        )

    async def _endpoint_row(self, org_id: str, endpoint_id: str) -> WebhookEndpointRow | None:
        stmt = (
            select(WebhookEndpointRow)
            .where(WebhookEndpointRow.org_id == org_id, WebhookEndpointRow.id == endpoint_id)
            .execution_options(populate_existing=True)
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def get_endpoint(self, org_id: str, endpoint_id: str) -> WebhookEndpointRecord | None:
        row = await self._endpoint_row(org_id, endpoint_id)
        return None if row is None else _endpoint(row)

    async def endpoint_with_rotation(
        self, org_id: str, endpoint_id: str
    ) -> tuple[WebhookEndpointRecord, SecretRotation] | None:
        """The endpoint and its rotation columns, both from one read of one row (B183)."""
        row = await self._endpoint_row(org_id, endpoint_id)
        if row is None:
            return None
        rotation = SecretRotation(row.previous_secret, opt_utc(row.previous_secret_expires_at))
        return _endpoint(row), rotation

    async def list_endpoints(self, org_id: str) -> Sequence[WebhookEndpointRecord]:
        stmt = (
            select(WebhookEndpointRow)
            .where(WebhookEndpointRow.org_id == org_id)
            .order_by(WebhookEndpointRow.id)
            .execution_options(populate_existing=True)
        )
        rows = (await self._session.execute(stmt)).scalars().all()
        return [_endpoint(row) for row in rows]

    async def update_endpoint(
        self, org_id: str, endpoint: WebhookEndpointRecord
    ) -> WebhookEndpointRecord | None:
        stmt = (
            update(WebhookEndpointRow)
            .where(WebhookEndpointRow.org_id == org_id, WebhookEndpointRow.id == endpoint.id)
            .values(
                url=endpoint.url,
                secret=stored_secret(endpoint.secret),
                enabled=endpoint.enabled,
                failure_count=endpoint.failure_count,
                event_types=list(endpoint.event_types),
            )
            .execution_options(synchronize_session=False)
        )
        if rowcount(await self._session.execute(stmt)) == 0:
            return None
        return await self.get_endpoint(org_id, endpoint.id)

    async def delete_endpoint(self, org_id: str, endpoint_id: str) -> bool:
        if await self.get_endpoint(org_id, endpoint_id) is None:
            return False
        await self._session.execute(
            delete(WebhookDeliveryRow)
            .where(WebhookDeliveryRow.endpoint_id == endpoint_id)
            .execution_options(synchronize_session=False)
        )
        result = await self._session.execute(
            delete(WebhookEndpointRow)
            .where(WebhookEndpointRow.org_id == org_id, WebhookEndpointRow.id == endpoint_id)
            .execution_options(synchronize_session=False)
        )
        return rowcount(result) > 0

    async def record_delivery(self, delivery: WebhookDeliveryRecord) -> None:
        self._session.add(
            WebhookDeliveryRow(
                id=delivery.id,
                endpoint_id=delivery.endpoint_id,
                event_id=delivery.event_id,
                state=delivery.state,
                attempts=delivery.attempts,
                next_attempt_at=opt_utc(delivery.next_attempt_at),
                last_status=delivery.last_status,
                created_at=as_utc(delivery.created_at),
                updated_at=as_utc(delivery.updated_at),
                event_type=delivery.event_type,
                payload_sha256=delivery.payload_sha256,
                last_error=delivery.last_error,
                attempt_history=[dict(entry) for entry in delivery.attempt_history],
            )
        )
        await flush_or_conflict(
            self._session, "delivery already exists for this endpoint and event"
        )

    async def due_deliveries(
        self, now: datetime, *, limit: int = 100
    ) -> Sequence[WebhookDeliveryRecord]:
        stmt = (
            select(WebhookDeliveryRow)
            .where(
                WebhookDeliveryRow.state == DeliveryState.PENDING.value,
                (WebhookDeliveryRow.next_attempt_at.is_(None))
                | (WebhookDeliveryRow.next_attempt_at <= as_utc(now)),
            )
            .order_by(WebhookDeliveryRow.created_at, WebhookDeliveryRow.id)
            .limit(max(1, min(limit, MAX_BATCH_SIZE)))
            .execution_options(populate_existing=True)
        )
        rows = (await self._session.execute(stmt)).scalars().all()
        return [_delivery(row) for row in rows]

    async def update_delivery_state(
        self, delivery: WebhookDeliveryRecord
    ) -> WebhookDeliveryRecord | None:
        stmt = (
            update(WebhookDeliveryRow)
            .where(WebhookDeliveryRow.id == delivery.id)
            .values(
                state=delivery.state,
                attempts=delivery.attempts,
                next_attempt_at=opt_utc(delivery.next_attempt_at),
                last_status=delivery.last_status,
                updated_at=as_utc(delivery.updated_at),
                event_type=delivery.event_type,
                payload_sha256=delivery.payload_sha256,
                last_error=delivery.last_error,
                attempt_history=[dict(entry) for entry in delivery.attempt_history],
            )
            .execution_options(synchronize_session=False)
        )
        if rowcount(await self._session.execute(stmt)) == 0:
            return None
        return await self._get_delivery(delivery.id)

    async def rotation(self, org_id: str, endpoint_id: str) -> SecretRotation | None:
        """The rotation columns of an endpoint of ``org_id``; ``None`` when there is none."""
        stmt = select(
            WebhookEndpointRow.previous_secret, WebhookEndpointRow.previous_secret_expires_at
        ).where(WebhookEndpointRow.org_id == org_id, WebhookEndpointRow.id == endpoint_id)
        row = (await self._session.execute(stmt)).one_or_none()
        return None if row is None else SecretRotation(row[0], opt_utc(row[1]))

    async def previous_secret(self, org_id: str, endpoint_id: str, now: datetime) -> str | None:
        """The stored previous secret while its window is open at ``now``, else ``None``."""
        return (await self.rotation(org_id, endpoint_id) or NO_ROTATION).open_secret(now)

    async def rotate_secret(
        self,
        org_id: str,
        endpoint_id: str,
        *,
        expected_secret: str,
        secret: str,
        previous_secret: str | None,
        previous_secret_expires_at: datetime | None,
    ) -> bool:
        """Swap in ``secret`` and the window if the stored secret is still ``expected_secret``."""
        stmt = (
            update(WebhookEndpointRow)
            .where(
                WebhookEndpointRow.org_id == org_id,
                WebhookEndpointRow.id == endpoint_id,
                WebhookEndpointRow.secret == expected_secret,
            )
            .values(
                secret=secret,
                previous_secret=previous_secret,
                previous_secret_expires_at=opt_utc(previous_secret_expires_at),
            )
            .execution_options(synchronize_session=False)
        )
        return rowcount(await self._session.execute(stmt)) > 0

    async def list_deliveries(
        self, org_id: str, endpoint_id: str, *, cursor: str | None = None, limit: int = 50
    ) -> Sequence[WebhookDeliveryRecord]:
        """Deliveries of an endpoint of ``org_id`` in id order after ``cursor``."""
        stmt = (
            select(WebhookDeliveryRow)
            .join(WebhookEndpointRow, WebhookEndpointRow.id == WebhookDeliveryRow.endpoint_id)
            .where(WebhookEndpointRow.org_id == org_id, WebhookEndpointRow.id == endpoint_id)
        )
        if cursor is not None:
            stmt = stmt.where(WebhookDeliveryRow.id > cursor)
        stmt = (
            stmt.order_by(WebhookDeliveryRow.id)
            .limit(max(1, min(limit, MAX_BATCH_SIZE)))
            .execution_options(populate_existing=True)
        )
        rows = (await self._session.execute(stmt)).scalars().all()
        return [_delivery(row) for row in rows]

    async def get_delivery(
        self, org_id: str, endpoint_id: str, delivery_id: str
    ) -> WebhookDeliveryRecord | None:
        found = await self._get_delivery(delivery_id)
        if found is None or found.endpoint_id != endpoint_id:
            return None
        if await self.get_endpoint(org_id, endpoint_id) is None:
            return None
        return found

    async def _get_delivery(self, delivery_id: str) -> WebhookDeliveryRecord | None:
        stmt = (
            select(WebhookDeliveryRow)
            .where(WebhookDeliveryRow.id == delivery_id)
            .execution_options(populate_existing=True)
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return None if row is None else _delivery(row)


class DeliveryQueries(Protocol):
    async def list_deliveries(
        self, org_id: str, endpoint_id: str, *, cursor: str | None = None, limit: int = 50
    ) -> Sequence[WebhookDeliveryRecord]: ...

    async def get_delivery(
        self, org_id: str, endpoint_id: str, delivery_id: str
    ) -> WebhookDeliveryRecord | None: ...


_MAX_WRAPPER_DEPTH = 8


def _unwrapped(repository: object) -> object:
    """Follow the public ``wrapped`` attribute of decorators down to the repository they wrap."""
    for _ in range(_MAX_WRAPPER_DEPTH):
        if isinstance(repository, SqlWebhookRepository):
            break
        inner = getattr(repository, "wrapped", None)
        if inner is None:
            break
        repository = inner
    return repository


def _sql_repository(uow: UnitOfWorkPort, what: str) -> SqlWebhookRepository:
    repository = _unwrapped(uow.webhooks)
    if not isinstance(repository, SqlWebhookRepository):
        raise InternalError(f"webhook repository does not support {what}")
    return repository


def delivery_queries(uow: UnitOfWorkPort) -> DeliveryQueries:
    """The delivery reads of the SQL repository (the frozen port only writes and polls).

    A decorator around the repository (for example the metering one) is looked through.
    """
    return _sql_repository(uow, "delivery queries")


class SecretRotations(Protocol):
    async def rotation(self, org_id: str, endpoint_id: str) -> SecretRotation | None: ...

    async def rotations_of(self, org_id: str) -> Mapping[str, SecretRotation]: ...

    async def endpoint_with_rotation(
        self, org_id: str, endpoint_id: str
    ) -> tuple[WebhookEndpointRecord, SecretRotation] | None: ...

    async def previous_secret(
        self, org_id: str, endpoint_id: str, now: datetime
    ) -> str | None: ...

    async def rotate_secret(
        self,
        org_id: str,
        endpoint_id: str,
        *,
        expected_secret: str,
        secret: str,
        previous_secret: str | None,
        previous_secret_expires_at: datetime | None,
    ) -> bool: ...


def secret_rotations(uow: UnitOfWorkPort) -> SecretRotations:
    """The secret rotation methods of the SQL repository (the frozen port does not carry them)."""
    return _sql_repository(uow, "secret rotation")


def endpoint_health(uow: UnitOfWorkPort) -> EndpointHealth:
    """The failure count writes and the expired secret sweep (B176, B184, B185)."""
    return _sql_repository(uow, "endpoint health writes")


def endpoint_patches(uow: UnitOfWorkPort) -> EndpointPatches:
    """The PATCH write of only the named columns (B176, B185, the PATCH side)."""
    return _sql_repository(uow, "endpoint patches")

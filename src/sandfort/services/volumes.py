"""Volume orchestration: create, get/list with size sampling, delete guarded by mounts.

Driver calls never run inside an open transaction (intent first, then act, architecture D4).
Creating persists the row first, then creates the provider volume; when the provider refuses,
the row is removed again and the failure is audited. Reads refresh ``sampled_size_bytes``
from the driver's inspect when it reports a size cheaply; a failed inspect never fails a read.
Deleting refuses while any non-deleted sandbox in the org records a mount of the volume,
otherwise marks the row ``deleting``, removes the provider volume best-effort and deletes it.

Volumes carry user labels. A label-scoped key creating a volume gets its scope merged into
the labels, and its list, get and delete reach only volumes carrying the scope (any other is
not found). The in-use scan on delete reads the unscoped sandbox view, so a sandbox outside
the scope still blocks the delete. A list filter key outside ``LABEL_FILTER_KEY`` is a 422.

Mount constants, mount resolution and the size-limit rules live in ``services.volume_mounts``,
and the in-use and listing helpers in ``services.volume_conflicts`` (B123). Both are re-exported
here, so ``services.volumes`` stays the one import point.
"""

import logging
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from typing import Any

from sandfort.auth.label_scope import (
    current_label_scope,
    current_shared_volume_labels,
    matches,
)
from sandfort.clock import Clock
from sandfort.db.repositories.ports import UnitOfWorkPort
from sandfort.domain.events import ActorType, AuditOutcome
from sandfort.domain.volume import Volume, VolumeState
from sandfort.drivers.base import NamedVolumeDriver, SandboxDriver
from sandfort.drivers.errors import DriverError, DriverUnsupported
from sandfort.errors import NotFound
from sandfort.ids import new_volume_id
from sandfort.services.audit import AuditRecorder
from sandfort.services.label_scope import (
    merge_scope,
    shared_delete_refusal,
    shared_publish_refusal,
    shared_transfer_refusal,
)
from sandfort.services.volume_conflicts import (
    MOUNT_SCAN_PAGE,
    _list_filters,
    _list_matching,
    in_use_conflict,
    mounting_sandboxes,
)
from sandfort.services.volume_limit import (
    DEFAULT_SAMPLE_INTERVAL_S,
    NO_LIMIT,
    MountGuard,
    with_reported_limit,
)
from sandfort.services.volume_mounts import (
    FORBIDDEN_MOUNT_ROOTS,
    MAX_MOUNT_PATH_LENGTH,
    MAX_MOUNTS,
    MOUNT_REQUESTS_LABEL,
    MOUNTS_LABEL,
    PROVIDER_PREFIX,
    RESERVED_LABEL_PREFIX,
    RESTORE_UNRECOVERED,
    MountRequest,
    VolumeMount,
    decode_mounts,
    encode_mount_requests,
    encode_mounts,
    is_reserved_label,
    mount_scopes,
    provider_volume_name,
    refuse_label_scoped_mounts,
    resolve_mounts,
    take_mount_requests,
    unrecovered_restore_conflict,
    user_labels,
    validate_mount_requests,
)

logger = logging.getLogger(__name__)

TARGET_TYPE = "volume"
RESTORE_ACTION = "volume.restore"
ORG_ID_LABEL = f"{RESERVED_LABEL_PREFIX}org_id"
VOLUME_ID_LABEL = f"{RESERVED_LABEL_PREFIX}volume_id"

# Names moved out of this module (B123) that other modules still import from here.
# fmt: off
__all__ = [
    "FORBIDDEN_MOUNT_ROOTS", "MAX_MOUNTS", "MAX_MOUNT_PATH_LENGTH", "MOUNTS_LABEL",
    "MOUNT_REQUESTS_LABEL", "MOUNT_SCAN_PAGE", "ORG_ID_LABEL", "PROVIDER_PREFIX",
    "RESERVED_LABEL_PREFIX", "RESTORE_ACTION", "RESTORE_UNRECOVERED", "TARGET_TYPE",
    "VOLUME_ID_LABEL", "MountRequest", "VolumeMount", "VolumeService", "decode_mounts",
    "encode_mount_requests", "encode_mounts", "in_use_conflict", "is_reserved_label",
    "mount_scopes", "mounting_sandboxes", "provider_volume_name", "refuse_label_scoped_mounts",
    "resolve_mounts", "take_mount_requests", "unrecovered_restore_conflict", "user_labels",
    "validate_mount_requests",
]
# fmt: on


class VolumeService:
    def __init__(
        self,
        uow_factory: Callable[[], UnitOfWorkPort],
        driver: SandboxDriver,
        clock: Clock,
        audit: AuditRecorder | None = None,
        *,
        max_bytes: int = NO_LIMIT,
        sample_interval_s: int = DEFAULT_SAMPLE_INTERVAL_S,
    ) -> None:
        self._uow_factory = uow_factory
        self._driver = driver
        self._clock = clock
        self._audit = audit or AuditRecorder(clock)
        self._guard = MountGuard(max_bytes, sample_interval_s, clock, self._inspect)

    @property
    def guard(self) -> MountGuard:
        """This service's own mount guard (the sandbox service samples through it)."""
        return self._guard

    @property
    def max_bytes(self) -> int | None:
        """The size limit this service enforces; ``None`` when there is none."""
        return self._guard.max_bytes

    # -- hooks for export and restore (``services.volume_transfer``) -------------

    async def authorize_transfer(self, org_id: str, volume_id: str, verb: str) -> Volume:
        """The volume when the key owns it through its labels, else 404 (unseen) or 403 (shared).

        ``verb`` (``exported`` or ``restored``) words the shared-labels refusal. Runs in its own
        short unit of work, so the driver is only called after it is closed.
        """
        async with self._uow_factory() as uow:
            volume = await self._require(uow, org_id, volume_id, shared=True)
        if not matches(volume.labels, current_label_scope()):
            raise shared_transfer_refusal(current_shared_volume_labels() or {}, volume_id, verb)
        return volume

    async def refuse_if_mounted(self, org_id: str, volume_id: str) -> None:
        """409 ``in_use`` while any non-destroyed sandbox of the org mounts the volume."""
        async with self._uow_factory() as uow:
            users = await mounting_sandboxes(uow, org_id, volume_id)
        if users:
            raise in_use_conflict(volume_id, users)

    async def record_transfer(
        self,
        volume: Volume,
        actor_id: str | None,
        action: str,
        details: Mapping[str, Any],
        *,
        ok: bool = True,
    ) -> None:
        """One audit row for ``volume`` in its own unit of work."""
        async with self._uow_factory() as uow:
            await self._record(uow, volume, actor_id, action, details, ok=ok)
            await uow.commit()

    async def mark_restoring(self, volume: Volume) -> None:
        """Commit the restore marker (now) on ``volume``: a restore is about to extract."""
        await self._set_marker(volume, self._clock.now())

    async def clear_restoring(self, volume: Volume) -> None:
        """Commit the end of the restore: the marker is NULL again."""
        await self._set_marker(volume, None)

    async def restoring_volumes(self) -> Sequence[Volume]:
        """Every volume of every org that still carries a restore marker (start-up recovery)."""
        async with self._uow_factory() as uow:
            return await uow.volumes.list_restoring()

    async def finish_recovery(self, volume: Volume, details: Mapping[str, Any]) -> bool:
        """Clear the marker the scan observed and write the recovery's audit row
        (``volume.restore``, an error outcome, actor ``system``) in one unit of work, so neither
        exists without the other.

        The marker is cleared only where it still equals ``volume.restoring_since``; when it
        changed (a newer restore re-marked the volume) nothing is written and ``False`` returns.
        """
        observed = volume.restoring_since
        async with self._uow_factory() as uow:
            if observed is None or not await uow.volumes.clear_restoring_if(
                volume.org_id, volume.id, observed
            ):
                logger.warning(
                    "volume %s: the restore marker changed during recovery (a newer restore "
                    "marked it); the marker and the audit row are left alone",
                    volume.id,
                )
                return False
            await self._record(
                uow,
                volume,
                None,
                RESTORE_ACTION,
                details,
                ok=False,
                actor_type=ActorType.SYSTEM,
            )
            await uow.commit()
        return True

    async def _set_marker(self, volume: Volume, since: datetime | None) -> None:
        async with self._uow_factory() as uow:
            await uow.volumes.set_restoring_since(volume.org_id, volume.id, since)
            await uow.commit()

    # -- queries ---------------------------------------------------------------

    async def get(self, org_id: str, volume_id: str) -> Volume:
        async with self._uow_factory() as uow:
            volume = await self._require(uow, org_id, volume_id, shared=True)
        return self._shown(await self._refresh(volume))

    async def list(
        self,
        org_id: str,
        *,
        labels: Mapping[str, str] | None = None,
        cursor: str | None = None,
        limit: int = 50,
    ) -> Sequence[Volume]:
        """Volumes carrying every requested label and, for a label-scoped key, its scope.

        A key with ``shared_volume_labels`` also gets the volumes carrying those, merged in id
        order (each query is id-ordered, so the first ``limit`` of the union are exact).
        """
        wanted = dict(labels or {})
        filters = _list_filters(wanted, current_label_scope(), current_shared_volume_labels())
        async with self._uow_factory() as uow:
            found: dict[str, Volume] = {}
            for rule_filter in filters:
                rows = await _list_matching(uow, org_id, rule_filter, cursor, limit)
                found.update((row.id, row) for row in rows)
        volumes = [found[key] for key in sorted(found)][:limit]
        return [self._shown(await self._refresh(volume)) for volume in volumes]

    # -- commands --------------------------------------------------------------

    async def create(
        self,
        org_id: str,
        actor_id: str | None,
        name: str,
        labels: Mapping[str, str] | None = None,
    ) -> Volume:
        """Create a volume; a label-scoped key's scope labels are merged into ``labels``.

        A key with ``shared_volume_labels`` may not create a volume whose stored labels contain
        all of them: that would publish into the pool other keys read (403).
        """
        stored = merge_scope(labels or {}, current_label_scope())
        shared = current_shared_volume_labels()
        if shared and matches(stored, shared):
            raise shared_publish_refusal(shared)
        volume_id = new_volume_id()
        volume = Volume(
            id=volume_id,
            org_id=org_id,
            name=name,
            provider_volume_name=provider_volume_name(volume_id),
            state=VolumeState.READY,
            labels=stored,
            created_at=self._clock.now(),
        )
        async with self._uow_factory() as uow:  # intent: the row exists before the volume
            await uow.volumes.add(volume)
            await uow.commit()
        labels = {ORG_ID_LABEL: org_id, VOLUME_ID_LABEL: volume_id}
        details: dict[str, Any] = {"name": name, "labels": dict(stored)}
        if self._guard.max_bytes is not None:  # the size limit this service enforces, if any
            details["max_bytes"] = self._guard.max_bytes
        try:
            await self._volumes().create_volume(volume.provider_volume_name, labels=labels)
        except DriverError as exc:
            async with self._uow_factory() as uow:
                await uow.volumes.delete(org_id, volume_id)
                failure = {**details, "reason": exc.message}
                await self._record(uow, volume, actor_id, "volume.create", failure, ok=False)
                await uow.commit()
            raise
        async with self._uow_factory() as uow:
            await self._record(uow, volume, actor_id, "volume.create", details)
            await uow.commit()
        return self._shown(volume)

    async def delete(self, org_id: str, actor_id: str | None, volume_id: str) -> Volume:
        async with self._uow_factory() as uow:
            volume = await self._require(uow, org_id, volume_id, shared=True)
            if not matches(volume.labels, current_label_scope()):
                reach = current_shared_volume_labels()
                raise shared_delete_refusal(reach or {}, volume_id)
            users = await mounting_sandboxes(uow, org_id, volume_id)
            if users:
                raise in_use_conflict(volume_id, users)
            deleting = await uow.volumes.set_state(org_id, volume_id, VolumeState.DELETING)
            if deleting is None:
                raise NotFound(f"volume {volume_id} not found")
            await self._record(uow, volume, actor_id, "volume.delete", {"name": volume.name})
            await uow.commit()
        await self._discard(volume.provider_volume_name)
        async with self._uow_factory() as uow:
            await uow.volumes.delete(org_id, volume_id)
            await uow.commit()
        self._guard.forget(volume_id)
        return self._shown(deleting)

    # -- helpers ---------------------------------------------------------------

    def _shown(self, volume: Volume) -> Volume:
        """``volume`` as returned to callers: tagged with this service's own limit."""
        return with_reported_limit(volume, self._guard.max_bytes)

    def _volumes(self) -> NamedVolumeDriver:
        driver = self._driver
        if not isinstance(driver, NamedVolumeDriver):
            raise DriverUnsupported(f"driver {driver.name} cannot manage named volumes")
        return driver

    async def _inspect(self, provider_name: str) -> Mapping[str, Any]:
        return await self._volumes().inspect_volume(provider_name)

    async def _refresh(self, volume: Volume) -> Volume:
        """Re-sample the size when the driver reports one cheaply; the stored row otherwise."""
        if volume.state is not VolumeState.READY:
            return volume
        try:
            inspected = await self._inspect(volume.provider_volume_name)
        except DriverError as exc:
            logger.warning("could not inspect volume %s: %s", volume.id, exc.message)
            return volume
        size = inspected.get("size_bytes")
        if not isinstance(size, int) or size < 0:
            return volume
        # A mount right after this read trusts the sample, but only once it is stored.
        return await self._guard.store_sample(self._uow_factory, volume, size)

    async def _discard(self, provider_name: str) -> None:
        """Remove a provider volume best-effort: a failure is logged, never raised."""
        try:
            await self._volumes().remove_volume(provider_name)
        except DriverError as exc:
            logger.warning("could not remove volume %s: %s", provider_name, exc.message)

    @staticmethod
    async def _require(
        uow: UnitOfWorkPort, org_id: str, volume_id: str, *, shared: bool = False
    ) -> Volume:
        """The volume, or ``NotFound`` when missing or outside the key's label scope.

        With ``shared`` (reads only) a volume carrying the key's ``shared_volume_labels`` counts
        as inside; delete passes it only to tell "shared, so 403" from "unseen, so 404".
        """
        volume = await uow.volumes.get(org_id, volume_id)
        visible = volume is not None and matches(volume.labels, current_label_scope())
        if volume is not None and shared and not visible:
            reach = current_shared_volume_labels()
            visible = reach is not None and matches(volume.labels, reach)
        if volume is None or not visible:
            raise NotFound(f"volume {volume_id} not found")
        return volume

    async def _record(
        self,
        uow: UnitOfWorkPort,
        volume: Volume,
        actor_id: str | None,
        action: str,
        details: Mapping[str, Any],
        *,
        ok: bool = True,
        actor_type: ActorType = ActorType.API_KEY,
    ) -> None:
        await self._audit.record(
            uow,
            org_id=volume.org_id,
            actor_type=actor_type,
            actor_id=actor_id,
            action=action,
            target_type=TARGET_TYPE,
            target_id=volume.id,
            outcome=AuditOutcome.SUCCESS if ok else AuditOutcome.ERROR,
            details=details,
        )

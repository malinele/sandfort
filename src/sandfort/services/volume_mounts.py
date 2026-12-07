"""Sandbox volume mounts: the reserved labels, the request and record types, and resolution.

Moved out of ``services.volumes`` without change (B123), together with the module notes below.
This module does not import ``services.volumes``; that module re-exports every name defined here.

Sandbox mounts live in the sandbox row's labels under the reserved ``MOUNTS_LABEL`` key (a
JSON list), so they need no table of their own. User labels may not use the reserved
``sandfort.`` prefix; ``user_labels`` strips reserved keys before labels leave the service.

Mount access on sandbox create: a read-only mount needs ``volumes:read`` and a read-write one
``volumes:write`` (``mount_scopes``). A label-scoped key may mount only a volume whose labels
contain its scope (``resolve_mounts``); any other volume, missing ones included, is a 403
naming the volume. A key with ``shared_volume_labels`` may also list, get and mount read-only
the volumes whose labels contain them (a read-write mount of one is a 403 naming the rule);
delete reaches only the key's own scope.

Size limit (``SANDFORT_VOLUME_MAX_BYTES``, ``services.volume_limit``): the limit is checked when
a read-write mount is made (create, start, and the resize recreate inside start). The sandbox
service first samples the requested read-write volumes through ``VolumeService.guard`` (before
its unit of work opens, as driver calls never run inside a transaction, and after the cheap
refusals); ``resolve_mounts`` then refuses, from those sizes and without the driver, a
read-write mount of a volume whose size exceeds the limit (422 ``VOLUME_OVER_LIMIT``); a
read-only mount is allowed. Running sandboxes are not stopped; the next release may add a stop
cause for that. The limit and the sampling interval are constructor arguments of the service,
and every volume the service returns carries that limit (``LimitedVolume``) for the response.
"""

import json
import logging
import posixpath
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from sandfort.auth.label_scope import (
    current_label_scope,
    current_shared_volume_labels,
    matches,
)
from sandfort.db.repositories.ports import UnitOfWorkPort
from sandfort.domain.org import Scope
from sandfort.domain.volume import VolumeState
from sandfort.errors import Conflict, Forbidden, NotFound, Unprocessable
from sandfort.services.label_scope import mount_refusal, shared_write_refusal
from sandfort.services.volume_limit import MountLimit

# Kept as the name of ``volumes``: it is the ``logger`` field of every JSON log line.
logger = logging.getLogger("sandfort.services.volumes")

RESTORE_UNRECOVERED = "restore_unrecovered"
PROVIDER_PREFIX = "sf-vol-"
RESERVED_LABEL_PREFIX = "sandfort."
MOUNTS_LABEL = f"{RESERVED_LABEL_PREFIX}volume_mounts"
# Transient carrier for requested mounts from the create schema to the service (the route
# copies request fields one by one); the service takes it out before anything is stored.
MOUNT_REQUESTS_LABEL = f"{RESERVED_LABEL_PREFIX}mount_requests"
MAX_MOUNTS = 16
MAX_MOUNT_PATH_LENGTH = 255
# Kernel and runtime trees a volume must never shadow.
FORBIDDEN_MOUNT_ROOTS = ("/proc", "/sys", "/dev")


@dataclass(frozen=True, slots=True)
class MountRequest:
    """A caller's ask: mount ``volume_id`` at the absolute ``mount_path``."""

    volume_id: str
    mount_path: str
    read_only: bool = False


@dataclass(frozen=True, slots=True)
class VolumeMount:
    """A resolved mount as recorded on the sandbox row."""

    volume_id: str
    provider_volume_name: str
    mount_path: str
    read_only: bool = False


def provider_volume_name(volume_id: str) -> str:
    """The deterministic driver-side name of a volume."""
    return f"{PROVIDER_PREFIX}{volume_id.lower()}"


def is_reserved_label(name: str) -> bool:
    return name.startswith(RESERVED_LABEL_PREFIX)


def user_labels(labels: Mapping[str, str]) -> dict[str, str]:
    """``labels`` without the platform's reserved keys."""
    return {name: value for name, value in labels.items() if not is_reserved_label(name)}


def encode_mounts(mounts: Sequence[VolumeMount]) -> dict[str, str]:
    """The reserved label recording ``mounts``; empty when there are none."""
    if not mounts:
        return {}
    items = [
        {
            "volume_id": mount.volume_id,
            "provider_volume_name": mount.provider_volume_name,
            "mount_path": mount.mount_path,
            **_mode_entry(mount.read_only),
        }
        for mount in mounts
    ]
    return {MOUNTS_LABEL: json.dumps(items, separators=(",", ":"))}


def _mode_entry(read_only: bool) -> dict[str, bool]:
    """The ``read_only`` record entry; omitted for read-write, the default and old format."""
    return {"read_only": True} if read_only else {}


def decode_mounts(labels: Mapping[str, str]) -> tuple[VolumeMount, ...]:
    """The mounts recorded on a sandbox's labels; a corrupt record is logged and ignored."""
    raw = labels.get(MOUNTS_LABEL)
    if raw is None:
        return ()
    try:
        items: Any = json.loads(raw)
        return tuple(
            VolumeMount(
                volume_id=str(item["volume_id"]),
                provider_volume_name=str(item["provider_volume_name"]),
                mount_path=str(item["mount_path"]),
                read_only=item.get("read_only") is True,
            )
            for item in items
        )
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        logger.error("unreadable volume mount record %r: %s", raw, exc)
        return ()


def encode_mount_requests(requests: Sequence[MountRequest]) -> dict[str, str]:
    """The transient label carrying ``requests``; empty when there are none."""
    if not requests:
        return {}
    items = [
        {"volume_id": item.volume_id, "mount_path": item.mount_path, **_mode_entry(item.read_only)}
        for item in requests
    ]
    return {MOUNT_REQUESTS_LABEL: json.dumps(items, separators=(",", ":"))}


def take_mount_requests(
    labels: Mapping[str, str],
) -> tuple[dict[str, str], tuple[MountRequest, ...]]:
    """Split the transient mount requests off ``labels``; a malformed carrier is rejected."""
    remaining = {name: value for name, value in labels.items() if name != MOUNT_REQUESTS_LABEL}
    raw = labels.get(MOUNT_REQUESTS_LABEL)
    if raw is None:
        return remaining, ()
    try:
        items: Any = json.loads(raw)
        requests = tuple(
            MountRequest(
                volume_id=str(item["volume_id"]),
                mount_path=str(item["mount_path"]),
                read_only=item.get("read_only") is True,
            )
            for item in items
        )
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        raise Unprocessable("malformed volume mount requests") from exc
    return remaining, requests


def _mount_path_problem(path: str) -> str | None:
    if len(path) > MAX_MOUNT_PATH_LENGTH:
        return f"is longer than {MAX_MOUNT_PATH_LENGTH} characters"
    if not path.startswith("/") or "\0" in path:
        return "must be an absolute path"
    if posixpath.normpath(path) != path or path.startswith("//"):
        return "must be normalized (no '.', '..', '//' or trailing '/')"
    if path == "/":
        return "cannot be the filesystem root"
    if any(path == root or path.startswith(root + "/") for root in FORBIDDEN_MOUNT_ROOTS):
        return "cannot be inside /proc, /sys or /dev"
    return None


def validate_mount_requests(requests: Sequence[MountRequest]) -> None:
    """Shape checks needing no database: count, absolute normalized paths, no duplicates."""
    if len(requests) > MAX_MOUNTS:
        raise Unprocessable(f"at most {MAX_MOUNTS} volume mounts are allowed")
    for request in requests:
        problem = _mount_path_problem(request.mount_path)
        if problem is not None:
            raise Unprocessable(
                f"mount path {request.mount_path!r} {problem}",
                details={"mount_path": request.mount_path},
            )
    paths = [request.mount_path for request in requests]
    duplicates = sorted({path for path in paths if paths.count(path) > 1})
    if duplicates:
        raise Unprocessable("duplicate volume mount paths", details={"mount_paths": duplicates})
    # The Docker driver keys its volume binds by volume name, so a second mount of one volume
    # would silently replace the first (B115).
    volume_ids = [request.volume_id for request in requests]
    repeated = sorted({volume_id for volume_id in volume_ids if volume_ids.count(volume_id) > 1})
    if repeated:
        raise Unprocessable(
            "a volume can be mounted only once per sandbox", details={"volume_ids": repeated}
        )


def mount_scopes(requests: Sequence[MountRequest]) -> frozenset[Scope]:
    """The key scopes a create needs to mount ``requests``; none when nothing is mounted.

    A read-only mount needs ``volumes:read`` and a read-write one ``volumes:write``; a create
    mixing both modes needs both.
    """
    return frozenset(
        Scope.VOLUMES_READ if request.read_only else Scope.VOLUMES_WRITE for request in requests
    )


def refuse_label_scoped_mounts(
    requests: Sequence[MountRequest], scope: Mapping[str, str] | None
) -> None:
    """Refuse any mount requested under a label scope (``Forbidden``), whatever the volume.

    The all-or-nothing check from before volumes carried labels. The create path no longer
    uses it: ``resolve_mounts`` decides per volume by its labels. Unscoped keys (``scope`` is
    ``None``) pass unchanged.
    """
    if scope is None or not requests:
        return
    pairs = ",".join(f"{name}={value}" for name, value in sorted(scope.items()))
    raise Forbidden(
        f"this API key is limited to sandboxes labelled {pairs} and cannot mount volumes "
        "(whatever their labels)",
        details={"volume_ids": sorted({request.volume_id for request in requests})},
    )


async def resolve_mounts(
    uow: UnitOfWorkPort,
    org_id: str,
    requests: Sequence[MountRequest],
    *,
    limit: MountLimit | None = None,
) -> tuple[VolumeMount, ...]:
    """Resolve each volume id in ``org_id``; foreign, missing or deleting ones are not found.

    Under a label scope a volume must carry the scope labels; a volume that does not, and a
    missing one, are refused alike (``Forbidden`` naming the volume), so the answer never
    reveals whether a volume id exists. A deleting volume that does match is not found.

    ``limit`` (from ``MountGuard.prepare``, taken before the unit of work opened) carries the
    sizes a read-write mount is judged by; this function never calls the driver.
    """
    scope = current_label_scope()
    resolved: list[VolumeMount] = []
    for request in requests:
        volume = await uow.volumes.get(org_id, request.volume_id)
        if scope is not None and (volume is None or not matches(volume.labels, scope)):
            shared = current_shared_volume_labels()
            if volume is None or shared is None or not matches(volume.labels, shared):
                raise mount_refusal(scope, request.volume_id)
            if not request.read_only:
                raise shared_write_refusal(shared, request.volume_id)
        if volume is None or volume.state is not VolumeState.READY:
            raise NotFound(f"volume {request.volume_id} not found")
        if volume.restoring_since is not None:
            raise unrecovered_restore_conflict(volume.id)
        if limit is not None and not request.read_only:  # soft size limit, see volume_limit
            limit.check_read_write(volume)
        resolved.append(
            VolumeMount(
                volume.id, volume.provider_volume_name, request.mount_path, request.read_only
            )
        )
    return tuple(resolved)


def unrecovered_restore_conflict(volume_id: str) -> Conflict:
    """409: a restore of the volume began and never ended, so it may hold part of an archive.

    The volume is handed out again once the next API start recovered it, or a new restore
    replaced its contents (that restore is the one operation a marked volume still accepts).
    """
    return Conflict(
        f"volume {volume_id} may hold part of an interrupted restore; it is emptied at the next "
        "API start, or restore it again",
        reason=RESTORE_UNRECOVERED,
        details={"volume_id": volume_id},
    )

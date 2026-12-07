"""Volume conflicts and listing helpers: who mounts a volume, and the 409 answers.

Moved out of ``services.volumes`` without change (B123). ``mounting_sandboxes`` reads the
unscoped sandbox view, so a sandbox outside a key's label scope still blocks a delete. This
module imports ``services.volume_mounts`` and never ``services.volumes``, which re-exports
every name defined here.
"""

from collections.abc import Mapping, Sequence
from typing import Any

from sandfort.auth.label_scope import current_label_scope, matches
from sandfort.db.repositories.ports import UnitOfWorkPort
from sandfort.domain.sandbox import Sandbox, SandboxState
from sandfort.domain.volume import Volume
from sandfort.errors import IN_USE, Conflict
from sandfort.services.label_scope import contradicts, unscoped
from sandfort.services.volume_mounts import decode_mounts

MOUNT_SCAN_PAGE = 200


async def _list_matching(
    uow: UnitOfWorkPort,
    org_id: str,
    labels: Mapping[str, str],
    cursor: str | None,
    limit: int,
) -> Sequence[Volume]:
    """Up to ``limit`` volumes after ``cursor`` that carry every pair of ``labels``."""
    return await uow.volumes.list(org_id, labels=labels or None, cursor=cursor, limit=limit)


def _list_filters(
    wanted: Mapping[str, str], scope: Mapping[str, str] | None, shared: Mapping[str, str] | None
) -> list[dict[str, str]]:
    """The label filters whose union a list reads: none contradicting the request are kept.

    An unscoped key reads ``wanted`` alone; a scoped one its scope and, when it has them, its
    shared labels, each merged into ``wanted`` (a contradicted rule contributes nothing).
    """
    if scope is None:
        return [dict(wanted)]
    rules = [scope] if shared is None else [scope, shared]
    return [{**wanted, **rule} for rule in rules if not contradicts(wanted, rule)]


async def mounting_sandboxes(
    uow: UnitOfWorkPort, org_id: str, volume_id: str
) -> Sequence[Sandbox]:
    """The non-deleted sandboxes in ``org_id`` that mount ``volume_id``, in id order.

    A system check: it reads the unscoped view, so a sandbox outside the key's label scope
    still blocks the delete.
    """
    sandboxes = unscoped(uow.sandboxes)
    users: list[Sandbox] = []
    cursor: str | None = None
    while True:
        page = await sandboxes.list(org_id, cursor=cursor, limit=MOUNT_SCAN_PAGE)
        users.extend(
            sandbox
            for sandbox in page
            if _is_live(sandbox)
            and any(mount.volume_id == volume_id for mount in decode_mounts(sandbox.labels))
        )
        if len(page) < MOUNT_SCAN_PAGE:
            return users
        cursor = page[-1].id


def in_use_conflict(volume_id: str, users: Sequence[Sandbox]) -> Conflict:
    """The 409 for a volume still mounted by ``users`` (at least one sandbox).

    Only sandboxes the request's label scope can see are named: ``sandbox_id`` is the first
    visible one and ``sandbox_ids`` lists them all when there are several. Sandboxes outside
    the scope are counted in ``hidden_sandboxes`` instead, so no foreign id leaks.
    """
    scope = current_label_scope()
    visible = [sandbox.id for sandbox in users if matches(sandbox.labels, scope)]
    hidden = len(users) - len(visible)
    details: dict[str, Any] = {}
    if visible:
        details["sandbox_id"] = visible[0]
    if len(visible) > 1:
        details["sandbox_ids"] = visible
    if hidden:
        details["hidden_sandboxes"] = hidden
    if not visible:
        message = f"volume {volume_id} is mounted by {hidden} sandbox(es) outside this key's scope"
    elif hidden:
        message = f"volume {volume_id} is mounted by sandbox {visible[0]} and {hidden} hidden"
    else:
        message = f"volume {volume_id} is mounted by sandbox {visible[0]}"
    return Conflict(message, reason=IN_USE, details=details)


def _is_live(sandbox: Sandbox) -> bool:
    return sandbox.state is not SandboxState.DESTROYED and sandbox.deleted_at is None

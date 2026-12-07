"""Read auditing for the audit routes (B5 phase 5, ``docs/egress-v2-design.md`` 16.7).

Listing, exporting and verifying the audit log leave rows, so "who read our audit log" has an
answer on the chain itself:

* ``audit.exported``: one row per export (``GET /v1/audit-events/export``), written and committed
  before the first byte of the stream, so the export contains its own row when its filters admit
  it. The details hold the filters given (``from``, ``to``, ``request_id``, ``outcome``, as the
  signed head records them) and never any content. Never coalesced: the whole log leaves.
* ``audit.read``: a list (``GET /v1/audit-events``), a verify (``GET /v1/audit-events/verify``)
  or a listing of issue reports (``GET /v1/sandboxes/{sandbox_id}/issues``, which reads audit
  rows). A review page or a cron verify polls, so a row per call would make reading the log
  grow it: at most one row per API key and route per hour (``route`` in the details, ``list``,
  ``verify`` or ``issues``). The ``issues`` row is per key across all sandboxes and does not
  name the sandbox. The calls suppressed in between are counted into the next row as
  ``reads_coalesced`` (absent when nothing was suppressed), with the same in-memory, per process
  ``RefusalCoalescer`` that the capacity refusals use (``src/sandfort/services/admission.py``).
  A restart empties it and each api process keeps its own, so several processes can each write
  one row per hour. A suppressed call leaves no row.

For list and verify the row is written in its own unit of work and committed before the route
reads the log, so a verify checks the row its own call wrote. The issues listing writes its row
after a successful read, so a refused listing (404) leaves none. A failed write fails the call
(500) and gives the coalescer slot back, so the suppressed count is kept for the next row. The
admin CLI reads the database directly and writes no row.
"""

from collections.abc import Mapping
from datetime import datetime, timedelta
from typing import Any

from sandfort.auth.principal import Principal
from sandfort.db.repositories.ports import UnitOfWorkPort
from sandfort.domain.events import ActorType, AuditOutcome
from sandfort.services.admission import RefusalCoalescer, refusal_key
from sandfort.services.audit import AuditRecorder

AUDIT_READ_ACTION = "audit.read"
AUDIT_EXPORTED_ACTION = "audit.exported"
READ_COALESCE_WINDOW = timedelta(hours=1)
ROUTE_LIST = "list"
ROUTE_VERIFY = "verify"
TARGET_TYPE = "org"


def export_filter_values(
    since: datetime | None,
    until: datetime | None,
    request_id: str | None,
    outcome: AuditOutcome | None,
) -> dict[str, str]:
    """The export filters that were given, by query name, as the text the signed head records."""
    given: dict[str, datetime | str | AuditOutcome | None] = {
        "from": since,
        "to": until,
        "request_id": request_id,
        "outcome": outcome,
    }
    return {name: _filter_text(value) for name, value in given.items() if value is not None}


def in_export_period(occurred: datetime, since: datetime | None, until: datetime | None) -> bool:
    """``from`` is inclusive and ``to`` exclusive, both on ``occurred_at``."""
    if since is not None and occurred < since:
        return False
    return until is None or occurred < until


def _filter_text(value: datetime | str | AuditOutcome) -> str:
    if isinstance(value, datetime):
        return value.isoformat()
    return value.value if isinstance(value, AuditOutcome) else value


class AuditReadRows:
    """Writes the rows for reads of the audit log; one per request, built by a dependency."""

    def __init__(self, recorder: AuditRecorder, coalescer: RefusalCoalescer) -> None:
        self._recorder = recorder
        self._coalescer = coalescer

    async def exported(
        self, uow: UnitOfWorkPort, principal: Principal, filters: Mapping[str, str]
    ) -> None:
        """Record an export and commit, before its stream starts."""
        await self._write(uow, principal, AUDIT_EXPORTED_ACTION, {"filters": dict(filters)})

    async def read(self, uow: UnitOfWorkPort, principal: Principal, route: str) -> None:
        """Record a list, verify or issues listing, unless this key already did so this hour."""
        key = refusal_key(AUDIT_READ_ACTION, principal.org_id, principal.key_id, route)
        carried = self._coalescer.claim(key)
        if carried is None:
            return
        details: dict[str, Any] = {"route": route}
        if carried:
            details["reads_coalesced"] = carried
        try:
            await self._write(uow, principal, AUDIT_READ_ACTION, details)
        except BaseException:
            self._coalescer.release(key, carried)
            raise

    async def _write(
        self, uow: UnitOfWorkPort, principal: Principal, action: str, details: Mapping[str, Any]
    ) -> None:
        async with uow:
            await self._recorder.record(
                uow,
                org_id=principal.org_id,
                actor_type=ActorType.API_KEY,
                actor_id=principal.key_id,
                action=action,
                target_type=TARGET_TYPE,
                target_id=principal.org_id,
                details=details,
            )
            await uow.commit()

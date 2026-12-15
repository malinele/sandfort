"""Stored snapshot image check, run once when ``sandfort-server`` starts with an API role (B283).

A create by snapshot id or name checks the image the snapshot row stores against
``SANDFORT_ALLOWED_REGISTRIES`` and answers 422 when the registry rules refuse it
(``image_policy.check_stored_image_reference``). Nothing told the operator how many rows hit
that 422. This check counts the ready snapshot rows whose stored image the current rules refuse
and logs one warning with the count and the fix.

It never refuses the start, in ``prod`` or elsewhere, and it never raises. The line names no
org, no snapshot id and no image text. A SQLite file that does not exist is not created, and a
database that cannot be read gives no finding: ``schema_check`` already warns about
reachability. The check is not part of the ``create_app`` factory.
"""

import logging
from collections import Counter
from collections.abc import Iterable
from pathlib import Path

from sqlalchemy import create_engine, text
from sqlalchemy.engine import URL
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.pool import NullPool

from sandfort.config import Settings
from sandfort.db.urls import is_postgres, is_sqlite, to_sync_url
from sandfort.domain.snapshot import SnapshotState
from sandfort.errors import Unprocessable
from sandfort.services.image_policy import check_stored_image_reference

__all__ = ["count_refused_refs", "warn_stored_image_refs"]

logger = logging.getLogger(__name__)

CONNECT_TIMEOUT_S = 3
# The state is a closed enum value, so it is safe to put into the statement text.
_READY_REFS = text(
    f"SELECT image_ref, COUNT(*) FROM snapshots WHERE state = '{SnapshotState.READY.value}'"  # noqa: S608
    " GROUP BY image_ref"
)


def count_refused_refs(refs: Iterable[str], allowed_registries: Iterable[str] | None) -> int:
    """How many of ``refs`` a create would refuse with 422 under ``allowed_registries``."""
    allowed = None if allowed_registries is None else tuple(allowed_registries)
    refused = 0
    for ref in refs:
        try:
            check_stored_image_reference(ref, allowed)
        except Unprocessable:
            refused += 1
    return refused


def _skips_the_database(url: URL) -> bool:
    """An in-memory database has no rows to read, and a missing file must not be created."""
    if not is_sqlite(url):
        return False
    database = url.database
    if not database or database == ":memory:":
        return True
    return not database.startswith("file:") and not Path(database).exists()


def _connect_args(url: URL) -> dict[str, float]:
    if is_sqlite(url):
        return {"timeout": CONNECT_TIMEOUT_S}
    if is_postgres(url):
        return {"connect_timeout": CONNECT_TIMEOUT_S}
    return {}


def _ready_ref_counts(settings: Settings) -> Counter[str] | None:
    """The ready snapshot rows per stored image reference, or None when they cannot be read."""
    url = to_sync_url(settings.database_url)
    if _skips_the_database(url):
        return None
    engine = None
    try:
        engine = create_engine(url, poolclass=NullPool, connect_args=_connect_args(url))
        with engine.connect() as connection:
            rows = connection.execute(_READY_REFS).all()
    except (SQLAlchemyError, ImportError) as error:  # ImportError: driver not installed
        logger.debug("the stored image check skipped the database (%s)", type(error).__name__)
        return None
    finally:
        if engine is not None:
            engine.dispose()
    return Counter({str(ref): int(count) for ref, count in rows})


def _refused_rows(counts: Counter[str], allowed_registries: Iterable[str]) -> int:
    registries = tuple(allowed_registries)
    return sum(count for ref, count in counts.items() if count_refused_refs([ref], registries) == 1)


def warn_stored_image_refs(settings: Settings) -> None:
    """Log one warning with the count of ready snapshot rows a create would refuse with 422."""
    try:
        counts = _ready_ref_counts(settings)
        if not counts:
            return
        refused = _refused_rows(counts, settings.allowed_registries)
    except Exception as error:  # noqa: BLE001 - an advisory check must never stop the start
        logger.debug("the stored image check failed (%s)", type(error).__name__)
        return
    if refused == 0:
        return
    logger.warning(
        "%d ready snapshot row(s) store an image that a create by snapshot id or name refuses"
        " with 422 under the current SANDFORT_ALLOWED_REGISTRIES (IP-literal and loopback"
        " registries are refused even with * or an empty list): register the image again from"
        " an allowed registry, list its registry, or delete the snapshot. The start goes on.",
        refused,
    )

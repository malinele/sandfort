"""Database revision check, run once when ``sandfort-server`` starts (B225, B252).

The server reads ``alembic_version`` and compares it with the head of the migration scripts
shipped in this package. In ``prod`` a database that is behind the head, at a revision this
server does not know, or without an ``alembic_version`` table refuses the start (one finding per
problem, exit code 2 in ``main``). Elsewhere the same findings are logged as warnings and the
start goes on. A database that cannot be reached is not decided here: one warning, and
``/readyz`` reports it as before.

When the egress summary closer or the report route is in use, the check also looks for the
``loss_intervals`` column of ``egress_reporters``. Migration 0032 was edited in place in round
122, so a database migrated by the earlier 0032 is at the head without that column.

The check is not part of the ``create_app`` factory: tests and ``uvicorn --factory`` runs are
unchanged.
"""

import logging
from pathlib import Path

from alembic.config import Config
from alembic.script import ScriptDirectory
from alembic.util.exc import CommandError
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import URL, Connection
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.pool import NullPool

from sandfort.config import PROD_ENVIRONMENT, Settings
from sandfort.db.urls import is_postgres, is_sqlite, to_sync_url
from sandfort.preflight import ConfigurationError

__all__ = ["check_schema", "schema_findings"]

logger = logging.getLogger(__name__)

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
VERSION_TABLE = "alembic_version"
REPORTERS_TABLE = "egress_reporters"
LOSS_COLUMN = "loss_intervals"
CONNECT_TIMEOUT_S = 3
WORKER_ROLES = ("all", "worker")
UPGRADE_COMMAND = "alembic upgrade head"
RESET_COMMAND = "alembic downgrade 0031, then alembic upgrade head"


def _script_heads() -> tuple[ScriptDirectory, set[str]]:
    config = Config()
    config.set_main_option("script_location", str(MIGRATIONS_DIR))
    script = ScriptDirectory.from_config(config)
    return script, set(script.get_heads())


def _summaries_in_use(settings: Settings) -> bool:
    """The closer runs in every process with workers, the report route is its own flag."""
    route = settings.egress_report_route_enabled and bool(settings.egress_secret)
    return settings.role in WORKER_ROLES or route


def _sqlite_file_missing(url: URL) -> bool:
    database = url.database
    if not database or database == ":memory:" or database.startswith("file:"):
        return False
    return not Path(database).exists()


def _is_memory(url: URL) -> bool:
    database = url.database
    return is_sqlite(url) and (not database or database == ":memory:")


def _connect_args(url: URL) -> dict[str, float]:
    if is_sqlite(url):
        return {"timeout": CONNECT_TIMEOUT_S}
    if is_postgres(url):
        return {"connect_timeout": CONNECT_TIMEOUT_S}
    return {}


def _stored_revisions(connection: Connection) -> list[str] | None:
    """The revisions in ``alembic_version``, or None when the table does not exist."""
    if not inspect(connection).has_table(VERSION_TABLE):
        return None
    rows = connection.execute(text(f"SELECT version_num FROM {VERSION_TABLE}"))  # noqa: S608
    return sorted(str(row[0]) for row in rows)


def _revision_finding(
    stored: list[str] | None, script: ScriptDirectory, heads: set[str]
) -> str | None:
    head = ", ".join(sorted(heads))
    if stored is None:
        return (
            f"the database has no {VERSION_TABLE} table, so it was never migrated (this server"
            f" expects revision {head}): run {UPGRADE_COMMAND}, or python -m sandfort.admin_cli"
            " migrate, then start the server"
        )
    if set(stored) == heads:
        return None
    current = ", ".join(stored) or "none"
    for revision in stored:
        try:
            script.get_revision(revision)
        except CommandError:
            return (
                f"the database is at revision {current}, which this server does not know (it"
                f" expects {head}): start the image that matches the database, or restore the"
                f" pre-upgrade dump, {UPGRADE_COMMAND} cannot fix this"
            )
    return (
        f"the database is at revision {current} but this server expects {head}: run"
        f" {UPGRADE_COMMAND}, or python -m sandfort.admin_cli migrate, then start the server"
    )


def _loss_column_finding(connection: Connection, stored: list[str] | None) -> str | None:
    inspector = inspect(connection)
    if not inspector.has_table(REPORTERS_TABLE):
        return None  # the revision finding names a database that is behind
    columns = {column["name"] for column in inspector.get_columns(REPORTERS_TABLE)}
    if LOSS_COLUMN in columns:
        return None
    current = ", ".join(stored or []) or "unknown"
    return (
        f"{REPORTERS_TABLE} has no {LOSS_COLUMN} column at revision {current}: migration 0032 was"
        " edited in place in round 122 and this database was migrated by the earlier 0032,"
        f" reset it with {RESET_COMMAND}"
    )


def schema_findings(settings: Settings) -> list[str]:
    """The reasons the database does not match this server, one line each; empty when it does.

    An unreachable database gives a warning in the log and no finding.
    """
    url = to_sync_url(settings.database_url)
    if _is_memory(url):
        return []
    if is_sqlite(url) and _sqlite_file_missing(url):
        script, heads = _script_heads()
        finding = _revision_finding(None, script, heads)
        return [] if finding is None else [finding]
    script, heads = _script_heads()
    engine = None
    try:
        engine = create_engine(url, poolclass=NullPool, connect_args=_connect_args(url))
        with engine.connect() as connection:
            stored = _stored_revisions(connection)
            findings = [_revision_finding(stored, script, heads)]
            if _summaries_in_use(settings):
                findings.append(_loss_column_finding(connection, stored))
    except (SQLAlchemyError, ImportError) as error:  # ImportError: driver not installed
        logger.warning(
            "the database could not be reached for the revision check (%s), the start goes on",
            type(error).__name__,
        )
        return []
    finally:
        if engine is not None:
            engine.dispose()
    return [finding for finding in findings if finding is not None]


def check_schema(settings: Settings) -> None:
    """Refuse the start in prod on a mismatched database (``ConfigurationError``), else warn."""
    findings = schema_findings(settings)
    if not findings:
        return
    if settings.environment == PROD_ENVIRONMENT:
        raise ConfigurationError(findings)
    for finding in findings:
        logger.warning("%s", finding)

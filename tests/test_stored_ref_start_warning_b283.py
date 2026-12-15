"""B283: ``sandfort-server`` warns at start about stored snapshot images the registry rules refuse.

A create by snapshot id or name checks the image the snapshot row stores against
``SANDFORT_ALLOWED_REGISTRIES`` and answers 422 when the rules refuse it. The start check counts
the ready rows that would get that 422 and logs one warning with the count. It never refuses the
start, never raises, and names no org, snapshot id or image text.
"""

import logging
import sqlite3
from collections import Counter
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest
from alembic import command

import sandfort.main as server_main
from sandfort.config import Settings
from sandfort.stored_image_refs_check import (
    _refused_rows,
    count_refused_refs,
    warn_stored_image_refs,
)
from test_db import alembic_config

LOGGER = "sandfort.stored_image_refs_check"
IP_LITERAL = "10.0.0.5:5000/x"
LOCAL = "sandfort-snapshot:abc"
HUB = "docker.io/library/alpine:3.20"
GHCR = "ghcr.io/acme/tool:1"
NOT_READY = "quay.io/x/y:1"
ORG = "org_secretorg"
LEAK_FRAGMENTS = ("10.0.0.5", "ghcr", "acme", "quay", "alpine", ORG, "snap_")


def _settings(
    path: Path,
    allowed: tuple[str, ...] = (),
    *,
    environment: str = "dev",
    role: str = "api",
) -> Settings:
    return Settings(
        database_url=f"sqlite+aiosqlite:///{path}",
        environment=environment,
        role=role,
        allowed_registries=allowed,
    )


def _insert(connection: sqlite3.Connection, number: int, image_ref: str, state: str) -> None:
    connection.execute(
        "INSERT INTO snapshots (id, org_id, name, image_ref, digest, layer_count, state, labels,"
        " created_at) VALUES (?, ?, ?, ?, 'sha256:0', 1, ?, '{}', '2026-12-15 00:00:00')",
        (f"snap_{number:04d}", ORG, f"name-{number}", image_ref, state),
    )


def _database(path: Path) -> Path:
    command.upgrade(alembic_config(path), "head")
    with closing(sqlite3.connect(path)) as connection:
        _insert(connection, 1, IP_LITERAL, "ready")
        _insert(connection, 2, LOCAL, "ready")
        _insert(connection, 3, HUB, "ready")
        _insert(connection, 4, GHCR, "ready")
        _insert(connection, 5, NOT_READY, "pending")
        _insert(connection, 6, NOT_READY, "error")
        connection.commit()
    return path


def _ours(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    """The records of the checked module only: alembic and other loggers are not under test."""
    return [record for record in caplog.records if record.name == LOGGER]


def _warnings(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [record for record in _ours(caplog) if record.levelno == logging.WARNING]


# --- the pure count ------------------------------------------------------------------------


def test_counting_follows_the_stored_reference_rules() -> None:
    refs = [IP_LITERAL, LOCAL, HUB, GHCR]

    assert count_refused_refs(refs, ("docker.io",)) == 2
    assert count_refused_refs(refs, ("*",)) == 1
    assert count_refused_refs(refs, ()) == 1
    assert count_refused_refs(refs, ("docker.io", "ghcr.io", "10.0.0.5:5000")) == 0


def test_counting_an_empty_collection_gives_zero() -> None:
    assert count_refused_refs([], ("docker.io",)) == 0


# --- the warning ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("allowed", "count"),
    [(("docker.io",), 2), (("*",), 1), ((), 1)],
    ids=["listed-registry", "star", "empty-list"],
)
def test_the_warning_carries_the_count_of_ready_rows_the_rules_refuse(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, allowed: tuple[str, ...], count: int
) -> None:
    path = _database(tmp_path / "refs.db")

    with caplog.at_level(logging.WARNING, logger=LOGGER):
        warn_stored_image_refs(_settings(path, allowed))

    records = _warnings(caplog)
    assert len(records) == 1
    message = records[0].getMessage()
    assert f"{count} ready snapshot" in message
    assert "SANDFORT_ALLOWED_REGISTRIES" in message
    # The log line states the three ways out, not only the count.
    assert "register the image again" in message
    assert "list its registry" in message
    assert "delete the snapshot" in message


def _database_with_shared_refs(path: Path) -> Path:
    """The base rows plus a second ghcr row and a second IP-literal row (shared stored refs)."""
    _database(path)
    with closing(sqlite3.connect(path)) as connection:
        _insert(connection, 7, GHCR, "ready")
        _insert(connection, 8, IP_LITERAL, "ready")
        connection.commit()
    return path


@pytest.mark.parametrize(
    ("allowed", "rows"),
    [(("docker.io",), 4), (("*",), 2)],
    ids=["listed-registry", "star"],
)
def test_the_warning_counts_snapshot_rows_not_distinct_images(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, allowed: tuple[str, ...], rows: int
) -> None:
    # docker.io: IP literal x2 plus ghcr x2 = 4 rows over 2 distinct refs.
    # star: only the IP literal is refused, stored by 2 rows, 1 distinct ref.
    path = _database_with_shared_refs(tmp_path / "shared.db")

    with caplog.at_level(logging.WARNING, logger=LOGGER):
        warn_stored_image_refs(_settings(path, allowed))

    records = _warnings(caplog)
    assert len(records) == 1
    assert f"{rows} ready snapshot" in records[0].getMessage()


def test_the_refused_row_count_weights_each_ref_by_its_rows() -> None:
    counts = Counter({IP_LITERAL: 2, GHCR: 3, HUB: 5})

    assert _refused_rows(counts, ("*",)) == 2
    assert _refused_rows(counts, ("docker.io",)) == 5
    assert _refused_rows(counts, ("docker.io", "ghcr.io", "10.0.0.5:5000")) == 0


def test_a_list_that_covers_every_ready_row_logs_nothing(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    path = _database(tmp_path / "covered.db")

    with caplog.at_level(logging.DEBUG, logger=LOGGER):
        warn_stored_image_refs(_settings(path, ("docker.io", "ghcr.io", "10.0.0.5:5000")))

    assert _ours(caplog) == []


def test_the_warning_names_no_org_snapshot_or_image(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    path = _database(tmp_path / "private.db")

    with caplog.at_level(logging.DEBUG, logger=LOGGER):
        warn_stored_image_refs(_settings(path, ("docker.io",)))

    assert _ours(caplog)
    for record in _ours(caplog):
        text = f"{record.getMessage()} {record.args!r} {record.exc_text}"
        for fragment in LEAK_FRAGMENTS:
            assert fragment not in text


def test_only_ready_rows_are_counted(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    path = tmp_path / "states.db"
    command.upgrade(alembic_config(path), "head")
    with closing(sqlite3.connect(path)) as connection:
        _insert(connection, 1, NOT_READY, "pending")
        _insert(connection, 2, NOT_READY, "error")
        _insert(connection, 3, NOT_READY, "deleting")
        connection.commit()

    with caplog.at_level(logging.DEBUG, logger=LOGGER):
        warn_stored_image_refs(_settings(path, ("docker.io",)))

    assert _ours(caplog) == []


# --- never refuses, never raises -----------------------------------------------------------


def test_a_missing_sqlite_file_is_not_created_and_gives_no_crash(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    path = tmp_path / "absent.db"

    with caplog.at_level(logging.DEBUG, logger=LOGGER):
        warn_stored_image_refs(_settings(path, ("docker.io",)))

    assert not path.exists()
    assert _warnings(caplog) == []


def test_an_unmigrated_database_gives_no_crash(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    path = tmp_path / "empty.db"
    sqlite3.connect(path).close()

    with caplog.at_level(logging.DEBUG, logger=LOGGER):
        warn_stored_image_refs(_settings(path, ("docker.io",)))

    assert _warnings(caplog) == []


def test_an_unreachable_postgres_url_gives_no_crash(caplog: pytest.LogCaptureFixture) -> None:
    settings = Settings(
        database_url="postgresql+asyncpg://127.0.0.1:1/nodb",
        environment="dev",
        role="api",
        allowed_registries=("docker.io",),
    )

    with caplog.at_level(logging.DEBUG, logger=LOGGER):
        warn_stored_image_refs(settings)

    assert _warnings(caplog) == []
    for record in _ours(caplog):
        assert "127.0.0.1" not in record.getMessage()


# --- the start -----------------------------------------------------------------------------


def _wire(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> list[dict[str, Any]]:
    runs: list[dict[str, Any]] = []
    monkeypatch.setattr(server_main, "_load_settings", lambda args: settings)
    monkeypatch.setattr(server_main, "check_schema", lambda resolved: None)
    monkeypatch.setattr(server_main, "create_app", lambda resolved: object())
    monkeypatch.setattr(server_main, "build_worker_app", lambda resolved: object())
    monkeypatch.setattr(server_main, "raise_open_file_limit", lambda need: None)
    monkeypatch.setattr(server_main.uvicorn, "run", lambda app, **kwargs: runs.append(kwargs))
    return runs


def test_a_prod_start_warns_and_does_not_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    path = _database(tmp_path / "prod.db")
    runs = _wire(monkeypatch, _settings(path, ("docker.io",), environment="prod"))

    with caplog.at_level(logging.WARNING, logger=LOGGER):
        server_main.main([])

    assert len(runs) == 1
    assert len(_warnings(caplog)) == 1


@pytest.mark.parametrize("role", ["all", "api"])
def test_the_api_roles_run_the_check(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    role: str,
) -> None:
    path = _database(tmp_path / f"{role}.db")
    runs = _wire(monkeypatch, _settings(path, ("docker.io",), role=role))

    with caplog.at_level(logging.WARNING, logger=LOGGER):
        server_main.main([])

    assert len(runs) == 1
    assert len(_warnings(caplog)) == 1


def test_the_worker_role_does_not_run_the_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    path = _database(tmp_path / "worker.db")
    runs = _wire(monkeypatch, _settings(path, ("docker.io",), role="worker"))

    with caplog.at_level(logging.DEBUG, logger=LOGGER):
        server_main.main([])

    assert len(runs) == 1
    assert _ours(caplog) == []


def test_the_check_runs_after_the_schema_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _database(tmp_path / "order.db")
    runs = _wire(monkeypatch, _settings(path, ("docker.io",)))
    order: list[str] = []
    monkeypatch.setattr(server_main, "check_schema", lambda resolved: order.append("schema"))
    monkeypatch.setattr(
        server_main, "warn_stored_image_refs", lambda resolved: order.append("refs"), raising=False
    )

    server_main.main([])

    assert order == ["schema", "refs"]
    assert len(runs) == 1


def test_create_app_does_not_run_the_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[Settings] = []
    monkeypatch.setattr(server_main, "check_preflight", lambda settings: None)
    monkeypatch.setattr(server_main, "build_app", lambda settings: object())
    monkeypatch.setattr(server_main, "_configure_logging", lambda level: None)
    monkeypatch.setattr(server_main, "warn_stored_image_refs", calls.append, raising=False)

    server_main.create_app(_settings(tmp_path / "factory.db"))

    assert calls == []

"""B225 and B252: the database revision check that ``sandfort-server`` runs once at start."""

import logging
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory

import sandfort.main as server_main
from sandfort.config import Settings
from sandfort.preflight import ConfigurationError
from sandfort.schema_check import check_schema, schema_findings
from test_db import alembic_config

LOGGER = "sandfort.schema_check"
LOSS_COLUMN = "loss_intervals"
SUMMARY_TABLE = "egress_reporters"
SIGNING_VALUE = "x" * 40


def _settings(
    path: Path, *, environment: str = "prod", role: str = "api", **extra: Any
) -> Settings:
    return Settings(
        database_url=f"sqlite+aiosqlite:///{path}", environment=environment, role=role, **extra
    )


def _head(config: Config) -> str:
    heads = ScriptDirectory.from_config(config).get_heads()
    assert len(heads) == 1
    return heads[0]


def _migrate(path: Path, revision: str = "head") -> Config:
    config = alembic_config(path)
    command.upgrade(config, revision)
    return config


def _sql(path: Path, statement: str) -> None:
    with closing(sqlite3.connect(path)) as connection:
        connection.execute(statement)
        connection.commit()


def _database_with_old_0032(path: Path) -> None:
    """A database at head whose egress_reporters table lacks the column (the pre-B210 0032)."""
    _migrate(path)
    _sql(path, f"ALTER TABLE {SUMMARY_TABLE} DROP COLUMN {LOSS_COLUMN}")


# --- the revision --------------------------------------------------------------------------


def test_a_database_at_the_head_passes_in_prod(tmp_path: Path) -> None:
    path = tmp_path / "head.db"
    _migrate(path)

    assert schema_findings(_settings(path)) == []
    check_schema(_settings(path))  # does not raise


def test_a_database_one_revision_behind_refuses_in_prod_naming_both_revisions(
    tmp_path: Path,
) -> None:
    path = tmp_path / "behind.db"
    config = _migrate(path, "0031")
    head = _head(config)

    with pytest.raises(ConfigurationError) as refused:
        check_schema(_settings(path))

    assert len(refused.value.findings) == 1
    line = refused.value.findings[0]
    assert "0031" in line
    assert head in line
    assert "alembic upgrade head" in line


def test_a_database_one_revision_behind_only_warns_outside_prod(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    path = tmp_path / "behind-dev.db"
    _migrate(path, "0031")

    with caplog.at_level(logging.WARNING, logger=LOGGER):
        check_schema(_settings(path, environment="dev"))

    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1
    assert "0031" in warnings[0].getMessage()


def test_a_database_without_an_alembic_version_table_refuses_in_prod(tmp_path: Path) -> None:
    path = tmp_path / "unmigrated.db"
    _sql(path, "CREATE TABLE unrelated (id INTEGER)")

    with pytest.raises(ConfigurationError) as refused:
        check_schema(_settings(path))

    line = refused.value.findings[0]
    assert "alembic_version" in line
    assert "alembic upgrade head" in line


def test_a_missing_sqlite_file_refuses_in_prod_and_is_not_created(tmp_path: Path) -> None:
    path = tmp_path / "absent.db"

    with pytest.raises(ConfigurationError):
        check_schema(_settings(path))

    assert not path.exists()


def test_an_unknown_revision_refuses_in_prod_naming_both_revisions(tmp_path: Path) -> None:
    path = tmp_path / "ahead.db"
    config = _migrate(path)
    _sql(path, "UPDATE alembic_version SET version_num = '9999'")

    with pytest.raises(ConfigurationError) as refused:
        check_schema(_settings(path))

    line = refused.value.findings[0]
    assert "9999" in line
    assert _head(config) in line


def test_an_unknown_revision_only_warns_outside_prod(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    path = tmp_path / "ahead-dev.db"
    _migrate(path)
    _sql(path, "UPDATE alembic_version SET version_num = '9999'")

    with caplog.at_level(logging.WARNING, logger=LOGGER):
        check_schema(_settings(path, environment="dev"))

    assert any("9999" in record.getMessage() for record in caplog.records)


# --- B252: the loss_intervals column --------------------------------------------------------


@pytest.mark.parametrize(
    "extra",
    [
        {"role": "all"},
        {"role": "worker"},
        {"role": "api", "egress_report_route_enabled": True, "egress_secret": SIGNING_VALUE},
    ],
    ids=["role-all", "role-worker", "report-route"],
)
def test_a_missing_loss_intervals_column_refuses_in_prod_with_the_reset_message(
    tmp_path: Path, extra: dict[str, Any]
) -> None:
    path = tmp_path / "old0032.db"
    _database_with_old_0032(path)

    with pytest.raises(ConfigurationError) as refused:
        check_schema(_settings(path, **extra))

    assert len(refused.value.findings) == 1
    line = refused.value.findings[0]
    assert LOSS_COLUMN in line
    assert "0032" in line
    assert "alembic downgrade 0031" in line
    assert "alembic upgrade head" in line


def test_a_missing_loss_intervals_column_is_ignored_when_nothing_uses_the_summaries(
    tmp_path: Path,
) -> None:
    path = tmp_path / "old0032-api.db"
    _database_with_old_0032(path)

    assert schema_findings(_settings(path, role="api")) == []


def test_a_missing_loss_intervals_column_only_warns_outside_prod(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    path = tmp_path / "old0032-dev.db"
    _database_with_old_0032(path)

    with caplog.at_level(logging.WARNING, logger=LOGGER):
        check_schema(_settings(path, environment="dev", role="all"))

    assert any(LOSS_COLUMN in record.getMessage() for record in caplog.records)


def test_the_column_check_does_not_repeat_the_revision_finding_before_0032(
    tmp_path: Path,
) -> None:
    path = tmp_path / "pre0032.db"
    _migrate(path, "0031")

    findings = schema_findings(_settings(path, role="all"))

    assert len(findings) == 1
    assert "0031" in findings[0]


# --- an unreachable database ----------------------------------------------------------------


def test_an_unreachable_server_warns_and_goes_on_even_in_prod(
    caplog: pytest.LogCaptureFixture,
) -> None:
    settings = Settings(
        database_url="postgresql+asyncpg://127.0.0.1:1/none",
        environment="prod",
        role="all",
    )

    with caplog.at_level(logging.WARNING, logger=LOGGER):
        check_schema(settings)

    assert any("could not be reached" in record.getMessage() for record in caplog.records)


def test_an_unopenable_sqlite_file_warns_and_goes_on_even_in_prod(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    path = tmp_path / "is-a-directory.db"
    path.mkdir()

    with caplog.at_level(logging.WARNING, logger=LOGGER):
        check_schema(_settings(path, role="all"))

    assert any("could not be reached" in record.getMessage() for record in caplog.records)


def test_an_in_memory_database_is_not_checked() -> None:
    settings = Settings(database_url="sqlite+aiosqlite://", environment="prod", role="all")

    assert schema_findings(settings) == []


# --- sandfort-server wiring -----------------------------------------------------------------


def _wire(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> list[dict[str, Any]]:
    """``main`` with the settings fixed and every server start recorded instead of run."""
    runs: list[dict[str, Any]] = []
    monkeypatch.setattr(server_main, "_load_settings", lambda args: settings)
    monkeypatch.setattr(server_main, "create_app", lambda resolved: object())
    monkeypatch.setattr(server_main, "build_worker_app", lambda resolved: object())
    monkeypatch.setattr(server_main, "raise_open_file_limit", lambda need: None)
    monkeypatch.setattr(server_main.uvicorn, "run", lambda app, **kwargs: runs.append(kwargs))
    return runs


def test_main_exits_2_in_prod_on_a_database_behind_the_head(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "wired-behind.db"
    _migrate(path, "0031")
    runs = _wire(monkeypatch, _settings(path))

    with pytest.raises(SystemExit) as exited:
        server_main.main([])

    assert exited.value.code == 2
    assert runs == []
    errors = [line for line in capsys.readouterr().err.splitlines() if line]
    assert len(errors) == 1
    assert errors[0].startswith("error: ")
    assert "alembic upgrade head" in errors[0]


def test_main_starts_in_prod_on_a_database_at_the_head(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "wired-head.db"
    _migrate(path)
    runs = _wire(monkeypatch, _settings(path))

    server_main.main([])

    assert len(runs) == 1


def test_main_starts_in_dev_on_a_database_behind_the_head(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "wired-dev.db"
    _migrate(path, "0031")
    runs = _wire(monkeypatch, _settings(path, environment="dev"))

    server_main.main([])

    assert len(runs) == 1


def test_create_app_does_not_run_the_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The factory (tests, ``uvicorn --factory``) stays as it was."""
    calls: list[Settings] = []
    monkeypatch.setattr(server_main, "check_preflight", lambda settings: None)
    monkeypatch.setattr(server_main, "build_app", lambda settings: object())
    monkeypatch.setattr(server_main, "_configure_logging", lambda level: None)
    monkeypatch.setattr(server_main, "check_schema", calls.append, raising=False)

    server_main.create_app(_settings(tmp_path / "factory.db", environment="dev"))

    assert calls == []

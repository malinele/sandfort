"""Migration 0032 (B5 phase 2b): three egress summary tables and the seeded state row."""

import sqlite3
from contextlib import closing
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory

from test_db import ROOT

B5_TABLES = {"egress_reporters", "egress_summary_buckets", "egress_summary_state"}
EPOCH_TEXT = "1970-01-01 00:00:00"


def _config(database: Path) -> Config:
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", f"sqlite:///{database}")
    return config


def _tables(database: Path) -> set[str]:
    with closing(sqlite3.connect(database)) as connection:
        rows = connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
        return {row[0] for row in rows}


def _state_rows(database: Path) -> list[tuple[object, ...]]:
    with closing(sqlite3.connect(database)) as connection:
        query = "SELECT id, closed_through, written_through FROM egress_summary_state"
        return connection.execute(query).fetchall()


def _index_columns(database: Path, table: str) -> list[list[str]]:
    with closing(sqlite3.connect(database)) as connection:
        names = [row[1] for row in connection.execute(f"PRAGMA index_list({table})")]
        return [
            [row[2] for row in connection.execute(f"PRAGMA index_info({name})")]
            for name in names
            if not name.startswith("sqlite_autoindex")
        ]


def test_0032_is_the_only_head_and_follows_0031() -> None:
    script = ScriptDirectory.from_config(Config(str(ROOT / "alembic.ini")))
    revision = script.get_revision("0032")

    assert script.get_heads() == ["0032"]
    assert revision is not None and revision.down_revision == "0031"


def test_upgrade_creates_the_tables_and_seeds_one_state_row_at_the_epoch(tmp_path: Path) -> None:
    database = tmp_path / "b5.db"
    command.upgrade(_config(database), "0031")
    assert not B5_TABLES & _tables(database)

    command.upgrade(_config(database), "head")

    assert B5_TABLES <= _tables(database)
    rows = _state_rows(database)
    assert len(rows) == 1
    row_id, closed, written = rows[0]
    assert row_id == 1
    assert str(closed).startswith(EPOCH_TEXT) and str(written).startswith(EPOCH_TEXT)


def test_upgrade_builds_the_indexes_of_the_decisions(tmp_path: Path) -> None:
    database = tmp_path / "b5-index.db"
    command.upgrade(_config(database), "head")

    reporters = _index_columns(database, "egress_reporters")
    assert ["ended_at", "last_seen_at", "acked_until"] in reporters
    assert ["last_seen_at"] in reporters
    buckets = _index_columns(database, "egress_summary_buckets")
    assert ["window_end"] in buckets and ["window_start"] in buckets


def test_reporters_keep_one_json_list_of_loss_intervals_not_a_pair(tmp_path: Path) -> None:
    database = tmp_path / "b5-loss.db"
    command.upgrade(_config(database), "head")

    with closing(sqlite3.connect(database)) as connection:
        columns = {
            row[1]: (row[3], row[4])
            for row in connection.execute("PRAGMA table_info(egress_reporters)")
        }
    assert "loss_since" not in columns and "loss_until" not in columns  # B210
    assert columns["loss_intervals"] == (1, "'[]'")  # NOT NULL, default an empty list


def test_downgrade_drops_every_table_and_upgrade_seeds_one_row_again(tmp_path: Path) -> None:
    database = tmp_path / "b5-down.db"
    config = _config(database)
    command.upgrade(config, "head")

    command.downgrade(config, "0031")
    assert not B5_TABLES & _tables(database)
    assert "webhook_endpoints" in _tables(database)

    command.upgrade(config, "head")
    assert len(_state_rows(database)) == 1

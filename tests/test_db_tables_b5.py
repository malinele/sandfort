# ruff: noqa: F401, F811  (the fixture imported from test_db is used by name)
"""B5 phase 2b tables on the shared metadata, the successor index and the window lock key.

``test_duplicate_org_slug_raises_conflict`` moved here unchanged from ``tests/test_db.py``,
which is at its recorded line ceiling, to make room for the three new entries of
``EXPECTED_TABLES``.
"""

import pytest

from sandfort.db.base import Base
from sandfort.db.repositories.egress_watermarks import WINDOW_LOCK_KEY
from sandfort.errors import Conflict
from sandfort.services.admission import HOST_ADMISSION_LOCK_KEY
from test_db import EXPECTED_TABLES, Factory, commit_all, factory, make_org

B5_TABLES = {"egress_reporters", "egress_summary_buckets", "egress_summary_state"}
INT64_MAX = 2**63 - 1


async def test_duplicate_org_slug_raises_conflict(factory: Factory) -> None:
    await commit_all(factory, orgs=(make_org("acme"),))

    with pytest.raises(Conflict):
        await commit_all(factory, orgs=(make_org("acme"),))


def test_the_three_tables_are_registered_and_expected() -> None:
    import sandfort.db.models  # noqa: F401  (registers every table)

    assert B5_TABLES <= set(Base.metadata.tables)
    assert B5_TABLES <= EXPECTED_TABLES


def _index_columns(table: str) -> dict[str, list[str]]:
    import sandfort.db.models  # noqa: F401

    return {
        str(index.name): [column.name for column in index.columns]
        for index in Base.metadata.tables[table].indexes
    }


def test_the_successor_index_holds_ended_last_seen_and_acked_until_in_that_order() -> None:
    assert ["ended_at", "last_seen_at", "acked_until"] in _index_columns(
        "egress_reporters"
    ).values()
    assert ["last_seen_at"] in _index_columns("egress_reporters").values()


def test_buckets_are_indexed_on_window_end_and_window_start() -> None:
    columns = list(_index_columns("egress_summary_buckets").values())
    assert ["window_end"] in columns
    assert ["window_start"] in columns


def test_the_bucket_key_holds_window_end() -> None:
    import sandfort.db.models  # noqa: F401

    key = [c.name for c in Base.metadata.tables["egress_summary_buckets"].primary_key]
    assert key == ["sandbox_id", "window_start", "window_end"]


def test_the_window_lock_key_is_not_the_host_admission_key() -> None:
    assert WINDOW_LOCK_KEY != HOST_ADMISSION_LOCK_KEY
    assert 0 < WINDOW_LOCK_KEY <= INT64_MAX

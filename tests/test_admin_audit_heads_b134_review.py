"""Review follow-up for ``audit-heads`` and ``audit-verify --head`` (B134, round 116).

Covers the ``--append`` repair of a file with no final newline, which head of an org is the one
compared, a bounded-memory read of a large anchor file, the file checks (FIFO, hard link, loose
mode), the per-row cost of ``audit-verify --head`` with many heads, and the wording and the cron
example in the docs. It reuses the fixtures of ``test_admin_audit_heads_b134``.
"""

import asyncio
import json
import os
import shutil
import stat
import subprocess
import threading
import tracemalloc
from pathlib import Path

import pytest
from sqlalchemy import update
from tests.test_admin_audit_heads_b134 import (  # noqa: F401
    ROWS,
    Seed,
    _record,
    database,
    head_lines,
    heads,
    open_factory,
    verify,
)

from sandfort import admin_audit_heads
from sandfort.services.audit_chain_head import HeadWatcher

ROOT = Path(__file__).resolve().parents[1]
OWNER_ONLY = 0o600
LOOSE_MODE = 0o644
BIG_FILE_LINES = 20_000
BIG_FILE_ORGS = 200
BIG_FILE_PEAK_BYTES = 3_000_000
JOIN_SECONDS = 15


@pytest.fixture
def seeded(database: Seed) -> Seed:  # noqa: F811
    """The two seeded orgs of ``test_admin_audit_heads_b134``, under a name ruff accepts."""
    return database


def _rewrite_hash(url: str, row_id: str, value: str) -> None:
    async def run() -> None:
        from sandfort.db.models.audit import AuditRow

        async with open_factory(url) as factory, factory.begin() as session:
            await session.execute(update(AuditRow).where(AuditRow.id == row_id).values(hash=value))

    asyncio.run(run())


def test_an_anchor_file_without_a_final_newline_is_repaired_before_appending(
    seeded: Seed, tmp_path: Path
) -> None:
    anchor = tmp_path / "heads.ndjson"
    assert heads("--append", str(anchor))[0] == 0
    anchor.write_text(anchor.read_text().rstrip("\n"))
    asyncio.run(_record(seeded.url, seeded.first, 1, start=ROWS))

    code, output = heads("--append", str(anchor))

    assert code == 0, output
    lines = anchor.read_text().splitlines()
    assert len(lines) == 3
    assert all(json.loads(line)["type"] == "audit_head" for line in lines)
    code, output = verify("--head", str(anchor))
    assert code == 0, output


def test_the_newest_head_of_an_org_is_the_one_compared(seeded: Seed, tmp_path: Path) -> None:
    anchor = tmp_path / "heads.ndjson"
    assert heads("--append", str(anchor))[0] == 0
    asyncio.run(_record(seeded.url, seeded.first, 1, start=ROWS))
    assert heads("--append", str(anchor))[0] == 0
    assert len(head_lines(anchor)) == 3

    code, output = heads("--append", str(anchor))

    assert code == 0, output
    assert len(head_lines(anchor)) == 3


def test_a_changed_hash_on_the_same_row_appends_a_new_head(seeded: Seed, tmp_path: Path) -> None:
    anchor = tmp_path / "heads.ndjson"
    assert heads("--append", str(anchor))[0] == 0
    newest = next(line["row_id"] for line in head_lines(anchor) if line["org_id"] == seeded.first)
    _rewrite_hash(seeded.url, str(newest), "f" * 64)

    assert heads("--append", str(anchor))[0] == 0

    appended = [line for line in head_lines(anchor) if line["org_id"] == seeded.first]
    assert len(appended) == 2
    assert appended[0]["row_id"] == appended[1]["row_id"]
    assert appended[0]["hash"] != appended[1]["hash"]


def _template_line(seeded: Seed, tmp_path: Path) -> dict[str, object]:
    anchor = tmp_path / "template.ndjson"
    assert heads("--append", str(anchor))[0] == 0
    return head_lines(anchor)[0]


def test_a_large_anchor_file_is_read_in_bounded_memory(seeded: Seed, tmp_path: Path) -> None:
    template = _template_line(seeded, tmp_path)
    anchor = tmp_path / "big.ndjson"
    with anchor.open("w") as handle:
        for index in range(BIG_FILE_LINES):
            record = {
                **template,
                "org_id": f"org_{index % BIG_FILE_ORGS:04d}",
                "row_id": f"aud_{index:08d}",
            }
            handle.write(json.dumps(record) + "\n")
    tracemalloc.start()
    try:
        newest, needs_newline = admin_audit_heads._read_existing(anchor)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert len(newest) == BIG_FILE_ORGS
    assert not needs_newline
    assert peak < BIG_FILE_PEAK_BYTES
    assert newest["org_0000"][0] == f"aud_{BIG_FILE_LINES - BIG_FILE_ORGS:08d}"


def test_a_single_line_over_the_cap_is_refused(seeded: Seed, tmp_path: Path) -> None:
    anchor = tmp_path / "heads.ndjson"
    anchor.write_text("x" * (admin_audit_heads.MAX_LINE_BYTES + 10) + "\n")

    code, output = heads("--append", str(anchor))

    assert code == 1
    assert output.count("error:") == 1
    assert "longer than the cap" in output


def test_a_line_that_is_not_json_names_its_line_number(seeded: Seed, tmp_path: Path) -> None:
    template = _template_line(seeded, tmp_path)
    anchor = tmp_path / "heads.ndjson"
    anchor.write_text(json.dumps(template) + "\n" + json.dumps(template) + "\nnot json\n")

    code, output = heads("--append", str(anchor))

    assert code == 1
    assert "line 3 is not JSON" in output


def test_a_fifo_at_the_path_is_refused_without_blocking(seeded: Seed, tmp_path: Path) -> None:
    fifo = tmp_path / "heads.fifo"
    os.mkfifo(fifo)
    outcome: list[tuple[int, str]] = []
    worker = threading.Thread(target=lambda: outcome.append(heads("--append", str(fifo))))
    worker.daemon = True
    worker.start()
    worker.join(JOIN_SECONDS)
    blocked = worker.is_alive()
    if blocked:  # release the reader so the thread does not outlive the test
        release = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
        os.close(release)
        worker.join(JOIN_SECONDS)

    assert not blocked
    assert outcome[0][0] == 1
    assert outcome[0][1].count("error:") == 1
    assert "not a regular file" in outcome[0][1]


def test_a_hard_linked_anchor_file_is_refused(seeded: Seed, tmp_path: Path) -> None:
    anchor = tmp_path / "heads.ndjson"
    assert heads("--append", str(anchor))[0] == 0
    before = anchor.read_text()
    os.link(anchor, tmp_path / "second-name.ndjson")
    asyncio.run(_record(seeded.url, seeded.first, 1, start=ROWS))

    code, output = heads("--append", str(anchor))

    assert code == 1
    assert output.count("error:") == 1
    assert anchor.read_text() == before


def test_a_loose_mode_on_an_existing_owned_file_is_tightened(seeded: Seed, tmp_path: Path) -> None:
    anchor = tmp_path / "heads.ndjson"
    assert heads("--append", str(anchor))[0] == 0
    anchor.chmod(LOOSE_MODE)

    assert heads("--append", str(anchor))[0] == 0

    assert stat.S_IMODE(anchor.stat().st_mode) == OWNER_ONLY


def test_audit_verify_calls_a_watcher_only_for_the_row_its_head_names(
    seeded: Seed, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    anchor = tmp_path / "heads.ndjson"
    for step in range(6):
        asyncio.run(_record(seeded.url, seeded.first, 1, start=ROWS + step))
        assert heads("--append", str(anchor))[0] == 0
    head_count = len(head_lines(anchor))
    calls: list[str] = []
    original = HeadWatcher.observe

    def counting(self: HeadWatcher, row: object) -> None:
        calls.append("observe")
        original(self, row)  # type: ignore[arg-type]

    monkeypatch.setattr(HeadWatcher, "observe", counting)

    code, output = verify("--head", str(anchor))

    assert code == 0, output
    assert head_count == 7
    assert len(calls) == head_count


def _cron_example() -> str:
    text = (ROOT / "docs/operations.md").read_text()
    return next(line for line in text.splitlines() if "compose.prod.yml run" in line)


def test_the_cron_example_takes_a_lock_and_the_docs_name_the_compose_variables() -> None:
    operations = (ROOT / "docs/operations.md").read_text()

    assert "flock -n" in _cron_example()
    assert "deploy/.env" in operations
    assert "POSTGRES_PASSWORD" in operations
    assert "DOCKER_GID" in operations
    assert "must not overlap" in operations
    assert "rotate" in operations.lower()


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker compose is not installed")
def test_the_compose_file_resolves_with_the_documented_dot_env_alone(tmp_path: Path) -> None:
    deploy = tmp_path / "deploy"
    deploy.mkdir()
    shutil.copy(ROOT / "deploy/compose.prod.yml", deploy / "compose.prod.yml")
    (deploy / "sandfort.env").write_text("")
    (deploy / ".env").write_text("POSTGRES_PASSWORD=pw123\nDOCKER_GID=999\n")
    clean = {
        name: value
        for name, value in os.environ.items()
        if name not in {"POSTGRES_PASSWORD", "DOCKER_GID", "COMPOSE_FILE"}
    }

    done = subprocess.run(
        ["docker", "compose", "-f", str(deploy / "compose.prod.yml"), "config", "--quiet"],
        env=clean,
        capture_output=True,
        text=True,
        check=False,
    )

    assert done.returncode == 0, done.stderr


def test_nothing_claims_the_command_opens_no_network_connection() -> None:
    texts = [
        (ROOT / "docs/operations.md").read_text(),
        (ROOT / "docs/audit-for-reviewers.md").read_text(),
        (ROOT / "CHANGELOG.md").read_text(),
        Path(admin_audit_heads.__file__).read_text(),
    ]

    for text in texts:
        assert "never opens a network connection" not in text
        assert "Nothing is sent over a network" not in text

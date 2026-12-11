# ruff: noqa: F401, F811  (the rig fixture and the helpers are imported from the e2e module)
"""B224: the rows of the egress summary closer verify with ``audit-verify`` on a keyed chain.

``test_egress_summary_e2e_b5.py`` checks the chain with ``verify_chain`` and no
``SANDFORT_AUDIT_CHAIN_KEY``. Here the key is set in the test itself (the conftest scrubs it
before every test), one window is driven through decide, tick, heartbeats and close, and the
admin CLI verifies the database the closer wrote. The model is ``test_admin_audit_head_r60.py``.
The CLI runs in a thread because it starts its own event loop.
"""

import asyncio
import sqlite3

import pytest
from typer.testing import CliRunner

from sandfort import admin_cli
from test_egress_summary_e2e_b5 import LIVE_PAST_W1, Rig, details, rig

CHAIN_ENV = "SANDFORT_AUDIT_CHAIN_KEY"
URL_ENV = "SANDFORT_DATABASE_URL"
CHAIN_KEY = "k" * 40
OTHER_KEY = "o" * 40
EXIT_MISMATCH = 3
RUNNER = CliRunner()


async def audit_verify() -> tuple[int, str]:
    result = await asyncio.to_thread(RUNNER.invoke, admin_cli.app, ["audit-verify"])
    return result.exit_code, result.output


@pytest.fixture
async def keyed(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> Rig:
    """The rig with a chain key and the CLI pointed at its database, one row written."""
    monkeypatch.setenv(CHAIN_ENV, CHAIN_KEY)
    monkeypatch.setenv(URL_ENV, rig.app.state.engine.url.render_as_string(hide_password=False))
    live = rig.world.live
    rig.decide(live, "allowed", 3)
    rig.decide(live, "allowlist", 2)
    await rig.tick()
    await rig.heartbeats_until(LIVE_PAST_W1)
    closed = await rig.close()
    assert (closed.rows, closed.failed) == (1, ())
    assert details((await rig.rows())[live])["allowed"] == 3
    return rig


async def test_the_closer_rows_pass_audit_verify_with_the_chain_key(keyed: Rig) -> None:
    code, output = await audit_verify()

    assert code == 0, output
    assert "ok: 1 audit rows verified" in output


async def test_audit_verify_fails_for_a_different_chain_key(
    keyed: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(CHAIN_ENV, OTHER_KEY)

    code, output = await audit_verify()

    assert code == EXIT_MISMATCH, output
    assert "audit chain broken" in output


async def test_audit_verify_fails_for_a_row_changed_after_the_closer_wrote_it(keyed: Rig) -> None:
    url = keyed.app.state.engine.url
    with sqlite3.connect(url.database) as connection:
        changed = connection.execute(
            "UPDATE audit_events SET target_id = ? WHERE action = ?",
            ("sbx_other", "sandbox.egress_summary"),
        ).rowcount
    assert changed == 1

    code, output = await audit_verify()

    assert code == EXIT_MISMATCH, output
    assert "audit chain broken" in output

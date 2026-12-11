# ruff: noqa: F401, F811  (the rig fixture and the helpers are imported from the e2e module)
"""B228: a count and a loss that arrive after their window closed are carried, end to end.

The rule (``carried_from_for``, ``egress_summary_rules.py``) is held by the unit tests. None of
the four scenarios of ``test_egress_summary_e2e_b5.py`` carries a count from an earlier window
into a later row, so a closer that never sets ``carried_from`` passed all of them.
"""

from datetime import timedelta

import httpx

from sandfort.egress.report_wire import REPORT_PATH, encode_report
from test_egress_report_apply_b5 import entry, report
from test_egress_report_route_b5 import AUTH, sign
from test_egress_summary_e2e_b5 import MINUTE, T0, W1, Rig, details, rig

LATE_AGE_S = 1200  # the body's tally ended 20 minutes before it arrived, in the window of T0


async def test_a_body_that_arrives_after_its_window_closed_is_carried_into_the_open_row(
    rig: Rig,
) -> None:
    live = rig.world.live
    await rig.tick()  # the client's own instance is known to the api
    closed_first = await rig.close(T0 + 26 * MINUTE)  # the window of T0 closes: it holds nothing
    assert closed_first.rows == 0
    body = encode_report(
        report(1, [entry(live, allowed=2, lost=1)], instance="late", age_s=LATE_AGE_S)
    )
    async with httpx.AsyncClient(transport=rig.gate, base_url="http://api.test") as sender:
        answer = await sender.post(
            REPORT_PATH, content=body,
            headers={AUTH: sign(body, rig.clocks.wall), "Content-Type": "application/json"},
        )  # fmt: skip
    assert answer.status_code == 200, answer.text

    await rig.heartbeats_until(T0 + 31 * MINUTE + timedelta(seconds=10))
    closed = await rig.close()

    assert (closed.rows, closed.failed) == (1, ())
    row = details((await rig.rows())[live])
    assert (row["window_start"], row["window_end"]) == (W1[0].isoformat(), W1[1].isoformat())
    assert (row["allowed"], row["carried"], row["lost"]) == (0, 2, 1)
    assert row["carried_from"] == T0.isoformat()  # the start of the window the body belonged to
    assert row["complete"] is False
    assert await rig.chain_findings() == []
    rig.assert_every_answer_signed({200})

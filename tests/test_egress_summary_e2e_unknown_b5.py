# ruff: noqa: F401, F811  (the rig fixture and the helpers are imported from the e2e module)
"""B223: a denied class outside the per-sandbox set reaches the closed row as ``unknown``.

``test_egress_summary_e2e_b5.py`` has four scenarios and none sends a class that
``PER_SANDBOX_CLASSES`` does not name, so the ``unknown`` key of a row was only held by the unit
tests of ``summary_details``. Here a hand-built signed report with a well-formed class name from
a newer proxy goes through the real app, the closer and the audit chain.
"""

import httpx

from sandfort.domain.egress_summary import PER_SANDBOX_CLASSES
from sandfort.egress.report_wire import REPORT_PATH, encode_report
from test_egress_report_apply_b5 import INSTANCE, entry, report
from test_egress_report_route_b5 import AUTH, sign
from test_egress_summary_e2e_b5 import LIVE_PAST_W1, W1, Rig, details, rig

FUTURE = "future_class"


async def test_a_class_a_newer_proxy_sends_is_counted_as_unknown_and_never_as_a_key(
    rig: Rig,
) -> None:
    assert FUTURE not in PER_SANDBOX_CLASSES
    live = rig.world.live
    body = encode_report(
        report(1, [entry(live, allowed=1, denied={FUTURE: 2, "allowlist": 1})], instance=INSTANCE)
    )
    async with httpx.AsyncClient(transport=rig.gate, base_url="http://api.test") as sender:
        answer = await sender.post(
            REPORT_PATH, content=body,
            headers={AUTH: sign(body, rig.clocks.wall), "Content-Type": "application/json"},
        )  # fmt: skip
    assert answer.status_code == 200, answer.text

    await rig.tick()
    await rig.heartbeats_until(LIVE_PAST_W1)
    closed = await rig.close()

    assert (closed.rows, closed.buckets, closed.failed) == (1, 1, ())
    row = details((await rig.rows())[live])
    assert row["unknown"] == 2
    assert row["denied"] == {"allowlist": 1}  # the unknown class is in no denied key
    assert FUTURE not in row["denied"]
    assert row["allowed"] == 1
    assert (row["window_start"], row["window_end"]) == (W1[0].isoformat(), W1[1].isoformat())
    assert await rig.chain_findings() == []
    rig.assert_every_answer_signed({200})

"""B147 (round 117): the v2 policy read family asks the route about a sandbox it does not know.

The fake route in ``tests/egress_policy_v2_support.py`` answers ``found: false`` for an id that
is not in its records. Marking every sandbox ``found`` there (``"found": True``) passed all 58
tests of the read family, because none of them asked about an unknown id. These cases do: the
client returns an entry with ``found`` false and no rules, and admission refuses the unknown
sandbox with a 407 before any slot or dial. ``found: false`` is also covered against the real
route in ``tests/test_egress_policy_route_v2.py`` and ``tests/test_egress_policy_client_v2.py``.
"""

import json

import pytest
import tests.egress_policy_v2_support as support
from tests.egress_policy_v2_support import SANDBOX, A, Route, Steps, _admit, _v2

import sandfort.egress.admission as adm
from sandfort.egress.policy_client import PolicyClient
from sandfort.egress.relay import Deny

route = support.route  # the fixture lives in the support module

UNKNOWN = "sbx_unknown"


async def test_the_fake_route_answers_found_false_for_an_unknown_id(
    route: tuple[Route, PolicyClient],
) -> None:
    fake, client = route
    fake.set([A], None)

    entry = await client.lookup(UNKNOWN)

    assert json.loads(fake.sent[-1].content)["sandbox_ids"] == [UNKNOWN]
    assert entry.found is False
    assert entry.rules == ()
    assert entry.tls is None and entry.malformed is False


async def test_a_known_and_an_unknown_id_in_one_request_keep_their_own_found(
    route: tuple[Route, PolicyClient],
) -> None:
    fake, client = route
    fake.set([A], None)

    await client.refresh_many([SANDBOX, UNKNOWN])
    known, unknown = await client.lookup(SANDBOX), await client.lookup(UNKNOWN)

    assert len(fake.sent) == 1
    assert json.loads(fake.sent[0].content)["sandbox_ids"] == [SANDBOX, UNKNOWN]
    assert (known.found, unknown.found) == (True, False)
    assert known.rules == (A,)


async def test_an_unknown_sandbox_is_refused_407_before_any_slot_or_dial(
    route: tuple[Route, PolicyClient],
) -> None:
    fake, client = route
    fake.set([A], None)  # the route knows SANDBOX only, the credential names another sandbox
    credential = _v2()
    other = type(credential)(
        UNKNOWN, 2, (), credential.epoch, credential.issued_at, credential.expires_at
    )
    seen, steps = adm.Seen(), Steps()

    with pytest.raises(Deny) as raised:
        await _admit(client, A, seen, steps, other)

    assert raised.value.status == 407
    assert "no policy for sandbox" in raised.value.detail
    assert steps.calls == []

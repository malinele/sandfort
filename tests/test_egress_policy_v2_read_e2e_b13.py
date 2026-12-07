"""B13 phase 1d (round 114): the proxy's PolicyClient against the api's real v2 policy route.

The api app comes from ``make_app`` (``tests/test_egress_tls_api_r108.py``) and the client talks
to it through ``httpx.ASGITransport``. The hermetic route and wire tests are in
``tests/test_egress_policy_v2_read_b13.py`` and ``tests/test_egress_policy_v2_read_proxy_b13.py``.
"""

import httpx
from tests.test_egress_tls_api_r108 import (  # noqa: F401 - make_app is a fixture
    ALLOWLIST,
    AppFactory,
    make_app,
    post_create,
    seed,
)
from tests.test_egress_tls_api_r108 import SECRET as API_SECRET

import sandfort.egress.policy_wire as wire
from sandfort.egress.policy_client import PolicyClient


async def test_the_client_reads_tls_from_the_real_v2_route(make_app: AppFactory) -> None:  # noqa: F811
    app, _, key, with_tls = await seed(make_app)
    plain = (await post_create(app, key, name="plain", egress_allowlist=ALLOWLIST)).json()
    client = PolicyClient(
        "http://policy.test",
        API_SECRET,
        cache_s=5.0,
        timeout_s=5.0,
        max_stale_s=60.0,
        transport=httpx.ASGITransport(app=app),
    )
    try:
        tls_entry = await client.lookup(with_tls)
        plain_entry = await client.lookup(plain["data"]["id"])
    finally:
        await client.aclose()

    assert tls_entry.rules == tuple(ALLOWLIST)
    assert tls_entry.tls == (wire.TlsHost("api.example.com", ("GET", "POST"), ("/v1/",)),)
    assert tls_entry.terminates("api.example.com") and not tls_entry.terminates("git.example.com")
    assert plain_entry.rules == tuple(ALLOWLIST) and plain_entry.tls is None

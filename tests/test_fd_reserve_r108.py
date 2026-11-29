"""Round 108 (B48): the 1024 descriptor reserve behind the open-file warning, measured.

``tests/fd_reserve_harness.py`` runs the real API and preview proxy in this process (uvicorn on
loopback ports, SQLite, the fake driver) and drives them from a second process, so the
descriptors counted here are the server's alone. These tests pin what the harness found.
"""

import pytest
from tests.fd_reserve_harness import FdMeasurement, measure

from sandfort.config import Settings
from sandfort.fd_limit import DESCRIPTORS_PER_PREVIEW, RESERVED_DESCRIPTORS

STREAMS = 40
TERMINALS = 8
KEEPALIVES = 40
POSTGRES_POOL = 5 + 10  # Settings.database_pool_size + database_max_overflow, SQLite holds fewer
# The server builds its Docker client with max_pool_size=docker_thread_limit (driver.py), so the
# pool can hold that many daemon sockets, not docker-py's default of 10.
DOCKER_POOL = Settings().docker_thread_limit
ORGS_AT_EVERY_CAP = 10  # what the 1024 reserve is meant to carry at a minimum
SLACK = 4  # a few descriptors move with timing (a finishing TLS-less accept, a log handler)


@pytest.fixture(scope="module")
async def found() -> FdMeasurement:
    return await measure(streams=STREAMS, terminals=TERMINALS, keepalives=KEEPALIVES)


async def test_a_preview_stream_holds_two_descriptors(found: FdMeasurement) -> None:
    # Measured 2026-11-29 (macOS arm64, uvicorn 0.54, one process serving API and proxy, 100
    # streams): +200 descriptors, so 2 each, the client socket and the upstream socket.
    assert DESCRIPTORS_PER_PREVIEW == 2
    assert abs(found.streams_added - DESCRIPTORS_PER_PREVIEW * STREAMS) <= SLACK


async def test_an_idle_keepalive_client_holds_one_descriptor(found: FdMeasurement) -> None:
    assert abs(found.keepalives_added - KEEPALIVES) <= SLACK


async def test_a_terminal_websocket_holds_one_client_descriptor_on_the_fake_driver(
    found: FdMeasurement,
) -> None:
    # Measured: 8 terminals add 8. The Docker driver adds the hijacked exec socket (docker-py
    # measured the same day: 8 exec sockets added 9, one each plus one pooled connection), so a
    # real terminal costs two, as round 104 counted.
    assert abs(found.terminals_added - TERMINALS) <= SLACK


async def test_the_warm_idle_server_is_far_below_the_reserve(found: FdMeasurement) -> None:
    # Measured warm idle floor: 23 descriptors (two listeners, the event loop, the SQLite pool,
    # log and standard streams), 25 right after the clients close. A Postgres pool is at most
    # POSTGRES_POOL sockets and the Docker client at most DOCKER_POOL (64 at the defaults), added
    # on top of it.
    # Counted as the servers' own cost (idle minus the descriptors the process held before
    # they started), so descriptors left open by earlier tests in the same run do not count.
    assert found.server_cost < 40
    assert found.server_cost + POSTGRES_POOL + DOCKER_POOL < RESERVED_DESCRIPTORS // 8  # 102 < 128


async def test_the_reserve_carries_ten_orgs_at_every_per_org_cap(found: FdMeasurement) -> None:
    # The preview caps are not the only holders. Per org and per process the API caps live
    # terminals, async commands, log follow streams and volume transfers. Each holds a client
    # socket and, on the Docker driver, a daemon socket (two). Budget at the defaults:
    # floor 23 + 15 + 64 = 102, per org 2 * (8 + 16 + 16 + 2) = 84, so ten orgs fill 942 of 1024
    # and eleven (1026) would not fit. The reserve is a floor estimate, sound for about ten orgs.
    defaults = Settings()
    per_org = 2 * (
        defaults.max_ptys_per_org
        + defaults.max_async_commands_per_org
        + defaults.max_log_streams_per_org
        + defaults.max_volume_transfers_per_org
    )
    floor = found.server_cost + POSTGRES_POOL + DOCKER_POOL

    assert floor + ORGS_AT_EVERY_CAP * per_org <= RESERVED_DESCRIPTORS


async def test_descriptors_return_after_the_clients_close(found: FdMeasurement) -> None:
    assert found.after_close <= found.idle + SLACK

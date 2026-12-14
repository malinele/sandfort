"""B278 step 6: a per-key limit on failed image pulls of ``POST /v1/snapshots`` (register).

Ten failed pulls inside 600 s from one key (an API key, or a user for a session) turn the next
register into 429 ``RATE_LIMITED`` with ``Retry-After`` and no pull. A running pull holds a slot,
so concurrent registers cannot pass the limit. A policy 422 and a success are not counted, a
refusal writes no audit row, and an idempotent replay is never limited. FakeDriver over a temp
SQLite database migrated to head, with the driver's pin-pull replaced.
"""

import asyncio
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import httpx
import pytest
from fastapi import FastAPI

from sandfort.api import register_pull_limit as rpl
from sandfort.api.register_pull_limit import RegisterPullFailures, register_pull_key
from sandfort.auth.principal import Principal
from sandfort.auth.session_tokens import mint_session_token
from sandfort.clock import FrozenClock
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.org import Scope
from sandfort.domain.user import OrgMembership, OrgRole, User
from sandfort.drivers import errors as derr
from sandfort.drivers.fake import FakeDriver
from sandfort.errors import RateLimited
from test_api_sandboxes import NOW, add_org, migrated_app, seed_key, send

SNAPSHOTS = "/v1/snapshots"
SCOPES = frozenset({Scope.SNAPSHOTS_READ, Scope.SNAPSHOTS_WRITE})
FAIL_IMAGE = "registry.example/team/missing:1"
GOOD_IMAGE = "alpine:3.20"
UNREACHABLE = f"could not reach the registry for {FAIL_IMAGE}"
IMAGE_ID = "sha256:" + "a" * 64
RESERVED = "sandfort-snapshot:x"
WINDOW_S = rpl.REGISTER_PULL_FAILURE_WINDOW_S
WINDOW = timedelta(seconds=WINDOW_S)
LIMIT = rpl.REGISTER_PULL_FAILURE_LIMIT
ATTR = rpl.REGISTER_PULL_LIMITER_ATTR
MESSAGE = rpl.REGISTER_PULL_LIMITED_MESSAGE
SECRET = "b278-session-secret-for-tests-only-0123456789"

# --- unit: RegisterPullFailures ---------------------------------------------------------


def _limited(failures: RegisterPullFailures, key: str) -> RateLimited:
    with pytest.raises(RateLimited) as caught:
        failures.begin(key)
    return caught.value


def _fail(failures: RegisterPullFailures, key: str, times: int = 1) -> None:
    for _ in range(times):
        failures.begin(key)
        failures.end(key, failed=True)


def test_ten_failures_limit_the_key_until_the_oldest_leaves_the_window() -> None:
    clock = FrozenClock()
    failures = RegisterPullFailures(clock)
    for index in range(LIMIT):
        clock.advance(timedelta(seconds=1 if index else 0))
        _fail(failures, "k")  # the tenth lands at t0 + 9 s
    refused = _limited(failures, "k")
    assert refused.message == MESSAGE
    assert refused.retry_after_s == WINDOW_S - 9
    assert refused.details == {"retry_after_s": refused.retry_after_s}
    _fail(failures, "org_b:k")  # other keys are independent
    clock.advance(WINDOW - timedelta(seconds=10))  # t0 + 599 s
    assert _limited(failures, "k").retry_after_s == 1
    clock.advance(timedelta(seconds=1))  # t0 + 600 s: the oldest has left
    _fail(failures, "k")
    clock = FrozenClock()  # Retry-After is rounded up and never below one
    failures = RegisterPullFailures(clock)
    _fail(failures, "k", LIMIT)
    clock.advance(timedelta(seconds=599, milliseconds=900))
    assert _limited(failures, "k").retry_after_s == 1
    clock.set(clock.now() - timedelta(seconds=599, milliseconds=900))
    clock.advance(timedelta(milliseconds=500))
    assert _limited(failures, "k").retry_after_s == WINDOW_S


def test_pulls_in_flight_hold_slots_until_they_end() -> None:
    clock = FrozenClock()
    failures = RegisterPullFailures(clock)
    for _ in range(LIMIT):
        failures.begin("k")  # ten pulls running, none finished
    assert _limited(failures, "k").retry_after_s == rpl.MIN_RETRY_AFTER_S  # no failure to time
    failures.end("k", failed=False)  # a success frees its slot and is not counted
    failures.begin("k")
    for _ in range(LIMIT):
        failures.end("k", failed=False)
    assert failures.tracked_keys() == 0  # nothing leaks once every pull has ended
    _fail(failures, "k", 3)
    clock.advance(timedelta(seconds=5))
    for _ in range(LIMIT - 3):
        failures.begin("k")  # mixed slots: the oldest failure times the retry
    assert _limited(failures, "k").retry_after_s == WINDOW_S - 5


def test_the_key_cap_evicts_the_oldest_last_failure_and_counts_keys_in_flight() -> None:
    clock = FrozenClock()
    failures = RegisterPullFailures(clock, max_keys=3)
    for key in ("old", "mid", "new"):
        _fail(failures, key, LIMIT)
        clock.advance(timedelta(seconds=100))
    clock.advance(WINDOW - timedelta(seconds=300))  # "old" has left, "mid" and "new" have not
    _fail(failures, "old", LIMIT)  # "old" is now the most recent, "mid" the oldest
    _fail(failures, "fourth")
    assert failures.tracked_keys() == 3
    _fail(failures, "mid")  # evicted, so no longer limited
    _limited(failures, "old")
    failures = RegisterPullFailures(FrozenClock(), max_keys=2)  # keys in flight count too
    _fail(failures, "stale")
    failures.begin("a")
    failures.begin("b")  # the cap is reached: the key with only failures is evicted
    assert failures.tracked_keys() == 2
    _limited(failures, "c")  # every tracked key has a pull running, none can be dropped
    failures.end("a", failed=True)
    failures.end("b", failed=False)
    assert failures.tracked_keys() == 1


def test_expired_keys_are_dropped_and_the_default_cap_bounds_memory() -> None:
    clock = FrozenClock()
    failures = RegisterPullFailures(clock)
    _fail(failures, "a")
    clock.advance(WINDOW)
    _fail(failures, "c")
    assert failures.tracked_keys() == 1
    for index in range(rpl.MAX_TRACKED_KEYS + 5):
        _fail(failures, f"k{index}")
    assert failures.tracked_keys() == rpl.MAX_TRACKED_KEYS


def test_the_constants_and_the_key_api_key_or_user_never_the_org_alone() -> None:
    assert (LIMIT, WINDOW_S, rpl.MAX_TRACKED_KEYS) == (10, 600, 10000)
    assert MESSAGE == "too many failed image pulls from this key; retry later"
    assert ATTR == "register_pull_failure_limiter"
    api = Principal(org_id="org_1", key_id="key_1", scopes=SCOPES)
    assert register_pull_key(api) == "org_1:key_1"
    session = Principal(org_id="org_1", key_id="tok_1", scopes=SCOPES, user_id="usr_1")
    other_token = Principal(org_id="org_1", key_id="tok_2", scopes=SCOPES, user_id="usr_1")
    assert register_pull_key(session) == register_pull_key(other_token)
    assert register_pull_key(session) not in {"org_1", register_pull_key(api)}


# --- API --------------------------------------------------------------------------------


@pytest.fixture
async def app(tmp_path: Path) -> AsyncIterator[FastAPI]:
    async with migrated_app(tmp_path, session_secret=SECRET) as application:
        yield application


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
        yield http


@pytest.fixture
async def org_id(app: FastAPI) -> str:
    return await add_org(app, "pull-limit")


@pytest.fixture
async def key(app: FastAPI, org_id: str) -> str:
    return await seed_key(app, org_id, SCOPES)


@pytest.fixture
def clock(app: FastAPI) -> FrozenClock:
    setattr(app.state, ATTR, RegisterPullFailures(frozen := FrozenClock()))
    return frozen


@pytest.fixture
def driver(app: FastAPI) -> FakeDriver:
    return cast(FakeDriver, app.state.driver)


def fake_pulls(driver: Any, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Every reference the driver was asked to pull; ``FAIL_IMAGE`` is unreachable."""
    seen: list[str] = []
    real: Callable[[str], Any] = driver.pull_image_digest

    async def pull_image_digest(reference: str) -> str:
        seen.append(reference)
        if reference == FAIL_IMAGE:
            raise derr.DriverRegistryUnreachable(UNREACHABLE, ref=reference)
        digest: str = await real(reference)
        return digest

    monkeypatch.setattr(driver, "pull_image_digest", pull_image_digest)
    return seen


@pytest.fixture
def pulls(driver: FakeDriver, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    return fake_pulls(driver, monkeypatch)


async def register(
    client: httpx.AsyncClient, key: str, image: str, *, status: int, **headers: str
) -> httpx.Response:
    response = await client.post(
        SNAPSHOTS, json={"image": image}, headers={"Authorization": f"Bearer {key}", **headers}
    )
    assert response.status_code == status, response.text
    return response


async def fail(client: httpx.AsyncClient, key: str) -> None:
    error = (await register(client, key, FAIL_IMAGE, status=502)).json()["error"]
    assert (error["code"], error["message"]) == ("DRIVER_ERROR", UNREACHABLE)


async def refused(client: httpx.AsyncClient, key: str) -> httpx.Response:
    response = await register(client, key, FAIL_IMAGE, status=429)
    error = response.json()["error"]
    assert (error["code"], error["message"]) == ("RATE_LIMITED", MESSAGE)
    assert error["details"] == {"retry_after_s": int(response.headers["Retry-After"])}
    return response


async def audit_rows(app: FastAPI, org_id: str) -> int:
    async with UnitOfWork(app.state.session_factory) as uow:
        return len(await uow.audit.list(org_id, limit=500))


async def test_the_eleventh_failed_pull_is_refused_without_pulling_or_auditing(
    app: FastAPI,
    client: httpx.AsyncClient,
    key: str,
    org_id: str,
    pulls: list[str],
    clock: FrozenClock,
) -> None:
    for _ in range(LIMIT):
        await fail(client, key)
        clock.advance(timedelta(seconds=1))
    before = await audit_rows(app, org_id)
    response = await refused(client, key)  # t0 + 10 s
    assert response.headers["Retry-After"] == str(WINDOW_S - 10)
    await register(client, key, GOOD_IMAGE, status=429)  # every register of the key waits
    assert len(pulls) == LIMIT  # the driver was not asked again
    assert await audit_rows(app, org_id) == before  # a refusal by this limiter is not audited
    clock.advance(WINDOW - timedelta(seconds=10))  # t0 + 600 s: the first failure has left
    await fail(client, key)
    assert len(pulls) == LIMIT + 1
    assert (await refused(client, key)).headers["Retry-After"] == "1"


@pytest.mark.usefixtures("clock")
async def test_concurrent_registers_cannot_pass_the_limit(
    client: httpx.AsyncClient, key: str, driver: FakeDriver, monkeypatch: pytest.MonkeyPatch
) -> None:
    gate, seen = asyncio.Event(), list[str]()

    async def blocked_pull(reference: str) -> str:
        seen.append(reference)
        await gate.wait()
        raise derr.DriverRegistryUnreachable(UNREACHABLE, ref=reference)

    monkeypatch.setattr(driver, "pull_image_digest", blocked_pull)
    headers = {"Authorization": f"Bearer {key}"}
    calls = [client.post(SNAPSHOTS, json={"image": FAIL_IMAGE}, headers=headers) for _ in range(30)]
    tasks = [asyncio.create_task(call) for call in calls]

    async def settled() -> None:  # every request is either pulling or answered
        while len(seen) + sum(task.done() for task in tasks) < len(tasks):
            await asyncio.sleep(0.01)

    await asyncio.wait_for(settled(), timeout=20)
    gate.set()
    answers = await asyncio.gather(*tasks)
    assert len(seen) == LIMIT
    assert sorted(answer.status_code for answer in answers) == [429] * 20 + [502] * LIMIT
    refusals = [answer for answer in answers if answer.status_code == 429]
    assert {a.headers["Retry-After"] for a in refusals} == {str(rpl.MIN_RETRY_AFTER_S)}
    assert {a.json()["error"]["code"] for a in refusals} == {"RATE_LIMITED"}
    await refused(client, key)  # the ten running pulls all failed and now fill the window
    assert len(seen) == LIMIT


async def test_sessions_of_one_user_share_a_count_and_other_keys_do_not(
    app: FastAPI, client: httpx.AsyncClient, org_id: str, key: str, pulls: list[str]
) -> None:
    user, role = "usr_b278", OrgRole.DEVELOPER
    async with UnitOfWork(app.state.session_factory) as uow:
        await uow.users.add(User(id=user, email="b@example.com", display_name="B", created_at=NOW))
        member = OrgMembership(user_id=user, org_id=org_id, role=role, created_at=NOW)
        await uow.memberships.add(member)
        await uow.commit()
    now = datetime.now(UTC)
    first, second = (
        mint_session_token(SECRET, user_id=user, org_id=org_id, role=role, now=now, ttl_s=60)
        for _ in range(2)
    )
    assert first != second and getattr(app.state, ATTR, None) is None
    for token in (first, second):
        for _ in range(LIMIT // 2):
            await fail(client, token)
    limiter = getattr(app.state, ATTR)  # made on first use, once per app
    assert isinstance(limiter, RegisterPullFailures) and limiter.tracked_keys() == 1
    await refused(client, second)
    await refused(client, first)
    stranger = await seed_key(app, await add_org(app, "pull-limit-other"), SCOPES)
    for other in (key, await seed_key(app, org_id, SCOPES), stranger):
        await fail(client, other)  # API keys of this and another org keep their own counts
    await register(client, key, GOOD_IMAGE, status=201)
    assert getattr(app.state, ATTR) is limiter
    assert pulls.count(FAIL_IMAGE) == LIMIT + 3


@pytest.mark.usefixtures("clock")
async def test_refusals_and_successes_are_not_counted_and_keep_no_slot(
    client: httpx.AsyncClient, key: str, pulls: list[str]
) -> None:
    for index in range(20):
        image = IMAGE_ID if index % 2 else RESERVED
        await send(client, "POST", SNAPSHOTS, key, status=422, json={"image": image})
    assert pulls == []  # a policy 422 makes no pull
    for _ in range(LIMIT - 1):
        await fail(client, key)
    for index in range(LIMIT):
        good = {"image": GOOD_IMAGE, "name": f"good-{index}"}
        await send(client, "POST", SNAPSHOTS, key, status=201, json=good)
    await fail(client, key)  # the tenth failure is still allowed: nothing else counted
    await refused(client, key)  # and the successes did not reset the count either


_FAILURES = [
    (derr.DriverNotFound, 404, "NOT_FOUND"),
    (derr.DriverAccessDenied, 502, "DRIVER_ERROR"),
    (derr.DriverInvalidReference, 502, "DRIVER_ERROR"),
    (derr.DriverRegistryTlsError, 502, "DRIVER_ERROR"),
    (derr.DriverTimeout, 504, "DRIVER_TIMEOUT"),
    (derr.DriverError, 502, "DRIVER_ERROR"),
]


@pytest.mark.usefixtures("clock")
@pytest.mark.parametrize("stage", ["pull", "inspect"])
@pytest.mark.parametrize(("error", "status", "code"), _FAILURES)
async def test_every_driver_failure_counts_and_keeps_its_answer(
    client: httpx.AsyncClient,
    key: str,
    driver: FakeDriver,
    monkeypatch: pytest.MonkeyPatch,
    stage: str,
    error: type[derr.DriverError],
    status: int,
    code: str,
) -> None:
    async def broken(reference: str) -> Any:
        raise error(f"{stage} failed for {reference}", ref=reference)

    monkeypatch.setattr(driver, "pull_image_digest" if stage == "pull" else "inspect_image", broken)
    for _ in range(LIMIT):
        body = (await register(client, key, GOOD_IMAGE, status=status)).json()["error"]
        assert (body["code"], body["message"]) == (code, f"{stage} failed for {GOOD_IMAGE}")
    await register(client, key, GOOD_IMAGE, status=429)


@pytest.mark.usefixtures("clock")
async def test_an_idempotent_replay_is_answered_while_the_key_is_limited(
    client: httpx.AsyncClient, key: str, pulls: list[str]
) -> None:
    first = await register(client, key, GOOD_IMAGE, status=201, **{"Idempotency-Key": "reg-1"})
    for _ in range(LIMIT):
        await fail(client, key)
    replay = await register(client, key, GOOD_IMAGE, status=201, **{"Idempotency-Key": "reg-1"})
    assert replay.headers["Idempotent-Replayed"] == "true"
    assert replay.json()["data"] == first.json()["data"]
    await register(client, key, GOOD_IMAGE, status=429, **{"Idempotency-Key": "reg-2"})
    assert pulls.count(GOOD_IMAGE) == 1


async def test_no_limit_when_rate_limiting_is_switched_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with (
        migrated_app(tmp_path, rate_limit_enabled=False) as off,
        httpx.AsyncClient(transport=httpx.ASGITransport(app=off), base_url="http://x") as http,
    ):
        key = await seed_key(off, await add_org(off, "nolimit"), SCOPES)
        calls = fake_pulls(off.state.driver, monkeypatch)
        for _ in range(LIMIT + 5):
            await fail(http, key)
        assert len(calls) == LIMIT + 5
        assert getattr(off.state, ATTR, None) is None

"""B85: ``rotate_api_key`` mints the replacement, then revokes the old key (sync and async).

Mock transport only. The request order is GET whoami, GET the key list, POST the new key and
DELETE the old key without cascade. The caller's own key is refused before any write, and a
revoke that fails after the mint raises an error that names the new key.
"""

import asyncio
import sys
import warnings
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

SDK_SRC = Path(__file__).resolve().parents[1] / "sdk" / "python" / "src"
sys.path.insert(0, str(SDK_SRC))

import httpx  # noqa: E402
import pytest  # noqa: E402
from sandfort_sdk import AsyncClient, Client, NotFound  # noqa: E402
from sandfort_sdk._transport import client_kwargs  # noqa: E402
from sandfort_sdk.api_keys import DependantKeysWarning, KeyRotationError  # noqa: E402

BASE = "http://sandfort.test"
KEY = "sf_test_key"
TIMEOUT_S = 30.0
CREATED = "2026-11-06T10:00:00Z"
OLD_ID = "key_old"
NEW_ID = "key_new"
CALLER_ID = "key_admin"
NEW_SECRET = "sf_new_secret_value"

pytestmark = pytest.mark.filterwarnings("ignore::sandfort_sdk.insecure_url.InsecureBaseUrlWarning")

Handler = Callable[[httpx.Request], httpx.Response]


def key_json(key_id: str, **extra: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": key_id,
        "name": "ci-runner",
        "prefix": "sf_ab12",
        "scopes": ["sandboxes:read", "toolbox:use"],
        "sandbox_labels": {"team": "a"},
        "max_sandboxes": 4,
        "shared_volume_labels": {"dataset": "class"},
        "created_at": CREATED,
        "last_used_at": None,
        "expires_at": None,
        "revoked_at": None,
        "created_by": CALLER_ID,
        "status": "active",
    }
    return {**base, **extra}


def reply(data: Any, status: int = 200) -> httpx.Response:
    body = {"success": True, "data": data, "error": None, "meta": None}
    return httpx.Response(status, json=body)


def error_reply(status: int, code: str, message: str) -> httpx.Response:
    body = {"success": False, "data": None, "error": {"code": code, "message": message}}
    return httpx.Response(status, json=body)


class Server:
    """Answers the four rotation requests and records every one."""

    def __init__(
        self,
        *,
        caller: str = CALLER_ID,
        old: dict[str, Any] | None = None,
        revoke: Callable[[], httpx.Response] | None = None,
        dependants: list[dict[str, Any]] | None = None,
    ) -> None:
        self.caller = caller
        self.old = old if old is not None else key_json(OLD_ID)
        self.revoke = revoke
        self.dependants = dependants or []
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        if path == "/v1/auth/whoami":
            return reply({"org_id": "org_1", "key_id": self.caller, "scopes": ["api_keys:admin"]})
        if request.method == "GET":
            return reply([key_json(CALLER_ID, name="admin"), self.old])
        if request.method == "POST":
            return reply({**self.old, "id": NEW_ID, "key": NEW_SECRET}, 201)
        if self.revoke is not None:
            return self.revoke()
        cascade = request.url.params.get("cascade") == "true"
        revoked = {**self.old, "revoked_at": CREATED, "cascade": cascade}
        return reply({**revoked, "dependants": self.dependants})

    @property
    def steps(self) -> list[str]:
        return [f"{r.method} {r.url.path}" for r in self.requests]

    def body(self, index: int) -> dict[str, Any]:
        import json

        return json.loads(self.requests[index].content)


def sync_client(handler: Handler) -> Client:
    client = Client(BASE, KEY, max_retries=0)
    client._transport._http.close()
    client._transport._http = httpx.Client(
        transport=httpx.MockTransport(handler), **client_kwargs(BASE, KEY, TIMEOUT_S)
    )
    return client


async def async_client(handler: Handler) -> AsyncClient:
    client = AsyncClient(BASE, KEY, max_retries=0)
    await client._transport._http.aclose()
    client._transport._http = httpx.AsyncClient(
        transport=httpx.MockTransport(handler), **client_kwargs(BASE, KEY, TIMEOUT_S)
    )
    return client


EXPECTED_STEPS = [
    "GET /v1/auth/whoami",
    "GET /v1/api-keys",
    "POST /v1/api-keys",
    f"DELETE /v1/api-keys/{OLD_ID}",
]


def test_rotate_runs_whoami_list_create_revoke_in_order_and_copies_the_old_key() -> None:
    server = Server()

    created = sync_client(server).rotate_api_key(OLD_ID)

    assert server.steps == EXPECTED_STEPS
    assert server.body(2) == {
        "name": "ci-runner",
        "scopes": ["sandboxes:read", "toolbox:use"],
        "sandbox_labels": {"team": "a"},
        "max_sandboxes": 4,
        "shared_volume_labels": {"dataset": "class"},
    }
    assert "cascade" not in server.requests[3].url.params
    assert created.id == NEW_ID
    assert created.key == NEW_SECRET


def test_rotate_takes_a_new_name_and_an_expiry_from_now() -> None:
    server = Server()
    before = datetime.now(UTC)

    sync_client(server).rotate_api_key(OLD_ID, name="ci-runner-2", expires_in=timedelta(days=30))

    body = server.body(2)
    assert body["name"] == "ci-runner-2"
    expires = datetime.fromisoformat(body["expires_at"])
    assert before + timedelta(days=30) <= expires <= datetime.now(UTC) + timedelta(days=30)


def test_rotate_gives_the_replacement_the_lifetime_of_the_old_key_by_default() -> None:
    old = key_json(OLD_ID, expires_at="2027-01-01T00:00:00Z")
    server = Server(old=old)
    lifetime = datetime(2027, 1, 1, tzinfo=UTC) - datetime(2026, 11, 6, 10, tzinfo=UTC)
    before = datetime.now(UTC)

    sync_client(server).rotate_api_key(OLD_ID)

    expires = datetime.fromisoformat(server.body(2)["expires_at"])
    assert before + lifetime <= expires <= datetime.now(UTC) + lifetime


def test_rotate_with_no_expiry_drops_the_expiry_of_the_old_key() -> None:
    server = Server(old=key_json(OLD_ID, expires_at="2027-01-01T00:00:00Z"))

    sync_client(server).rotate_api_key(OLD_ID, no_expiry=True)

    assert "expires_at" not in server.body(2)


def test_rotate_of_a_never_expiring_key_stays_never_expiring() -> None:
    server = Server()

    sync_client(server).rotate_api_key(OLD_ID)

    assert "expires_at" not in server.body(2)


def test_rotate_rejects_expires_in_together_with_no_expiry_before_any_request() -> None:
    server = Server()

    with pytest.raises(ValueError, match="no_expiry"):
        sync_client(server).rotate_api_key(OLD_ID, expires_in=timedelta(days=1), no_expiry=True)

    assert server.steps == []


def test_rotate_rejects_an_expires_in_too_large_for_a_date_before_any_request() -> None:
    server = Server()

    with pytest.raises(ValueError, match="too large"):
        sync_client(server).rotate_api_key(OLD_ID, expires_in=timedelta(days=999_999_999))

    assert server.steps == []


@pytest.mark.parametrize(
    "old",
    [
        key_json(OLD_ID, status="expired", expires_at="2026-01-01T00:00:00Z"),
        key_json(OLD_ID, expires_at="2026-01-01T00:00:00Z"),  # an older server sends no status
    ],
)
def test_rotate_of_an_expired_key_raises_before_any_write(old: dict[str, Any]) -> None:
    server = Server(old=old)

    with pytest.raises(ValueError, match="already expired"):
        sync_client(server).rotate_api_key(OLD_ID)

    assert server.steps == ["GET /v1/auth/whoami", "GET /v1/api-keys"]


def test_rotate_of_a_platform_admin_key_raises_before_any_write() -> None:
    server = Server(old=key_json(OLD_ID, platform_admin=True))

    with pytest.raises(ValueError, match="platform-admin"):
        sync_client(server).rotate_api_key(OLD_ID)

    assert server.steps == ["GET /v1/auth/whoami", "GET /v1/api-keys"]


def test_rotate_refuses_the_key_making_the_call_before_any_write() -> None:
    server = Server(caller=OLD_ID)

    with pytest.raises(ValueError, match="cannot rotate the key making the call"):
        sync_client(server).rotate_api_key(OLD_ID)

    assert server.steps == ["GET /v1/auth/whoami"]


@pytest.mark.parametrize("bad", [timedelta(0), timedelta(days=-1)])
def test_rotate_rejects_a_non_positive_expiry_before_any_request(bad: timedelta) -> None:
    server = Server()

    with pytest.raises(ValueError, match="expires_in"):
        sync_client(server).rotate_api_key(OLD_ID, expires_in=bad)

    assert server.steps == []


def test_rotate_of_an_unknown_key_raises_not_found_before_any_write() -> None:
    server = Server()

    with pytest.raises(NotFound):
        sync_client(server).rotate_api_key("key_missing")

    assert server.steps == ["GET /v1/auth/whoami", "GET /v1/api-keys"]


def test_rotate_of_a_revoked_key_raises_before_any_write() -> None:
    server = Server(old=key_json(OLD_ID, revoked_at=CREATED, status="revoked"))

    with pytest.raises(ValueError, match="already revoked"):
        sync_client(server).rotate_api_key(OLD_ID)

    assert server.steps == ["GET /v1/auth/whoami", "GET /v1/api-keys"]


def test_a_failed_revoke_raises_an_error_that_names_the_new_key() -> None:
    server = Server(revoke=lambda: error_reply(500, "INTERNAL_ERROR", "boom"))

    with pytest.raises(KeyRotationError) as caught:
        sync_client(server).rotate_api_key(OLD_ID)

    assert NEW_ID in str(caught.value)
    assert OLD_ID in str(caught.value)
    assert NEW_SECRET not in str(caught.value)
    assert caught.value.new_key.key == NEW_SECRET
    assert caught.value.new_key_id == NEW_ID
    assert caught.value.old_key_id == OLD_ID
    assert server.steps == EXPECTED_STEPS


def test_a_failed_create_leaves_the_old_key_alone() -> None:
    server = Server()
    sync = sync_client(
        lambda r: error_reply(422, "VALIDATION_ERROR", "bound") if r.method == "POST" else server(r)
    )

    with pytest.raises(Exception, match="bound"):
        sync.rotate_api_key(OLD_ID)

    assert "DELETE" not in " ".join(server.steps)


DEPENDANT = key_json("key_child", created_by=OLD_ID)


def test_revoke_without_cascade_warns_about_live_dependants() -> None:
    server = Server(dependants=[DEPENDANT])

    with pytest.warns(DependantKeysWarning, match="key_child"):
        sync_client(server).revoke_api_key(OLD_ID)


def test_revoke_with_cascade_or_without_dependants_does_not_warn() -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("error", DependantKeysWarning)
        sync_client(Server(dependants=[DEPENDANT])).revoke_api_key(OLD_ID, cascade=True)
        sync_client(Server()).revoke_api_key(OLD_ID)


def test_rotate_warns_when_the_old_key_had_live_dependants() -> None:
    server = Server(dependants=[DEPENDANT])

    with pytest.warns(DependantKeysWarning, match="key_child"):
        sync_client(server).rotate_api_key(OLD_ID)


def test_rotate_warning_points_at_the_caller_and_revoke_warning_too() -> None:
    with pytest.warns(DependantKeysWarning) as rotated:
        sync_client(Server(dependants=[DEPENDANT])).rotate_api_key(OLD_ID)
    with pytest.warns(DependantKeysWarning) as revoked:
        sync_client(Server(dependants=[DEPENDANT])).revoke_api_key(OLD_ID)

    assert rotated[0].filename == __file__
    assert revoked[0].filename == __file__


@pytest.mark.filterwarnings("error::sandfort_sdk.api_keys.DependantKeysWarning")
def test_a_warning_turned_into_an_error_still_hands_back_the_new_key() -> None:
    server = Server(dependants=[DEPENDANT])

    with pytest.raises(KeyRotationError) as caught:
        sync_client(server).rotate_api_key(OLD_ID)

    assert caught.value.new_key.key == NEW_SECRET
    assert NEW_ID in str(caught.value)
    assert NEW_SECRET not in str(caught.value)
    assert isinstance(caught.value.__cause__, DependantKeysWarning)
    assert server.steps == EXPECTED_STEPS


@pytest.mark.filterwarnings("error::sandfort_sdk.api_keys.DependantKeysWarning")
def test_revoke_still_raises_the_warning_as_an_error() -> None:
    with pytest.raises(DependantKeysWarning):
        sync_client(Server(dependants=[DEPENDANT])).revoke_api_key(OLD_ID)


def test_an_unexpected_error_during_the_revoke_names_the_new_key() -> None:
    def boom(request: httpx.Request) -> httpx.Response:
        if request.method == "DELETE":
            raise RuntimeError("socket gone")
        return Server()(request)

    with pytest.raises(KeyRotationError) as caught:
        sync_client(boom).rotate_api_key(OLD_ID)

    assert caught.value.new_key.key == NEW_SECRET
    assert "RuntimeError" in str(caught.value)
    assert NEW_SECRET not in str(caught.value)


def test_an_interrupt_during_the_revoke_keeps_the_new_key() -> None:
    def interrupted(request: httpx.Request) -> httpx.Response:
        if request.method == "DELETE":
            raise KeyboardInterrupt
        return Server()(request)

    with pytest.raises(KeyboardInterrupt) as caught:
        sync_client(interrupted).rotate_api_key(OLD_ID)

    assert caught.value.new_key.key == NEW_SECRET  # type: ignore[attr-defined]
    assert caught.value.old_key_id == OLD_ID  # type: ignore[attr-defined]
    assert not any(NEW_SECRET in note for note in caught.value.__notes__)


async def test_async_rotate_runs_the_same_steps_and_copies_the_old_key() -> None:
    server = Server()

    created = await (await async_client(server)).rotate_api_key(OLD_ID, name="n2")

    assert server.steps == EXPECTED_STEPS
    assert server.body(2)["name"] == "n2"
    assert server.body(2)["shared_volume_labels"] == {"dataset": "class"}
    assert created.key == NEW_SECRET


async def test_async_rotate_refuses_the_key_making_the_call() -> None:
    server = Server(caller=OLD_ID)

    with pytest.raises(ValueError, match="cannot rotate the key making the call"):
        await (await async_client(server)).rotate_api_key(OLD_ID)

    assert server.steps == ["GET /v1/auth/whoami"]


async def test_async_failed_revoke_names_the_new_key() -> None:
    server = Server(revoke=lambda: error_reply(500, "INTERNAL_ERROR", "boom"))

    with pytest.raises(KeyRotationError, match=NEW_ID):
        await (await async_client(server)).rotate_api_key(OLD_ID)


async def test_async_revoke_without_cascade_warns_about_live_dependants() -> None:
    server = Server(dependants=[DEPENDANT])

    with pytest.warns(DependantKeysWarning, match="key_child"):
        await (await async_client(server)).revoke_api_key(OLD_ID)


@pytest.mark.filterwarnings("error::sandfort_sdk.api_keys.DependantKeysWarning")
async def test_async_warning_turned_into_an_error_still_hands_back_the_new_key() -> None:
    server = Server(dependants=[DEPENDANT])

    with pytest.raises(KeyRotationError) as caught:
        await (await async_client(server)).rotate_api_key(OLD_ID)

    assert caught.value.new_key.key == NEW_SECRET


async def test_async_rotate_warning_points_at_the_caller() -> None:
    client = await async_client(Server(dependants=[DEPENDANT]))

    with pytest.warns(DependantKeysWarning) as record:
        await client.rotate_api_key(OLD_ID)

    assert record[0].filename == __file__


async def test_async_cancellation_during_the_revoke_keeps_the_new_key() -> None:
    server = Server()

    async def slow_delete(request: httpx.Request) -> httpx.Response:
        if request.method == "DELETE":
            await asyncio.sleep(5)
        return server(request)

    client = await async_client(slow_delete)
    task = asyncio.create_task(client.rotate_api_key(OLD_ID))
    await asyncio.sleep(0.3)  # past the mint, inside the revoke
    task.cancel()

    with pytest.raises(asyncio.CancelledError) as caught:
        await task

    cancelled = caught.value
    assert cancelled.new_key.key == NEW_SECRET
    assert cancelled.new_key_id == NEW_ID
    assert cancelled.old_key_id == OLD_ID
    assert any(NEW_ID in note for note in cancelled.__notes__)
    assert not any(NEW_SECRET in note for note in cancelled.__notes__)
    assert server.steps == EXPECTED_STEPS[:3]  # the DELETE never reached the server


async def test_async_unexpected_error_during_the_revoke_names_the_new_key() -> None:
    def boom(request: httpx.Request) -> httpx.Response:
        if request.method == "DELETE":
            raise RuntimeError("socket gone")
        return Server()(request)

    with pytest.raises(KeyRotationError) as caught:
        await (await async_client(boom)).rotate_api_key(OLD_ID)

    assert caught.value.new_key.key == NEW_SECRET


async def test_async_rotate_refuses_expired_platform_admin_and_conflicting_expiry() -> None:
    for old in (
        key_json(OLD_ID, status="expired", expires_at="2026-01-01T00:00:00Z"),
        key_json(OLD_ID, platform_admin=True),
    ):
        server = Server(old=old)
        with pytest.raises(ValueError):
            await (await async_client(server)).rotate_api_key(OLD_ID)
        assert server.steps == ["GET /v1/auth/whoami", "GET /v1/api-keys"]
    with pytest.raises(ValueError, match="too large"):
        await (await async_client(Server())).rotate_api_key(
            OLD_ID, expires_in=timedelta(days=999_999_999)
        )

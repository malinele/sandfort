"""Round 128 (B286): a 401 on the ``/v1`` token routes carries a ``WWW-Authenticate`` challenge.

RFC 6750 section 3: a request without credentials gets the bare scheme, and a request whose key
or session token was presented and refused gets the scheme plus ``error="invalid_token"``. The
bodies, messages and audit rows do not change. The SSO exchange, the SCIM routes and ``/metrics``
send no challenge (``/metrics`` is pinned in ``tests/test_metrics_token_r76.py``), and the exported
OpenAPI document stays byte for byte as it was.
"""

import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI

from sandfort.api.app import create_app
from sandfort.api.errors import DENIED_ACTION
from sandfort.auth.api_keys import generate_api_key
from sandfort.auth.session_tokens import mint_session_token
from sandfort.config import Settings
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.org import ApiKey, Org, Scope
from sandfort.domain.user import OrgMembership, OrgRole, User
from sandfort.errors import BearerUnauthorized, Unauthorized
from sandfort.ids import new_api_key_id, new_org_id
from sandfort.routing.forward import _response_headers

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)
LONG_AGO = datetime(2020, 1, 1, tzinfo=UTC)
PEPPER = "test-pepper"
SESSION_SECRET = "b286-session-secret-for-the-tests-0123456789"
WHOAMI = "/v1/auth/whoami"
EXCHANGE = "/v1/auth/sso/exchange"
SCIM_USERS = "/scim/v2/Users"
CHALLENGE = "WWW-Authenticate"
BARE = "Bearer"
INVALID_TOKEN = f'{BARE} error="invalid_token"'


async def open_app(tmp_path: Path, **overrides: Any) -> FastAPI:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'b286.db'}"
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    settings = Settings(
        driver="fake",
        database_url=url,
        api_key_pepper=PEPPER,
        rate_limit_enabled=False,
        **overrides,
    )
    return create_app(settings)


@pytest.fixture
async def app(tmp_path: Path) -> AsyncIterator[FastAPI]:
    application = await open_app(tmp_path, session_secret=SESSION_SECRET, scim_enabled=True)
    try:
        yield application
    finally:
        await application.state.engine.dispose()


@pytest.fixture
async def sessionless_app(tmp_path: Path) -> AsyncIterator[FastAPI]:
    application = await open_app(tmp_path)
    try:
        yield application
    finally:
        await application.state.engine.dispose()


def client_for(application: FastAPI) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=application, raise_app_exceptions=False)
    return httpx.AsyncClient(transport=transport, base_url="http://test")


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    async with client_for(app) as http:
        yield http


async def seed_key(
    app: FastAPI,
    *,
    revoked_at: datetime | None = None,
    expires_at: datetime | None = None,
) -> tuple[str, str, str]:
    """``(org id, key id, plaintext key)`` of a stored key."""
    org = Org(id=new_org_id(), name="Acme", slug=f"acme-{new_org_id()[-6:]}", created_at=NOW)
    generated = generate_api_key(PEPPER)
    stored = ApiKey(
        id=new_api_key_id(),
        org_id=org.id,
        name="seed",
        prefix=generated.prefix,
        secret_hash=generated.secret_hash,
        scopes=frozenset({Scope.AUDIT_READ}),
        revoked_at=revoked_at,
        expires_at=expires_at,
        created_at=NOW,
    )
    async with UnitOfWork(app.state.session_factory) as uow:
        await uow.orgs.add(org)
        await uow.api_keys.add(stored)
        await uow.commit()
    return org.id, stored.id, generated.key


def bearer(credential: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {credential}"}


def session_token(
    secret: str,
    *,
    user_id: str = "usr_nobody",
    org_id: str = "org_nobody",
    role: OrgRole = OrgRole.DEVELOPER,
) -> str:
    return mint_session_token(
        secret,
        user_id=user_id,
        org_id=org_id,
        role=role,
        now=datetime.now(UTC),
        ttl_s=600,
    )


async def seed_member(app: FastAPI, *, role: OrgRole, disabled: bool = False) -> tuple[str, str]:
    """``(user id, org id)`` of a stored user with a membership of ``role``."""
    org = Org(id=new_org_id(), name="Acme", slug=f"acme-{new_org_id()[-6:]}", created_at=NOW)
    user = User(
        id="usr_member",
        email="member@example.com",
        display_name="Member",
        created_at=NOW,
        disabled_at=NOW if disabled else None,
    )
    membership = OrgMembership(user_id=user.id, org_id=org.id, role=role, created_at=NOW)
    async with UnitOfWork(app.state.session_factory) as uow:
        await uow.orgs.add(org)
        await uow.users.add(user)
        await uow.memberships.add(membership)
        await uow.commit()
    return user.id, org.id


def assert_unauthorized(reply: httpx.Response, message: str | None = None) -> None:
    assert reply.status_code == 401
    error = reply.json()["error"]
    assert error["code"] == "UNAUTHORIZED"
    if message is not None:
        assert error["message"] == message


# --- no credentials: the bare challenge ---------------------------------------------------


async def test_a_missing_header_gets_the_bare_challenge(client: httpx.AsyncClient) -> None:
    reply = await client.get(WHOAMI)

    assert_unauthorized(reply, "missing Authorization header")
    assert reply.headers[CHALLENGE] == BARE
    assert "error=" not in reply.headers[CHALLENGE]


@pytest.mark.parametrize("header", ["Basic x", "Bearer ", "Bearer"])
async def test_a_wrong_scheme_or_empty_token_gets_the_bare_challenge(
    client: httpx.AsyncClient, header: str
) -> None:
    reply = await client.get(WHOAMI, headers={"Authorization": header})

    assert_unauthorized(reply)
    assert reply.headers[CHALLENGE] == BARE


async def test_the_scheme_message_is_unchanged(client: httpx.AsyncClient) -> None:
    reply = await client.get(WHOAMI, headers={"Authorization": "Basic x"})

    assert_unauthorized(reply, f"Authorization header must use the {BARE} scheme")


# --- a credential was presented and refused -----------------------------------------------


async def test_an_unknown_well_formed_key_gets_invalid_token(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    _, _, key = await seed_key(app)
    unknown = generate_api_key(PEPPER).key

    reply = await client.get(WHOAMI, headers=bearer(unknown))

    assert key != unknown
    assert_unauthorized(reply, "invalid API key")
    assert reply.headers[CHALLENGE] == INVALID_TOKEN


async def test_a_wrong_secret_for_a_known_prefix_gets_invalid_token(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    _, _, key = await seed_key(app)

    reply = await client.get(WHOAMI, headers=bearer(key[:-4] + "XXXX"))

    assert_unauthorized(reply, "invalid API key")
    assert reply.headers[CHALLENGE] == INVALID_TOKEN


async def test_a_garbage_token_gets_invalid_token(client: httpx.AsyncClient) -> None:
    reply = await client.get(WHOAMI, headers=bearer("sf_not_a_real_key"))

    assert_unauthorized(reply, "invalid API key")
    assert reply.headers[CHALLENGE] == INVALID_TOKEN


@pytest.mark.parametrize(
    ("kwargs", "message", "reason"),
    [
        ({"revoked_at": NOW}, "API key has been revoked", "revoked"),
        ({"expires_at": LONG_AGO}, "API key has expired", "expired"),
    ],
)
async def test_a_revoked_or_expired_key_gets_invalid_token_and_is_still_audited(
    app: FastAPI,
    client: httpx.AsyncClient,
    kwargs: dict[str, datetime],
    message: str,
    reason: str,
) -> None:
    org_id, key_id, key = await seed_key(app, **kwargs)

    reply = await client.get(WHOAMI, headers=bearer(key))

    assert_unauthorized(reply, message)
    assert reply.headers[CHALLENGE] == INVALID_TOKEN
    async with UnitOfWork(app.state.session_factory) as uow:
        rows = [r for r in await uow.audit.list(org_id, limit=50) if r.action == DENIED_ACTION]
    (event,) = rows
    assert event.actor_id == key_id
    assert event.details["reason"] == reason


async def test_a_session_token_with_a_bad_signature_gets_invalid_token(
    client: httpx.AsyncClient,
) -> None:
    reply = await client.get(WHOAMI, headers=bearer(session_token("another-secret-entirely")))

    assert_unauthorized(reply, "invalid session token")
    assert reply.headers[CHALLENGE] == INVALID_TOKEN


async def test_a_valid_looking_session_token_gets_invalid_token_when_sessions_are_off(
    sessionless_app: FastAPI,
) -> None:
    async with client_for(sessionless_app) as http:
        reply = await http.get(WHOAMI, headers=bearer(session_token(SESSION_SECRET)))

    assert_unauthorized(reply, "invalid API key")
    assert reply.headers[CHALLENGE] == INVALID_TOKEN


async def test_a_genuine_session_token_of_an_unknown_user_gets_invalid_token(
    client: httpx.AsyncClient,
) -> None:
    reply = await client.get(WHOAMI, headers=bearer(session_token(SESSION_SECRET)))

    assert_unauthorized(reply, "invalid API key")
    assert reply.headers[CHALLENGE] == INVALID_TOKEN


async def test_a_genuine_session_token_of_another_org_gets_invalid_token(
    tmp_path: Path,
) -> None:
    application = await open_app(
        tmp_path, session_secret=SESSION_SECRET, oidc_org_id="org_expected"
    )
    try:
        async with client_for(application) as http:
            reply = await http.get(
                WHOAMI, headers=bearer(session_token(SESSION_SECRET, org_id="org_other"))
            )
    finally:
        await application.state.engine.dispose()

    assert_unauthorized(reply, "invalid API key")
    assert reply.headers[CHALLENGE] == INVALID_TOKEN


async def test_a_session_token_with_a_stale_role_gets_invalid_token(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    user_id, org_id = await seed_member(app, role=OrgRole.VIEWER)
    token = session_token(SESSION_SECRET, user_id=user_id, org_id=org_id, role=OrgRole.DEVELOPER)

    reply = await client.get(WHOAMI, headers=bearer(token))

    assert_unauthorized(reply, "invalid API key")
    assert reply.headers[CHALLENGE] == INVALID_TOKEN


async def test_a_session_token_of_a_disabled_user_gets_invalid_token(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    user_id, org_id = await seed_member(app, role=OrgRole.DEVELOPER, disabled=True)
    token = session_token(SESSION_SECRET, user_id=user_id, org_id=org_id)

    reply = await client.get(WHOAMI, headers=bearer(token))

    assert_unauthorized(reply, "invalid API key")
    assert reply.headers[CHALLENGE] == INVALID_TOKEN


async def test_a_good_key_carries_no_challenge(app: FastAPI, client: httpx.AsyncClient) -> None:
    _, _, key = await seed_key(app)

    reply = await client.get(WHOAMI, headers=bearer(key))

    assert reply.status_code == 200
    assert CHALLENGE.lower() not in reply.headers


# --- out of scope: no challenge -----------------------------------------------------------


async def test_the_sso_exchange_401_has_no_challenge(client: httpx.AsyncClient) -> None:
    reply = await client.post(EXCHANGE, json={"id_token": "not.a.token"})

    assert reply.status_code == 401
    assert reply.json()["error"]["code"] == "UNAUTHORIZED"
    assert CHALLENGE.lower() not in reply.headers


async def test_a_scim_401_keeps_its_shape_and_has_no_challenge(client: httpx.AsyncClient) -> None:
    reply = await client.get(SCIM_USERS, headers=bearer("scim_bad_token"))

    assert reply.status_code == 401
    assert reply.headers["content-type"].startswith("application/scim+json")
    assert CHALLENGE.lower() not in reply.headers


# --- the exported spec, the relay and the class -------------------------------------------


def test_the_exported_openapi_document_is_unchanged(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SANDFORT_API_KEY_PEPPER", PEPPER)
    application = create_app(Settings(driver="fake", api_key_pepper=PEPPER))
    expected = json.loads((ROOT / "openapi" / "sandfort.v1.json").read_text(encoding="utf-8"))

    assert application.openapi() == expected


def test_the_relay_keeps_the_challenge_of_a_routed_401() -> None:
    response = httpx.Response(401, headers={CHALLENGE: INVALID_TOKEN})

    forwarded = {k.decode().lower(): v.decode() for k, v in _response_headers(response)}

    assert forwarded["www-authenticate"] == INVALID_TOKEN


def test_bearer_unauthorized_is_an_unauthorized_with_the_same_code_and_status() -> None:
    plain = BearerUnauthorized("missing Authorization header", invalid_token=False)
    refused = BearerUnauthorized("invalid API key", invalid_token=True)

    assert isinstance(plain, Unauthorized)
    assert (BearerUnauthorized.code, BearerUnauthorized.status) == ("UNAUTHORIZED", 401)
    assert plain.message == "missing Authorization header"
    assert plain.challenge == BARE
    assert refused.challenge == INVALID_TOKEN

"""Credential injection phase 1a (round 108): the ``egress_tls`` API shape.

docs/credential-injection-design.md sections 4.4 and 11. ``egress_tls`` is an optional list of
``{host, methods?, path_prefixes?}`` next to ``egress_allowlist`` on create, PATCH and the
response. Nothing terminates TLS yet, so the v1 policy record carries no rules for such a
sandbox and the v2 record carries the rules in ``tls``. Hermetic: FakeDriver, temp SQLite
migrated with alembic, httpx ASGITransport. MACs are computed here from the documented labels.
"""

import base64
import hashlib
import hmac
import json
import time
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI

from sandfort.api.app import create_app
from sandfort.auth.api_keys import generate_api_key
from sandfort.config import Settings
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.egress_tls import EgressTlsRule
from sandfort.domain.org import ApiKey, Org, Scope
from sandfort.domain.sandbox import Sandbox
from sandfort.ids import new_api_key_id, new_org_id

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)
PEPPER = "test-pepper"
BASE = "/v1/sandboxes"
READ_WRITE = frozenset({Scope.SANDBOXES_READ, Scope.SANDBOXES_WRITE})
SECRET = "e" * 40
PROXY_BASE = {"egress_proxy_address": "proxy.internal:3128", "egress_secret": SECRET}
PROXY_SETTINGS = {**PROXY_BASE, "egress_tls_secret": "t" * 48}  # B13-1e.3: the CA install
ALLOWLIST = ["api.example.com", "git.example.com", ".example.org", "8.8.8.0/24"]
TLS = [{"host": "api.example.com", "methods": ["GET", "POST"], "path_prefixes": ["/v1/"]}]
TLS_VIEW = [{"host": "api.example.com", "methods": ["GET", "POST"], "path_prefixes": ["/v1/"]}]
EGRESS_UPDATED = "sandbox.egress_updated"
V1_PATH = "/internal/egress/v1/policies"
V2_PATH = "/internal/egress/v2/policies"
NONCE = "bm9uY2UtMDAwMDAwMDAwMA"

AppFactory = Callable[..., FastAPI]


@pytest.fixture
async def make_app(tmp_path: Path) -> AsyncIterator[AppFactory]:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    built: list[FastAPI] = []

    def build(**overrides: Any) -> FastAPI:
        url = f"sqlite+aiosqlite:///{tmp_path / 'egress-tls.db'}"
        config = Config(str(ROOT / "alembic.ini"))
        config.set_main_option("sqlalchemy.url", url)
        command.upgrade(config, "head")
        settings = Settings(
            driver="fake",
            database_url=url,
            api_key_pepper=PEPPER,
            autostop_enabled=False,
            **{"egress_policy_route_enabled": True, **PROXY_SETTINGS, **overrides},
        )
        app = create_app(settings)
        built.append(app)
        return app

    yield build
    for app in built:
        await app.state.engine.dispose()


async def connect(app: FastAPI) -> tuple[str, str]:
    """A fresh org and a plaintext read-write API key for it."""
    org = Org(id=new_org_id(), name="Acme", slug="acme", created_at=NOW)
    generated = generate_api_key(PEPPER)
    stored_key = ApiKey(
        id=new_api_key_id(),
        org_id=org.id,
        name="ci",
        prefix=generated.prefix,
        secret_hash=generated.secret_hash,
        scopes=READ_WRITE,
        created_at=NOW,
    )
    async with UnitOfWork(app.state.session_factory) as uow:
        await uow.orgs.add(org)
        await uow.api_keys.add(stored_key)
        await uow.commit()
    return org.id, generated.key


async def send(app: FastAPI, key: str, method: str, path: str, **kwargs: Any) -> httpx.Response:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
        return await http.request(
            method, path, headers={"Authorization": f"Bearer {key}"}, **kwargs
        )


async def post_create(app: FastAPI, key: str, **payload: Any) -> httpx.Response:
    return await send(app, key, "POST", BASE, json={"name": "tls", **payload})


async def seed(
    make_app: AppFactory, allowlist: list[str] | None = ALLOWLIST, tls: Any = TLS, **overrides: Any
) -> tuple[FastAPI, str, str, str]:
    """An app and a sandbox created with ``allowlist`` and ``tls`` (``None`` leaves a field out)."""
    app = make_app(**overrides)
    org_id, key = await connect(app)
    payload: dict[str, Any] = {}
    if allowlist is not None:
        payload["egress_allowlist"] = allowlist
    if tls is not None:
        payload["egress_tls"] = tls
    response = await post_create(app, key, **payload)
    assert response.status_code == 201, response.text
    return app, org_id, key, str(response.json()["data"]["id"])


async def patch(app: FastAPI, key: str, sandbox_id: str, **payload: Any) -> httpx.Response:
    return await send(app, key, "PATCH", f"{BASE}/{sandbox_id}", json=payload)


async def stored(app: FastAPI, org_id: str, sandbox_id: str) -> Sandbox:
    async with UnitOfWork(app.state.session_factory) as uow:
        row = await uow.sandboxes.get(org_id, sandbox_id)
    assert row is not None
    return row


async def audit_rows(app: FastAPI, org_id: str, action: str) -> list[Any]:
    async with UnitOfWork(app.state.session_factory) as uow:
        return list(await uow.audit.list(org_id, action=action))


def message_of(response: httpx.Response) -> str:
    return str(response.json()["error"]["message"])


# -- create and response ----------------------------------------------------------------------


async def test_a_create_with_egress_tls_stores_it_and_the_response_shows_it(
    make_app: AppFactory,
) -> None:
    app, org_id, key, sandbox_id = await seed(make_app)

    data = (await send(app, key, "GET", f"{BASE}/{sandbox_id}")).json()["data"]

    assert data["egress_tls"] == TLS_VIEW
    assert data["egress_allowlist"] == ALLOWLIST
    assert data["egress_policy_generation"] == 1
    row = await stored(app, org_id, sandbox_id)
    assert row.egress_tls == (
        EgressTlsRule(host="api.example.com", methods=("GET", "POST"), path_prefixes=("/v1/",)),
    )


async def test_omitted_methods_and_prefixes_read_back_as_null_and_empty_list_is_accepted(
    make_app: AppFactory,
) -> None:
    app, _, key, sandbox_id = await seed(make_app, tls=[{"host": "git.example.com"}])
    shown = (await send(app, key, "GET", f"{BASE}/{sandbox_id}")).json()["data"]
    assert shown["egress_tls"] == [
        {"host": "git.example.com", "methods": None, "path_prefixes": None}
    ]

    empty = await post_create(app, key, name="empty", egress_allowlist=ALLOWLIST, egress_tls=[])

    assert empty.status_code == 201, empty.text
    assert empty.json()["data"]["egress_tls"] == []


async def test_a_string_only_create_is_unchanged_and_shows_a_null_egress_tls(
    make_app: AppFactory,
) -> None:
    app, org_id, key, sandbox_id = await seed(make_app, tls=None)

    data = (await send(app, key, "GET", f"{BASE}/{sandbox_id}")).json()["data"]

    assert data["egress_tls"] is None
    assert (data["egress_allowlist"], data["egress_policy_generation"]) == (ALLOWLIST, 1)
    assert (await stored(app, org_id, sandbox_id)).egress_tls is None


async def test_a_sandbox_without_any_allowlist_shows_a_null_egress_tls(
    make_app: AppFactory,
) -> None:
    app, _, key, sandbox_id = await seed(make_app, allowlist=None, tls=None)

    data = (await send(app, key, "GET", f"{BASE}/{sandbox_id}")).json()["data"]

    assert data["egress_tls"] is None
    assert data["egress_allowlist"] is None


async def test_the_create_audit_row_records_the_rules(make_app: AppFactory) -> None:
    app, org_id, _, _ = await seed(make_app)

    (event,) = await audit_rows(app, org_id, "sandbox.create")

    assert event.details["egress_tls"] == TLS_VIEW
    assert event.details["egress_allowlist"] == ALLOWLIST


@pytest.mark.parametrize(
    "tls",
    [
        [{"host": "other.example.net"}],  # not in the allowlist
        [{"host": ".example.org"}],  # a domain entry
        [{"host": "8.8.8.0/24"}],  # a CIDR entry
        [{"host": "api.example.com"}, {"host": "api.example.com"}],  # twice
        [{"host": "api.example.com", "methods": ["get"]}],  # lower case
        [{"host": "api.example.com", "methods": []}],
        [{"host": "api.example.com", "path_prefixes": ["v1"]}],  # no leading slash
        [{"host": "api.example.com", "path_prefixes": ["/a b"]}],
        [{"host": "api.example.com", "path_prefixes": ["/a?x=1"]}],
        [{"host": "api.example.com", "rate": 1}],  # unknown field
    ],
)
async def test_a_bad_rule_is_refused_with_422_and_creates_nothing(
    make_app: AppFactory, tls: list[dict[str, Any]]
) -> None:
    app = make_app()
    _, key = await connect(app)

    response = await post_create(app, key, egress_allowlist=ALLOWLIST, egress_tls=tls)

    assert response.status_code == 422, response.text
    assert "egress_tls" in response.text
    listed = (await send(app, key, "GET", BASE)).json()["data"]
    assert listed == []


async def test_egress_tls_without_an_egress_allowlist_is_refused(make_app: AppFactory) -> None:
    app = make_app()
    _, key = await connect(app)

    response = await post_create(app, key, egress_tls=[])

    assert response.status_code == 422, response.text
    assert "egress_allowlist" in message_of(response)


async def test_a_null_egress_tls_on_create_is_the_same_as_leaving_it_out(
    make_app: AppFactory,
) -> None:
    app = make_app()
    _, key = await connect(app)

    response = await post_create(app, key, egress_allowlist=ALLOWLIST, egress_tls=None)

    assert response.status_code == 201, response.text
    assert response.json()["data"]["egress_tls"] is None


# -- PATCH ------------------------------------------------------------------------------------


async def test_patch_on_a_sandbox_created_without_egress_tls_is_a_409(
    make_app: AppFactory,
) -> None:
    app, org_id, key, sandbox_id = await seed(make_app, tls=None)

    response = await patch(app, key, sandbox_id, egress_tls=TLS)

    assert response.status_code == 409, response.text
    assert "egress_tls" in message_of(response)
    row = await stored(app, org_id, sandbox_id)
    assert (row.egress_tls, row.egress_policy_generation) == (None, 1)


async def test_patch_replaces_the_rules_raises_the_generation_and_audits_the_change(
    make_app: AppFactory,
) -> None:
    app, org_id, key, sandbox_id = await seed(make_app)
    new_rules = [{"host": "git.example.com", "methods": ["GET"]}]

    response = await patch(app, key, sandbox_id, egress_tls=new_rules)

    assert response.status_code == 200, response.text
    data = response.json()["data"]
    assert data["egress_tls"] == [
        {"host": "git.example.com", "methods": ["GET"], "path_prefixes": None}
    ]
    assert (data["egress_allowlist"], data["egress_policy_generation"]) == (ALLOWLIST, 2)
    (event,) = await audit_rows(app, org_id, EGRESS_UPDATED)
    assert event.details["old_egress_tls"] == TLS_VIEW
    assert event.details["new_egress_tls"] == data["egress_tls"]
    assert (event.details["old_generation"], event.details["new_generation"]) == (1, 2)


async def test_the_same_rules_change_nothing(make_app: AppFactory) -> None:
    app, org_id, key, sandbox_id = await seed(make_app)

    response = await patch(app, key, sandbox_id, egress_tls=TLS)

    assert response.status_code == 200, response.text
    assert response.json()["data"]["egress_policy_generation"] == 1
    assert await audit_rows(app, org_id, EGRESS_UPDATED) == []


async def test_a_string_only_patch_keeps_the_rules_and_its_audit_row_is_unchanged(
    make_app: AppFactory,
) -> None:
    app, org_id, key, sandbox_id = await seed(make_app)
    new_list = ["api.example.com", "b.example.net"]

    response = await patch(app, key, sandbox_id, egress_allowlist=new_list)

    assert response.status_code == 200, response.text
    data = response.json()["data"]
    assert (data["egress_allowlist"], data["egress_tls"]) == (new_list, TLS_VIEW)
    (event,) = await audit_rows(app, org_id, EGRESS_UPDATED)
    assert event.details == {
        "old_allowlist": ALLOWLIST,
        "new_allowlist": new_list,
        "old_generation": 1,
        "new_generation": 2,
    }


async def test_a_patch_that_drops_a_terminated_host_from_the_allowlist_is_a_422(
    make_app: AppFactory,
) -> None:
    app, org_id, key, sandbox_id = await seed(make_app)

    response = await patch(app, key, sandbox_id, egress_allowlist=["git.example.com"])

    assert response.status_code == 422, response.text
    assert "api.example.com" in message_of(response)
    assert (await stored(app, org_id, sandbox_id)).egress_allowlist == tuple(ALLOWLIST)


async def test_one_patch_may_change_the_allowlist_and_the_rules_together(
    make_app: AppFactory,
) -> None:
    app, _, key, sandbox_id = await seed(make_app)

    response = await patch(
        app,
        key,
        sandbox_id,
        egress_allowlist=["git.example.com"],
        egress_tls=[{"host": "git.example.com"}],
    )

    assert response.status_code == 200, response.text
    data = response.json()["data"]
    assert data["egress_policy_generation"] == 2
    assert data["egress_tls"] == [
        {"host": "git.example.com", "methods": None, "path_prefixes": None}
    ]


async def test_a_null_egress_tls_on_patch_is_refused_with_422(make_app: AppFactory) -> None:
    app, org_id, key, sandbox_id = await seed(make_app)

    response = await patch(app, key, sandbox_id, egress_tls=None)

    assert response.status_code == 422, response.text
    assert "egress_tls cannot be removed" in message_of(response)
    assert (await stored(app, org_id, sandbox_id)).egress_tls is not None


async def test_a_bad_rule_on_patch_is_a_422(make_app: AppFactory) -> None:
    app, _, key, sandbox_id = await seed(make_app)

    for rules in ([{"host": ".example.org"}], [{"host": "8.8.8.0/24"}], [{"host": "nope.test"}]):
        response = await patch(app, key, sandbox_id, egress_tls=rules)
        assert response.status_code == 422, (rules, response.text)


# -- policy records ---------------------------------------------------------------------------


def _derived(label: str) -> bytes:
    return hmac.new(SECRET.encode(), label.encode(), hashlib.sha256).digest()


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


async def lookup(app: FastAPI, path: str, ids: list[str]) -> dict[str, Any]:
    """Ask the policy route at ``path`` with a valid request MAC; returns the JSON body."""
    body = json.dumps({"nonce": NONCE, "sandbox_ids": ids}, separators=(",", ":")).encode()
    stamp = int(time.time())
    message = f"POST\n{path}\n{stamp}\n{hashlib.sha256(body).hexdigest()}"
    mac = hmac.new(
        _derived("sandfort/egress/policy/request/v1"), message.encode(), hashlib.sha256
    ).digest()
    headers = {"X-Sandfort-Egress-Auth": f"t={stamp},s={_b64(mac)}"}
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://policy.test") as http:
        response = await http.post(path, content=body, headers=headers)
    assert response.status_code == 200, response.text
    document: dict[str, Any] = response.json()
    return document


async def test_the_v1_route_answers_an_egress_tls_sandbox_with_no_rules(
    make_app: AppFactory,
) -> None:
    app, _, key, with_tls = await seed(make_app)
    plain = (await post_create(app, key, name="plain", egress_allowlist=ALLOWLIST)).json()
    plain = plain["data"]["id"]
    empty = (
        await post_create(app, key, name="empty", egress_allowlist=ALLOWLIST, egress_tls=[])
    ).json()["data"]["id"]

    document = await lookup(app, V1_PATH, [with_tls, plain, empty])

    by_id = {record["sandbox_id"]: record for record in document["policies"]}
    assert by_id[with_tls] == {
        "sandbox_id": with_tls,
        "found": True,
        "generation": 1,
        "epoch": 0,
        "rules": [],
    }
    assert by_id[empty]["rules"] == []  # an empty list still means the mode is on
    assert by_id[plain] == {
        "sandbox_id": plain,
        "found": True,
        "generation": 1,
        "epoch": 0,
        "rules": ALLOWLIST,
    }


async def test_the_v2_route_carries_the_allowlist_and_the_tls_rules(make_app: AppFactory) -> None:
    app, _, key, with_tls = await seed(make_app)
    plain = (await post_create(app, key, name="plain", egress_allowlist=ALLOWLIST)).json()
    plain = plain["data"]["id"]
    empty = (
        await post_create(app, key, name="empty", egress_allowlist=ALLOWLIST, egress_tls=[])
    ).json()["data"]["id"]

    document = await lookup(app, V2_PATH, [with_tls, plain, empty, "sbx_missing"])

    by_id = {record["sandbox_id"]: record for record in document["policies"]}
    assert by_id[with_tls] == {
        "sandbox_id": with_tls,
        "found": True,
        "generation": 1,
        "epoch": 0,
        "rules": ALLOWLIST,
        "tls": TLS_VIEW,
    }
    assert by_id[plain]["tls"] is None
    assert by_id[empty]["tls"] == []
    assert by_id["sbx_missing"] == {"sandbox_id": "sbx_missing", "found": False}


async def test_a_v1_mac_does_not_open_the_v2_route(make_app: AppFactory) -> None:
    app, _, _, sandbox_id = await seed(make_app)
    body = json.dumps({"nonce": NONCE, "sandbox_ids": [sandbox_id]}, separators=(",", ":")).encode()
    stamp = int(time.time())
    message = f"POST\n{V1_PATH}\n{stamp}\n{hashlib.sha256(body).hexdigest()}"
    mac = hmac.new(
        _derived("sandfort/egress/policy/request/v1"), message.encode(), hashlib.sha256
    ).digest()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://policy.test") as http:
        response = await http.post(
            V2_PATH, content=body, headers={"X-Sandfort-Egress-Auth": f"t={stamp},s={_b64(mac)}"}
        )

    assert response.status_code == 401
    assert "X-Sandfort-Egress-Signature" not in response.headers


# -- OpenAPI ----------------------------------------------------------------------------------


def test_the_exported_spec_adds_egress_tls_as_an_optional_field() -> None:
    spec = json.loads((ROOT / "openapi" / "sandfort.v1.json").read_text())
    schemas = spec["components"]["schemas"]

    for name in ("CreateSandboxRequest", "UpdateSandboxRequest", "SandboxResponse"):
        assert "egress_tls" in schemas[name]["properties"], name
        assert "egress_tls" not in schemas[name].get("required", []), name
    assert set(schemas["EgressTlsRuleRequest"]["properties"]) == {
        "host",
        "methods",
        "path_prefixes",
    }
    assert schemas["EgressTlsRuleRequest"]["required"] == ["host"]
    assert "/internal/egress/v2/policies" not in spec["paths"]  # internal, out of the spec

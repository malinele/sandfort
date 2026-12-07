"""A webhook filter must admit at least one emitted event type (round 116, B73).

Create and PATCH answer 422 ``VALIDATION_ERROR`` on ``event_types`` for an entry that matches no
type the server emits (``snapshot.*``, ``sandbox.auto_stopped``, ``volume.created``). The empty
list, ``*``, ``sandbox.*`` and the six exact names stay valid. A PATCH without ``event_types`` is
not checked, and an endpoint stored before the rule keeps listing and accepting other changes.
The last tests pin the B55 sentences of the governance page (issue reports). FakeDriver,
temp SQLite database and the ASGI client. The resolver is a fake.
"""

import re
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
from sandfort.api.openapi import build_document, render_spec
from sandfort.auth.api_keys import generate_api_key
from sandfort.config import Settings
from sandfort.db.repositories.ports import WebhookEndpointRecord
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.events import EventType
from sandfort.domain.org import ApiKey, Org, Scope
from sandfort.ids import WEBHOOK, new_api_key_id, new_id, new_org_id
from sandfort.services.emitted_events import EMITTED_EVENT_TYPES, admits_any_emitted
from sandfort.webhooks import signing, ssrf
from sandfort.workers.webhook_dispatcher import matches

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
PEPPER = "test-pepper"
PUBLIC_IP = "93.184.216.34"
HOOKS = "/v1/webhooks"
URL = "https://hooks.example.com/in"
SIX_EXACT = [
    "sandbox.created",
    "sandbox.started",
    "sandbox.stopped",
    "sandbox.deleted",
    "sandbox.error",
    "sandbox.issue_reported",
]
DEAD = [["snapshot.*"], ["sandbox.auto_stopped"], ["volume.created"], ["quota.*"], ["x.y"]]
ALIVE = [[], ["*"], ["sandbox.*"], ["sandbox.issue_reported"], *([name] for name in SIX_EXACT)]


@pytest.fixture(autouse=True)
def resolver(monkeypatch: pytest.MonkeyPatch) -> None:
    async def public(host: str) -> list[str]:
        return [PUBLIC_IP]

    monkeypatch.setattr("sandfort.webhooks.ssrf.resolve_host", public)
    monkeypatch.setattr(ssrf, "RETRY_PAUSE_S", 0.01)


@pytest.fixture
async def app(tmp_path: Path) -> AsyncIterator[FastAPI]:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'filter-b73.db'}"
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    application = create_app(
        Settings(driver="fake", database_url=url, api_key_pepper=PEPPER, rate_limit_enabled=False)
    )
    try:
        yield application
    finally:
        await application.state.engine.dispose()


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as http:
        yield http


@pytest.fixture
async def world(app: FastAPI) -> tuple[str, dict[str, str]]:
    org = Org(id=new_org_id(), name="Acme", slug="acme", created_at=NOW)
    generated = generate_api_key(PEPPER)
    key = ApiKey(
        id=new_api_key_id(),
        org_id=org.id,
        name="ci",
        prefix=generated.prefix,
        secret_hash=generated.secret_hash,
        scopes=frozenset({Scope.WEBHOOKS_WRITE}),
        created_at=NOW,
    )
    async with UnitOfWork(app.state.session_factory) as uow:
        await uow.orgs.add(org)
        await uow.api_keys.add(key)
        await uow.commit()
    return org.id, {"Authorization": f"Bearer {generated.key}"}


async def seed(app: FastAPI, org_id: str, filters: list[str]) -> str:
    """An endpoint straight into the database, as one stored before the rule."""
    endpoint = WebhookEndpointRecord(
        id=new_id(WEBHOOK),
        org_id=org_id,
        url=URL,
        secret=signing.generate_secret(),
        enabled=True,
        failure_count=0,
        event_types=filters,
        created_at=NOW,
    )
    async with UnitOfWork(app.state.session_factory) as uow:
        await uow.webhooks.add_endpoint(endpoint)
        await uow.commit()
    return endpoint.id


async def listed(client: httpx.AsyncClient, headers: dict[str, str]) -> list[dict[str, Any]]:
    response = await client.get(HOOKS, headers=headers)
    assert response.status_code == 200
    data: list[dict[str, Any]] = response.json()["data"]
    return data


# --- create ----------------------------------------------------------------------------------


@pytest.mark.parametrize("filters", DEAD, ids=[",".join(f) for f in DEAD])
async def test_create_refuses_a_filter_that_matches_no_emitted_type(
    client: httpx.AsyncClient, world: tuple[str, dict[str, str]], filters: list[str]
) -> None:
    _, headers = world

    response = await client.post(HOOKS, json={"url": URL, "event_types": filters}, headers=headers)

    assert response.status_code == 422
    error = response.json()["error"]
    assert error["code"] == "VALIDATION_ERROR"
    assert [issue["loc"] for issue in error["details"]["errors"]] == [["body", "event_types"]]
    assert filters[0] in error["details"]["errors"][0]["msg"]
    assert await listed(client, headers) == []


@pytest.mark.parametrize("filters", ALIVE, ids=[",".join(f) or "empty" for f in ALIVE])
async def test_create_accepts_a_filter_that_admits_an_emitted_type(
    client: httpx.AsyncClient, world: tuple[str, dict[str, str]], filters: list[str]
) -> None:
    _, headers = world

    response = await client.post(HOOKS, json={"url": URL, "event_types": filters}, headers=headers)

    assert response.status_code == 201
    assert response.json()["data"]["event_types"] == filters


async def test_the_message_names_every_dead_entry_and_only_those(
    client: httpx.AsyncClient, world: tuple[str, dict[str, str]]
) -> None:
    _, headers = world
    filters = ["sandbox.*", "snapshot.*", "sandbox.started", "volume.created", "snapshot.*"]

    response = await client.post(HOOKS, json={"url": URL, "event_types": filters}, headers=headers)

    assert response.status_code == 422
    message = response.json()["error"]["details"]["errors"][0]["msg"]
    assert "snapshot.*" in message
    assert "volume.created" in message
    assert message.count("snapshot.*") == 1
    assert "sandbox.started" not in message
    assert "sandbox.*" not in message.replace("snapshot.*", "")


async def test_a_dead_entry_next_to_a_live_one_is_still_refused(
    client: httpx.AsyncClient, world: tuple[str, dict[str, str]]
) -> None:
    _, headers = world

    response = await client.post(
        HOOKS, json={"url": URL, "event_types": ["*", "snapshot.created"]}, headers=headers
    )

    assert response.status_code == 422
    assert await listed(client, headers) == []


# --- PATCH -----------------------------------------------------------------------------------


@pytest.mark.parametrize("filters", DEAD, ids=[",".join(f) for f in DEAD])
async def test_patch_refuses_a_filter_that_matches_no_emitted_type(
    client: httpx.AsyncClient, world: tuple[str, dict[str, str]], filters: list[str]
) -> None:
    _, headers = world
    created = await client.post(
        HOOKS, json={"url": URL, "event_types": ["sandbox.*"]}, headers=headers
    )
    endpoint_id = created.json()["data"]["id"]

    response = await client.patch(
        f"{HOOKS}/{endpoint_id}", json={"event_types": filters}, headers=headers
    )

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"
    assert [row["event_types"] for row in await listed(client, headers)] == [["sandbox.*"]]


@pytest.mark.parametrize("filters", ALIVE, ids=[",".join(f) or "empty" for f in ALIVE])
async def test_patch_accepts_a_filter_that_admits_an_emitted_type(
    client: httpx.AsyncClient, world: tuple[str, dict[str, str]], filters: list[str]
) -> None:
    _, headers = world
    created = await client.post(HOOKS, json={"url": URL}, headers=headers)
    endpoint_id = created.json()["data"]["id"]

    response = await client.patch(
        f"{HOOKS}/{endpoint_id}", json={"event_types": filters}, headers=headers
    )

    assert response.status_code == 200
    assert response.json()["data"]["event_types"] == filters


async def test_a_patch_without_event_types_is_not_checked(
    client: httpx.AsyncClient, app: FastAPI, world: tuple[str, dict[str, str]]
) -> None:
    org_id, headers = world
    endpoint_id = await seed(app, org_id, ["snapshot.*"])

    response = await client.patch(f"{HOOKS}/{endpoint_id}", json={"url": URL}, headers=headers)

    assert response.status_code == 200
    assert response.json()["data"]["event_types"] == ["snapshot.*"]


async def test_a_patch_with_a_null_filter_is_not_checked(
    client: httpx.AsyncClient, world: tuple[str, dict[str, str]]
) -> None:
    _, headers = world
    created = await client.post(
        HOOKS, json={"url": URL, "event_types": ["sandbox.*"]}, headers=headers
    )
    endpoint_id = created.json()["data"]["id"]

    response = await client.patch(
        f"{HOOKS}/{endpoint_id}", json={"event_types": None, "enabled": False}, headers=headers
    )

    assert response.status_code == 200
    assert response.json()["data"]["event_types"] == ["sandbox.*"]


async def test_a_stored_dead_filter_still_lists_and_accepts_disabling(
    client: httpx.AsyncClient, app: FastAPI, world: tuple[str, dict[str, str]]
) -> None:
    org_id, headers = world
    endpoint_id = await seed(app, org_id, ["snapshot.*"])

    rows = await listed(client, headers)
    response = await client.patch(
        f"{HOOKS}/{endpoint_id}", json={"enabled": False}, headers=headers
    )

    assert [row["event_types"] for row in rows] == [["snapshot.*"]]
    assert response.status_code == 200
    assert response.json()["data"]["enabled"] is False
    assert response.json()["data"]["event_types"] == ["snapshot.*"]


# --- the helper and the spec -------------------------------------------------------------------


def test_admits_any_emitted_agrees_with_the_dispatcher_for_every_catalog_type_and_pattern() -> None:
    names = {event.value for event in EventType} | EMITTED_EVENT_TYPES
    prefixes = {name.split(".")[0] for name in names} | {"other", "sandbox_"}
    patterns = {"*", "", "sandbox.", ".*", "sandbox.*.*", *names, *(f"{p}.*" for p in prefixes)}
    patterns |= {f"{name}x" for name in names}

    for pattern in patterns:
        expected = any(matches([pattern], emitted) for emitted in EMITTED_EVENT_TYPES)
        assert admits_any_emitted(pattern) is expected, pattern


def test_the_emitted_list_has_six_types() -> None:
    assert set(SIX_EXACT) == EMITTED_EVENT_TYPES


def test_the_committed_spec_is_unchanged_by_the_rule() -> None:
    expected = render_spec(build_document()).encode("utf-8")

    assert (ROOT / "openapi" / "sandfort.v1.json").read_bytes() == expected


# --- the governance page: issue reports (B55 docs) ---------------------------------------------

GOVERNANCE = ROOT / "docs" / "governance.md"
ISSUE_SENTENCES = (
    "A report records a problem and does not fix it: the server changes nothing in the sandbox, "
    "its network policy or its keys because of a report.",
    "The summary and the detail come from code in the sandbox, so they are untrusted input.",
    "`POST /v1/sandboxes/{sandbox_id}/issues` files a report and needs `sandboxes:write`.",
    "`GET /v1/sandboxes/{sandbox_id}/issues` needs `sandboxes:read`, takes no query parameters "
    "and lists the newest 200 reports of the sandbox, newest first.",
    "`category` is one of `isolation_escape`, `network_policy`, `credential_exposure`, "
    "`resource_limit`, `audit_gap` and `other`.",
    "`summary` is 1 to 200 characters and `detail` is up to 2000 characters (default empty).",
    "A sandbox may file 10 reports and a key 30 in a rolling hour, counted from the audit rows.",
    "The next one answers 429 `RATE_LIMITED` with `details.retry_after_s` (1 to 3600) and a "
    "`Retry-After` header.",
    "A report identical to one filed for the same sandbox in the last 24 hours answers 200 with "
    "that earlier report, writes nothing and counts against no limit.",
    "Redaction is best effort and pattern based, so a secret in another form is stored as written.",
    "`sha256` is unsalted, so a short text that someone can guess can be confirmed against it.",
    "Each new report writes one audit row with the action `sandbox.issue_reported`, the sandbox "
    "as target and the redacted text in `details`.",
    "The webhook event `sandbox.issue_reported` carries `sandbox_id`, `report_id`, `category`, "
    '`redacted` and `state`, and never the summary or the detail (see "Webhooks").',
)


def issue_section() -> str:
    text = GOVERNANCE.read_text(encoding="utf-8")
    start = text.index("\n## Issue reports\n")
    end = text.find("\n## ", start + 1)
    return re.sub(r"\s+", " ", text[start : end if end != -1 else None])


@pytest.mark.parametrize("sentence", ISSUE_SENTENCES)
def test_governance_issue_reports_section_carries_the_sentence(sentence: str) -> None:
    assert sentence in issue_section()

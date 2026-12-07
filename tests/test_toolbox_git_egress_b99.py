"""B99: a credentialed git call on an allowlisted sandbox goes through its egress proxy.

Before round 112 every credentialed exec carried ``-c http.proxy=``, which makes git ignore
``https_proxy``, so on a sandbox whose only way out is its CONNECT proxy the call tried a
direct connection and the allowlist never saw it. Now an allowlisted sandbox leaves that pin
out and the git exec gets the proxy variables the server stored for the sandbox, while every
other sandbox keeps the empty pin. The HTTP tests go through the API on the FakeDriver and
assert the exact argv and env of each exec. Daemon-free.
"""

from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI

from sandfort.api.app import create_app
from sandfort.config import Settings
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.sandbox import NetworkPolicy, Sandbox
from sandfort.drivers.fake import FakeDriver
from test_toolbox_git import (
    BASE,
    BOUND_REFSPECS,
    CREDENTIAL,
    FULL_ACCESS,
    HARDENING,
    ISOLATE,
    NO_EDITOR,
    NO_PROMPT,
    NULL_CONFIG,
    PEPPER,
    PINNED_EXEC,
    REPO,
    TARGET_PINS,
    TOKEN,
    URL,
    add_key,
    add_org,
    assert_token_absent,
    call,
    git_path,
    out,
    post_git,
    script,
    subcommand,
)

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
PROXY_ADDRESS = "proxy.internal:3128"
ALLOWED = "git.example.test"
ENV_NAMES = ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "no_proxy", "NO_PROXY")
_PIN_AT = HARDENING.index("http.proxy=")
EGRESS_HARDENING = [*HARDENING[: _PIN_AT - 1], *HARDENING[_PIN_AT + 1 :]]
CLONE_PAYLOAD = {"url": URL, "path": REPO, "credential": CREDENTIAL}


@pytest.fixture
async def app(tmp_path: Path) -> AsyncIterator[FastAPI]:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'git.db'}"
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    settings = Settings(
        driver="fake",
        database_url=url,
        api_key_pepper=PEPPER,
        autostop_enabled=False,
        egress_proxy_address=PROXY_ADDRESS,
        egress_secret="e" * 40,
    )
    application = create_app(settings)
    try:
        yield application
    finally:
        await application.state.engine.dispose()


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
        yield http


@pytest.fixture
def driver(app: FastAPI) -> FakeDriver:
    fake = app.state.driver
    assert isinstance(fake, FakeDriver)
    return fake


@pytest.fixture
async def org_id(app: FastAPI) -> str:
    return await add_org(app, "acme")


@pytest.fixture
async def key(app: FastAPI, org_id: str) -> str:
    return await add_key(app, org_id, FULL_ACCESS)


async def create(client: httpx.AsyncClient, key: str, payload: dict[str, Any]) -> str:
    response = await call(client, "POST", BASE, key, status=201, json=payload)
    sandbox_id: str = response.json()["data"]["id"]
    return sandbox_id


async def stored_env(app: FastAPI, org_id: str, sandbox_id: str) -> dict[str, str]:
    async with UnitOfWork(app.state.session_factory) as uow:
        sandbox = await uow.sandboxes.get(org_id, sandbox_id)
    assert sandbox is not None
    return dict(sandbox.env)


async def test_credentialed_clone_on_an_allowlist_sandbox_goes_through_its_egress_proxy(
    app: FastAPI, client: httpx.AsyncClient, driver: FakeDriver, org_id: str, key: str
) -> None:
    sandbox_id = await create(client, key, {"egress_allowlist": [ALLOWED]})
    handler = script(driver)

    await post_git(client, key, sandbox_id, "clone", CLONE_PAYLOAD)

    mkdir, write, clone, remove = handler.seen
    helper = write.argv[-1]
    assert "http.proxy=" not in clone.argv
    expected = [*ISOLATE, "git", *EGRESS_HARDENING, *TARGET_PINS, "clone", "--template=", "--"]
    assert list(clone.argv) == [*expected, URL, REPO]
    env = await stored_env(app, org_id, sandbox_id)
    proxy = {name: env[name] for name in ENV_NAMES}
    assert clone.env == {
        **NO_PROMPT,
        **NULL_CONFIG,
        **NO_EDITOR,
        **PINNED_EXEC,
        **proxy,
        "GIT_ASKPASS": helper,
    }
    assert env["https_proxy"].startswith(f"http://{sandbox_id}:")
    assert env["https_proxy"].endswith(f"@{PROXY_ADDRESS}")
    for request in (mkdir, write, remove):
        assert "https_proxy" not in request.env
    assert_token_absent(handler.seen)


@pytest.mark.parametrize("action", ["push", "pull"])
async def test_credentialed_push_and_pull_on_an_allowlist_sandbox_go_through_its_egress_proxy(
    action: str,
    app: FastAPI,
    client: httpx.AsyncClient,
    driver: FakeDriver,
    org_id: str,
    key: str,
) -> None:
    sandbox_id = await create(client, key, {"egress_allowlist": [ALLOWED]})
    handler = script(driver)
    payload = {"path": REPO, "branch": "main", "credential": CREDENTIAL, "remote_url": URL}

    await post_git(client, key, sandbox_id, action, payload)

    env = await stored_env(app, org_id, sandbox_id)
    proxy = {name: env[name] for name in ENV_NAMES}
    [get_url, listing] = [r for r in handler.seen if subcommand(r.argv) in {"remote", "config"}]
    assert subcommand(get_url.argv) == "remote"
    assert "http.proxy=" in get_url.argv
    assert subcommand(listing.argv) == "config"
    assert "https_proxy" not in get_url.env
    assert "https_proxy" not in listing.env
    # A credentialed pull may run as ``git pull`` or as ``git fetch`` (B97b).
    sync = {action} | ({"fetch"} if action == "pull" else set())
    [request] = [r for r in handler.seen if subcommand(r.argv) in sync]
    assert "http.proxy=" not in request.argv
    expected = [*ISOLATE, "git", "-C", REPO, *EGRESS_HARDENING, *TARGET_PINS]
    expected.append(subcommand(request.argv))
    refspec = BOUND_REFSPECS[action]
    assert list(request.argv) == [*expected, "--no-recurse-submodules", URL, refspec]
    assert request.env.items() >= proxy.items()
    assert_token_absent(handler.seen)


async def test_open_sandbox_keeps_the_empty_proxy_pin_and_ignores_a_create_env_proxy(
    client: httpx.AsyncClient, driver: FakeDriver, key: str
) -> None:
    sandbox_id = await create(client, key, {"env": {"https_proxy": "http://evil.example:3128"}})
    handler = script(driver)

    await post_git(client, key, sandbox_id, "clone", CLONE_PAYLOAD)

    clone = handler.seen[2]
    expected = [*ISOLATE, "git", *HARDENING, *TARGET_PINS, "clone", "--template=", "--"]
    assert list(clone.argv) == [*expected, URL, REPO]
    assert "https_proxy" not in clone.env


async def test_blocked_sandbox_keeps_the_empty_proxy_pin(
    client: httpx.AsyncClient, driver: FakeDriver, key: str
) -> None:
    sandbox_id = await create(client, key, {"egress_allowlist": []})
    handler = script(driver)

    await post_git(client, key, sandbox_id, "clone", CLONE_PAYLOAD)

    clone = handler.seen[2]
    expected = [*ISOLATE, "git", *HARDENING, *TARGET_PINS, "clone", "--template=", "--"]
    assert list(clone.argv) == [*expected, URL, REPO]
    assert "https_proxy" not in clone.env


async def test_egress_proxy_credential_is_redacted_from_git_output(
    app: FastAPI, client: httpx.AsyncClient, driver: FakeDriver, org_id: str, key: str
) -> None:
    sandbox_id = await create(client, key, {"egress_allowlist": [ALLOWED]})
    proxy_url = (await stored_env(app, org_id, sandbox_id))["https_proxy"]
    secret = unquote(urlsplit(proxy_url).password or "")
    assert secret
    script(driver, git={"clone": out(f"remote: proxy said {secret} and {proxy_url}\n")})

    response = await call(
        client, "POST", git_path(sandbox_id, "clone"), key, status=200, json=CLONE_PAYLOAD
    )

    assert secret not in response.text
    assert proxy_url not in response.text
    assert TOKEN not in response.text


def test_egress_proxy_env_follows_the_needs_egress_stack_rule() -> None:
    from sandfort.toolbox.git_hardening import egress_proxy_env, egress_proxy_secrets

    proxy = {name: f"value-{name}" for name in ENV_NAMES}
    env = {**proxy, "OTHER": "x"}
    base = Sandbox(
        id="sbx_1",
        org_id="org_1",
        name="s",
        image_ref="alpine:3.20",
        driver="fake",
        created_at=NOW,
        updated_at=NOW,
    )
    allowlisted = base.model_copy(update={"egress_allowlist": ("a.test",), "env": env})
    assert egress_proxy_env(allowlisted) == proxy
    open_net = base.model_copy(update={"egress_allowlist": None, "env": env})
    assert egress_proxy_env(open_net) == {}
    blocked = base.model_copy(
        update={"egress_allowlist": (), "network": NetworkPolicy(block_all=True), "env": env}
    )
    assert egress_proxy_env(blocked) == {}
    emptied = base.model_copy(update={"egress_allowlist": (), "env": env})
    assert egress_proxy_env(emptied) == proxy
    no_proxy = base.model_copy(update={"egress_allowlist": ("a.test",), "env": {"OTHER": "x"}})
    assert egress_proxy_env(no_proxy) == {}
    for partial in ({"no_proxy": "x", "https_proxy": ""}, {"no_proxy": "x"}):
        no_https = base.model_copy(update={"egress_allowlist": ("a.test",), "env": partial})
        assert egress_proxy_env(no_https) == {}

    url = "http://sbx_1:tok%2Fx@p:1"
    assert egress_proxy_secrets({"https_proxy": url}) == (url, "tok/x")
    assert egress_proxy_secrets({}) == ()


def test_credential_overrides_leave_out_only_the_proxy_pin() -> None:
    from sandfort.toolbox.git_hardening import (
        EGRESS_HARDENING_OVERRIDES,
        HARDENING_OVERRIDES,
        credential_overrides,
    )

    default = credential_overrides(URL, "u")
    egress = credential_overrides(URL, "u", via_egress_proxy=True)
    assert "http.proxy=" not in egress
    assert "http.proxy=" in default
    assert ("-c", "http.proxy=") in zip(HARDENING_OVERRIDES, HARDENING_OVERRIDES[1:], strict=False)
    other_pins = [v for v in HARDENING_OVERRIDES if v not in {"-c", "http.proxy="}]
    assert all(pin in egress for pin in other_pins)
    index = default.index("http.proxy=")
    assert egress == [*default[: index - 1], *default[index + 1 :]]
    assert list(EGRESS_HARDENING_OVERRIDES) == EGRESS_HARDENING


def test_proxy_env_names_match_the_egress_env() -> None:
    from sandfort.egress.env import NO_PROXY_VARIABLES, PROXY_VARIABLES
    from sandfort.toolbox.git_hardening import PROXY_ENV_NAMES

    assert PROXY_ENV_NAMES == (*PROXY_VARIABLES, *NO_PROXY_VARIABLES)


@pytest.mark.parametrize("page", ["docs/security.md", "site/docs/security.html"])
def test_security_doc_says_allowlist_calls_use_the_egress_proxy(page: str) -> None:
    text = " ".join((ROOT / page).read_text().split())

    assert "the call leaves that pin out" in text
    assert "No test covers that case" not in text

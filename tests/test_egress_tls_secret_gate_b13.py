"""B13-1b.3: an ``egress_tls`` create needs the TLS secret on this node, and not jobs mode.

Without ``SANDFORT_EGRESS_TLS_SECRET`` a sandbox with ``egress_tls`` (an empty list included)
could never get its CA installed, so the create is refused with 409 before any quota is reserved.
Jobs mode is refused with 409 as well, until placement advertises the secret. A create without
``egress_tls`` is unchanged. Hermetic: FakeDriver, temp SQLite, the round 108 app factory.
"""

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from tests import test_egress_tls_api_r108 as r108
from tests.test_egress_tls_api_r108 import (
    ALLOWLIST,
    BASE,
    PROXY_BASE,
    TLS,
    AppFactory,
    audit_rows,
    connect,
    message_of,
    post_create,
    send,
)

from sandfort.api.app import create_app
from sandfort.config import Settings
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.quota import Reservation

make_app = r108.make_app  # the shared app-factory fixture
NO_SECRET = "egress TLS secret is not configured"
JOBS = "egress TLS is not supported when sandboxes are created by jobs"
REFUSED = "sandbox.create_refused"
DENIED = "request.denied"


async def held(app: FastAPI, org_id: str) -> Reservation:
    async with UnitOfWork(app.state.session_factory) as uow:
        return await uow.quotas.ledger_totals(org_id)


async def listed(app: FastAPI, key: str) -> list[Any]:
    data: list[Any] = (await send(app, key, "GET", BASE)).json()["data"]
    return data


@pytest.mark.parametrize("tls", [TLS, []], ids=["rules", "empty-list"])
async def test_an_egress_tls_create_without_the_secret_is_a_409_and_creates_nothing(
    make_app: AppFactory, tls: list[Any]
) -> None:
    app = make_app(egress_tls_secret="")
    org_id, key = await connect(app)

    response = await post_create(app, key, egress_allowlist=ALLOWLIST, egress_tls=tls)

    assert response.status_code == 409, response.text
    assert message_of(response) == NO_SECRET
    assert await listed(app, key) == []
    assert await held(app, org_id) == Reservation()
    assert await audit_rows(app, org_id, "sandbox.create") == []
    assert await audit_rows(app, org_id, REFUSED) == []
    assert len(await audit_rows(app, org_id, DENIED)) == 1  # only the refusal row is written


async def test_the_refusal_comes_before_the_quota_is_touched(make_app: AppFactory) -> None:
    app = make_app(egress_tls_secret="")
    org_id, key = await connect(app)
    async with UnitOfWork(app.state.session_factory) as uow:
        before = await uow.quotas.get_or_default(org_id)

    response = await post_create(app, key, egress_allowlist=ALLOWLIST, egress_tls=TLS)

    assert response.status_code == 409
    async with UnitOfWork(app.state.session_factory) as uow:
        assert await uow.quotas.get_or_default(org_id) == before


@pytest.mark.parametrize("secret", ["", "t" * 48], ids=["no-secret", "secret"])
async def test_a_create_without_egress_tls_is_unchanged(make_app: AppFactory, secret: str) -> None:
    app = make_app(egress_tls_secret=secret)
    _, key = await connect(app)

    plain = await post_create(app, key)
    allowed = await post_create(app, key, name="allowed", egress_allowlist=ALLOWLIST)

    assert (plain.status_code, allowed.status_code) == (201, 201), (plain.text, allowed.text)
    assert allowed.json()["data"]["egress_tls"] is None


@pytest.mark.parametrize("tls", [TLS, []], ids=["rules", "empty-list"])
async def test_with_the_secret_an_egress_tls_create_is_201(
    make_app: AppFactory, tls: list[Any]
) -> None:
    app = make_app()  # the round 108 settings carry the secret
    _, key = await connect(app)

    response = await post_create(app, key, egress_allowlist=ALLOWLIST, egress_tls=tls)

    assert response.status_code == 201, response.text
    assert response.json()["data"]["state"] == "started"


async def test_the_secret_check_does_not_hide_the_422_of_a_bad_rule(
    make_app: AppFactory,
) -> None:
    app = make_app(egress_tls_secret="")
    _, key = await connect(app)

    response = await post_create(app, key, egress_tls=[])  # no allowlist: the domain check

    assert response.status_code == 422, response.text


@pytest.fixture
async def jobs_app(tmp_path: Path) -> AsyncIterator[AppFactory]:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    built: list[FastAPI] = []

    def build(**overrides: Any) -> FastAPI:
        url = f"sqlite+aiosqlite:///{tmp_path / 'tls-jobs.db'}"
        config = Config(str(r108.ROOT / "alembic.ini"))
        config.set_main_option("sqlalchemy.url", url)
        command.upgrade(config, "head")
        settings = Settings(
            driver="fake",
            database_url=url,
            api_key_pepper=r108.PEPPER,
            autostop_enabled=False,
            sandbox_jobs_enabled=True,
            **{**PROXY_BASE, **overrides},
        )
        app = create_app(settings)
        built.append(app)
        return app

    yield build
    for app in built:
        await app.state.engine.dispose()


@pytest.mark.parametrize("secret", ["", "t" * 48], ids=["no-secret", "secret"])
@pytest.mark.parametrize("tls", [TLS, []], ids=["rules", "empty-list"])
async def test_jobs_mode_refuses_egress_tls_with_a_409(
    jobs_app: AppFactory, secret: str, tls: list[Any]
) -> None:
    app = jobs_app(egress_tls_secret=secret)
    org_id, key = await connect(app)

    response = await post_create(app, key, egress_allowlist=ALLOWLIST, egress_tls=tls)

    assert response.status_code == 409, response.text
    assert message_of(response) == JOBS  # the jobs refusal comes first, with or without the secret
    assert await listed(app, key) == []
    assert await held(app, org_id) == Reservation()


async def test_jobs_mode_without_egress_tls_still_creates(jobs_app: AppFactory) -> None:
    app = jobs_app(egress_tls_secret="t" * 48)
    _, key = await connect(app)

    response = await post_create(app, key)

    assert response.status_code == 201, response.text

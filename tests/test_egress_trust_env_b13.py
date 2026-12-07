"""B13-1e.2: an ``egress_tls`` sandbox carries the six trust variables in its stored env.

The six names point at ``/etc/sandfort/ca-bundle.pem`` and ``/etc/sandfort/egress-ca.pem`` (the
files the CA install writes). A user env naming any of the six on such a create is 422 with
``details.names``. The same names stay allowed without ``egress_tls``. The platform sets the six,
so a response lists none of them in ``env``, as it lists no proxy variable. The create audit row
holds the env the client sent (never the six, so no minted value) and no secret. The operations
guide names the six and both 409 texts and lists every egress ``reason_class``. Hermetic:
FakeDriver, temp SQLite, the round 108 app factory.
"""

import re
from pathlib import Path
from typing import Any

import pytest
from tests import test_egress_tls_api_r108 as r108
from tests.test_egress_tls_api_r108 import (
    ALLOWLIST,
    BASE,
    PROXY_SETTINGS,
    TLS,
    AppFactory,
    audit_rows,
    connect,
    post_create,
    send,
    stored,
)

from sandfort.drivers.base import SandboxSpec
from sandfort.drivers.fake import FakeDriver
from sandfort.egress.metrics import _BY_DETAIL, REASON_CLASSES
from sandfort.egress.trust_bundle import BUNDLE_PATH, CA_PATH, TRUST_ENV

make_app = r108.make_app  # the shared app-factory fixture
GUIDE = Path(__file__).resolve().parents[1] / "docs" / "operations.md"
SIX = {
    "SSL_CERT_FILE": BUNDLE_PATH,
    "REQUESTS_CA_BUNDLE": BUNDLE_PATH,
    "CURL_CA_BUNDLE": BUNDLE_PATH,
    "PIP_CERT": BUNDLE_PATH,
    "GIT_SSL_CAINFO": BUNDLE_PATH,
    "NODE_EXTRA_CA_CERTS": CA_PATH,
}


def record_specs(app: Any) -> list[SandboxSpec]:
    driver = app.state.driver
    assert isinstance(driver, FakeDriver)
    specs: list[SandboxSpec] = []
    original = driver.create

    async def create(spec: SandboxSpec) -> Any:
        specs.append(spec)
        return await original(spec)

    driver.create = create  # type: ignore[method-assign]
    return specs


def test_the_six_paths_are_the_documented_ones() -> None:
    assert TRUST_ENV == SIX
    assert BUNDLE_PATH == "/etc/sandfort/ca-bundle.pem"
    assert CA_PATH == "/etc/sandfort/egress-ca.pem"


@pytest.mark.parametrize("tls", [TLS, []], ids=["rules", "empty-list"])
async def test_the_six_variables_are_in_the_row_env_and_the_driver_spec(
    make_app: AppFactory, tls: list[Any]
) -> None:
    app = make_app()
    specs = record_specs(app)
    org_id, key = await connect(app)

    response = await post_create(app, key, egress_allowlist=ALLOWLIST, egress_tls=tls)

    assert response.status_code == 201, response.text
    row = await stored(app, org_id, response.json()["data"]["id"])
    assert {name: row.env[name] for name in SIX} == SIX
    assert "HTTPS_PROXY" in row.env  # the proxy variables stay next to them
    [spec] = specs
    assert {name: spec.env[name] for name in SIX} == SIX


async def test_the_user_env_next_to_the_six_is_kept(make_app: AppFactory) -> None:
    app = make_app()
    org_id, key = await connect(app)

    response = await post_create(
        app, key, egress_allowlist=ALLOWLIST, egress_tls=TLS, env={"MY_VAR": "1"}
    )

    row = await stored(app, org_id, response.json()["data"]["id"])
    assert row.env["MY_VAR"] == "1"
    assert row.env["SSL_CERT_FILE"] == BUNDLE_PATH


async def test_none_of_the_six_is_set_without_egress_tls(make_app: AppFactory) -> None:
    app = make_app()
    org_id, key = await connect(app)

    plain = await post_create(app, key, name="plain")
    allowed = await post_create(app, key, name="allowed", egress_allowlist=ALLOWLIST)

    for response in (plain, allowed):
        row = await stored(app, org_id, response.json()["data"]["id"])
        assert not set(SIX) & set(row.env)


@pytest.mark.parametrize("name", sorted(SIX))
@pytest.mark.parametrize("tls", [TLS, []], ids=["rules", "empty-list"])
async def test_a_user_env_naming_a_trust_variable_is_422_and_creates_nothing(
    make_app: AppFactory, name: str, tls: list[Any]
) -> None:
    app = make_app()
    specs = record_specs(app)
    _, key = await connect(app)

    response = await post_create(
        app, key, egress_allowlist=ALLOWLIST, egress_tls=tls, env={name: "/x", "OK": "1"}
    )

    assert response.status_code == 422, response.text
    error = response.json()["error"]
    assert error["details"]["names"] == [name]
    assert "egress_tls" in error["message"]
    assert specs == []
    assert (await send(app, key, "GET", BASE)).json()["data"] == []


async def test_every_offending_name_is_listed_sorted(make_app: AppFactory) -> None:
    app = make_app()
    _, key = await connect(app)

    response = await post_create(
        app,
        key,
        egress_allowlist=ALLOWLIST,
        egress_tls=TLS,
        env={"SSL_CERT_FILE": "b", "FINE": "c", "PIP_CERT": "a"},
    )

    assert response.status_code == 422
    assert response.json()["error"]["details"]["names"] == ["PIP_CERT", "SSL_CERT_FILE"]


@pytest.mark.parametrize("allowlist", [None, ALLOWLIST], ids=["no-allowlist", "allowlist"])
async def test_the_same_names_are_allowed_without_egress_tls(
    make_app: AppFactory, allowlist: list[str] | None
) -> None:
    app = make_app()
    org_id, key = await connect(app)
    payload: dict[str, Any] = {"env": {"SSL_CERT_FILE": "/mine.pem"}}
    if allowlist is not None:
        payload["egress_allowlist"] = allowlist

    response = await post_create(app, key, **payload)

    assert response.status_code == 201, response.text
    row = await stored(app, org_id, response.json()["data"]["id"])
    assert row.env["SSL_CERT_FILE"] == "/mine.pem"


async def test_the_create_audit_row_shows_no_trust_secret(make_app: AppFactory) -> None:
    app = make_app()
    org_id, key = await connect(app)

    await post_create(app, key, egress_allowlist=ALLOWLIST, egress_tls=TLS)

    (event,) = await audit_rows(app, org_id, "sandbox.create")
    rendered = repr(event.details)
    assert PROXY_SETTINGS["egress_tls_secret"] not in rendered
    assert r108.SECRET not in rendered
    # the audit env is the command env, so it holds the user's names only (no minted values)
    assert not set(SIX) & set(event.details["env"])


async def test_the_response_env_lists_no_platform_trust_variable(make_app: AppFactory) -> None:
    app = make_app()
    _, key = await connect(app)

    created = await post_create(app, key, egress_allowlist=ALLOWLIST, egress_tls=TLS)
    sandbox_id = created.json()["data"]["id"]
    fetched = await send(app, key, "GET", f"{BASE}/{sandbox_id}")
    listed = await send(app, key, "GET", BASE)

    assert created.status_code == 201, created.text
    assert created.json()["data"]["env"] == {}
    assert fetched.json()["data"]["env"] == {}
    assert listed.json()["data"][0]["env"] == {}


async def test_the_response_env_keeps_the_user_names_next_to_a_hidden_six(
    make_app: AppFactory,
) -> None:
    app = make_app()
    _, key = await connect(app)

    response = await post_create(
        app, key, egress_allowlist=ALLOWLIST, egress_tls=TLS, env={"MY_VAR": "1"}
    )

    assert response.json()["data"]["env"] == {"MY_VAR": "***"}


async def test_a_user_set_trust_name_without_egress_tls_stays_in_the_response_env(
    make_app: AppFactory,
) -> None:
    app = make_app()
    _, key = await connect(app)

    response = await post_create(app, key, env={"SSL_CERT_FILE": "/mine.pem"})

    assert response.json()["data"]["env"] == {"SSL_CERT_FILE": "***"}


def test_the_operations_guide_names_the_six_variables_and_both_refusals() -> None:
    guide = " ".join(GUIDE.read_text("utf-8").split())
    for name in SIX:
        assert f"`{name}`" in guide, name
    assert "409 `egress TLS secret is not configured`" in guide
    assert "`egress TLS is not supported when sandboxes are created by jobs`" in guide


def test_every_class_in_the_detail_table_is_a_known_reason_class() -> None:
    assert set(_BY_DETAIL.values()) <= REASON_CLASSES


def test_the_operations_guide_lists_every_reason_class() -> None:
    listed = set(re.findall(r"^- `([a-z_]+)`: ", GUIDE.read_text("utf-8"), re.MULTILINE))
    assert REASON_CLASSES <= listed, sorted(REASON_CLASSES - listed)

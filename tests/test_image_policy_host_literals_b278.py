"""B278 step 4: with no registry allowlist, an IP-literal or loopback registry host is refused.

dockerd pulls from the host network namespace, so a reference that names ``127.0.0.1:8080``,
``[::1]``, ``169.254.169.254`` or ``localhost`` makes the daemon dial the host itself, its
metadata service or a private network. When ``SANDFORT_ALLOWED_REGISTRIES`` is unset, empty or the
single entry ``*`` (any registry), such a host gets the same 422 and the same text as an unlisted
registry. Listing the host by name allows it. A DNS name is never resolved here; a name that
resolves to a private address is left to the host guard.
"""

from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from sandfort.config import Settings
from sandfort.config_runtime import ANY_REGISTRY, parse_allowed_registries
from sandfort.domain.org import Scope
from sandfort.drivers.fake import FakeDriver
from sandfort.errors import Unprocessable
from sandfort.services.image_policy import (
    ALLOWED_REGISTRIES_ENV,
    REGISTRY_NOT_ALLOWED_MESSAGE,
    allowed_registries_from_env,
    check_user_image_reference,
    is_literal_or_loopback_host,
)
from test_api_sandboxes import BASE, add_org, migrated_app, seed_key, send
from test_api_snapshots import FULL_TIERS, SNAPSHOTS
from test_snapshot_only_b61 import table_counts

DIGEST = "sha256:" + "0123456789abcdef" * 4
SCOPES = frozenset(
    {Scope.SANDBOXES_READ, Scope.SANDBOXES_WRITE, Scope.SNAPSHOTS_READ, Scope.SNAPSHOTS_WRITE}
)
BUILDS = "/v1/images/builds"

# (reference, the normalized registry the 422 names)
REFUSED = [
    ("127.0.0.1:8080/x", "127.0.0.1:8080"),
    ("10.0.0.5:5000/a/b", "10.0.0.5:5000"),
    ("[::1]:5000/x", "[::1]:5000"),
    ("[fe80::1]/x", "[fe80::1]"),
    ("169.254.169.254/latest/x", "169.254.169.254"),
    ("2130706433:80/x", "2130706433:80"),
    ("0x7f.1:80/x", "0x7f.1:80"),
    ("127.1/x", "127.1"),
    ("8.8.8.8/x", "8.8.8.8"),
    ("localhost/x", "localhost"),
    ("localhost:5000/x", "localhost:5000"),
    ("LOCALHOST/x", "localhost"),
    ("Ip6-localhost/x", "ip6-localhost"),
    ("Ip6-loopback/x", "ip6-loopback"),
    ("registry.localhost/x", "registry.localhost"),
    # /etc/hosts loopback aliases on RHEL, Fedora, CentOS and Amazon Linux hosts; dockerd's Go
    # resolver reads /etc/hosts.
    ("localhost.localdomain/x", "localhost.localdomain"),
    ("localhost.localdomain:5000/x", "localhost.localdomain:5000"),
    ("localhost4:5000/x", "localhost4:5000"),
    ("localhost6:5000/x", "localhost6:5000"),
    ("LOCALHOST4/x", "localhost4"),
    ("localhost4.localdomain4/x", "localhost4.localdomain4"),
    ("localhost6.localdomain6:5000/x", "localhost6.localdomain6:5000"),
]
ACCEPTED = [
    "alpine:3.20",
    f"python@{DIGEST}",
    "ghcr.io/o/r:1",
    "quay.io/a/b",
    "registry.example.com:5000/a",
    "0x7f000001/x",  # no dot, colon or uppercase: Docker reads it as a Docker Hub repository
    "1.2.3.4.nip.io/x",  # a DNS name; what it resolves to is left to the host guard
    "ip6-loopback/x",  # lowercase, no dot or colon: a Docker Hub repository, not a host
    "localhost4/x",  # the same: a Docker Hub repository
]
ANY_MODES = [None, (), (ANY_REGISTRY,)]  # None: the environment, which the fixture leaves unset


@pytest.fixture(autouse=True)
def _no_env_allowlist(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.delenv(ALLOWED_REGISTRIES_ENV, raising=False)
    yield


# -- the policy function ---------------------------------------------------------------------


@pytest.mark.parametrize("allowed", ANY_MODES)
@pytest.mark.parametrize(("reference", "registry"), REFUSED)
def test_a_literal_or_loopback_host_is_refused_without_an_allowlist(
    reference: str, registry: str, allowed: tuple[str, ...] | None
) -> None:
    with pytest.raises(Unprocessable) as raised:
        check_user_image_reference(reference, allowed)

    assert raised.value.status == 422
    assert raised.value.message == REGISTRY_NOT_ALLOWED_MESSAGE.format(registry=registry)


@pytest.mark.parametrize("allowed", ANY_MODES)
@pytest.mark.parametrize("reference", ACCEPTED)
def test_a_named_registry_is_accepted_without_an_allowlist(
    reference: str, allowed: tuple[str, ...] | None
) -> None:
    check_user_image_reference(reference, allowed)


@pytest.mark.parametrize(
    ("allowed", "reference"),
    [
        (("localhost:5000",), "localhost:5000/x"),
        (("10.0.0.5:5000",), "10.0.0.5:5000/a"),
        (("localhost4:5000",), "localhost4:5000/x"),
        (("localhost.localdomain",), "localhost.localdomain/x"),
        (("localhost6.localdomain6:5000",), "localhost6.localdomain6:5000/x"),
    ],
)
def test_a_host_listed_by_name_is_allowed(allowed: tuple[str, ...], reference: str) -> None:
    check_user_image_reference(reference, allowed)


def test_a_listed_literal_does_not_open_other_literals() -> None:
    with pytest.raises(Unprocessable):
        check_user_image_reference("127.0.0.1:5000/x", ("10.0.0.5:5000",))


@pytest.mark.parametrize(
    ("registry", "expected"),
    [
        ("127.0.0.1:8080", True),
        ("[::1]", True),
        ("[::1]:5000", True),
        ("0x7f.1", True),
        ("2130706433", True),
        ("a.localhost:443", True),
        ("ip6-loopback", True),
        ("docker.io", False),
        ("registry.example.com:5000", False),
        ("1.2.3.4.nip.io", False),
        ("localhost-registry.example.com", False),
        ("0xff.example", False),
    ],
)
def test_the_host_classifier(registry: str, expected: bool) -> None:
    assert is_literal_or_loopback_host(registry) is expected


def test_the_shape_messages_win_over_the_host_rule() -> None:
    with pytest.raises(Unprocessable) as raised:
        check_user_image_reference("localhost:5000/team/sandfort-snapshot:snap_abc")
    assert "reserved" in raised.value.message


# -- the setting -----------------------------------------------------------------------------


@pytest.mark.parametrize("raw", ["*", " * ", "*,", ", * ,,"])
def test_a_lone_star_means_any_registry(raw: str) -> None:
    assert parse_allowed_registries(raw) == (ANY_REGISTRY,)


@pytest.mark.parametrize("raw", ["*,docker.io", "ghcr.io, *", "*,*"])
def test_a_star_beside_another_entry_is_refused(raw: str) -> None:
    with pytest.raises(ValueError, match="ALLOWED_REGISTRIES.*only entry"):
        parse_allowed_registries(raw)


def test_an_empty_setting_still_parses_to_no_entries() -> None:
    assert parse_allowed_registries("") == ()


def test_settings_load_a_star_and_accept_a_named_registry() -> None:
    settings = Settings.from_env({ALLOWED_REGISTRIES_ENV: "*"})

    assert settings.allowed_registries == (ANY_REGISTRY,)
    check_user_image_reference("ghcr.io/x", settings.allowed_registries)
    with pytest.raises(Unprocessable):
        check_user_image_reference("127.0.0.1:8080/x", settings.allowed_registries)


def test_a_star_in_the_environment_means_any_registry(monkeypatch: pytest.MonkeyPatch) -> None:
    assert allowed_registries_from_env({ALLOWED_REGISTRIES_ENV: " * "}) is None
    monkeypatch.setenv(ALLOWED_REGISTRIES_ENV, "*")
    check_user_image_reference("quay.io/a/b")
    with pytest.raises(Unprocessable):
        check_user_image_reference("localhost/x")


# -- the three HTTP entry points -------------------------------------------------------------


@pytest.fixture
async def app(tmp_path: Path) -> AsyncIterator[FastAPI]:
    async with migrated_app(tmp_path, isolation_runtimes=FULL_TIERS) as application:
        yield application


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
        yield http


@pytest.fixture
async def key(app: FastAPI) -> str:
    return await seed_key(app, await add_org(app, "literals"), SCOPES)


async def _post(client: httpx.AsyncClient, key: str, path: str, payload: Any) -> dict[str, Any]:
    return await send(client, "POST", path, key, status=422, json=payload)


async def test_a_create_naming_a_loopback_literal_is_refused_and_makes_nothing(
    app: FastAPI, client: httpx.AsyncClient, key: str
) -> None:
    before = await table_counts(app)

    refused = await _post(client, key, BASE, {"snapshot": "127.0.0.1:8080/x"})

    assert refused["error"]["message"] == REGISTRY_NOT_ALLOWED_MESSAGE.format(
        registry="127.0.0.1:8080"
    )
    assert await table_counts(app) == before


async def test_a_register_naming_localhost_is_refused_before_any_pull(
    app: FastAPI, client: httpx.AsyncClient, key: str
) -> None:
    refused = await _post(client, key, SNAPSHOTS, {"image": "localhost:5000/x"})

    assert "localhost:5000" in refused["error"]["message"]
    driver = app.state.driver
    assert isinstance(driver, FakeDriver)
    with pytest.raises(Exception, match="no such image"):
        await driver.inspect_image("localhost:5000/x")


@pytest.mark.parametrize(
    ("base_image", "registry"),
    [
        ("127.0.0.1:5000/x", "127.0.0.1:5000"),
        ("localhost:5000/x", "localhost:5000"),
        ("[::1]:5000/x", "[::1]:5000"),
    ],
)
async def test_a_build_on_a_loopback_base_is_refused_by_the_host_rule(
    client: httpx.AsyncClient, key: str, base_image: str, registry: str
) -> None:
    # The exact registry text: without the host rule the build's base_image shape check would
    # refuse `[::1]:5000/x` with "invalid base_image: ...", which also names the host.
    spec = {"base_image": base_image, "files": []}

    refused = await _post(client, key, BUILDS, {"spec": spec})

    assert refused["error"]["message"] == REGISTRY_NOT_ALLOWED_MESSAGE.format(registry=registry)

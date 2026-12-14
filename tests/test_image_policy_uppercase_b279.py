"""B279: an uppercase letter in the first path component makes it a registry, as in dockerd.

dockerd (distribution/reference ``splitDockerDomain``) reads the first path component as the
registry domain when it contains ``.`` or ``:``, equals ``localhost``, or contains any uppercase
letter. Sandfort filed ``Ip6-localhost/x`` or ``Metadata/computeMetadata`` under ``docker.io``, so
the B278 allowlist passed it and the daemon dialled that host on 443 and 80. The allowlist must
judge the registry the daemon dials, at the policy function and at all three entry points.
"""

from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
from fastapi import FastAPI

from sandfort.api.wiring import IMAGE_BUILD_SERVICE_ATTR, SNAPSHOT_SERVICE_ATTR, install_services
from sandfort.clock import FrozenClock
from sandfort.config import Settings
from sandfort.errors import Unprocessable
from sandfort.services.image_builds import ImageBuildService
from sandfort.services.image_policy import (
    ALLOWED_REGISTRIES_ENV,
    check_user_image_reference,
    image_registry,
)
from sandfort.services.sandbox_jobs import install_job_egress
from sandfort.services.sandboxes import CreateSandboxCommand, SandboxService

ALLOWED = ("docker.io", "ghcr.io", "quay.io")
DIGEST = "sha256:" + "0123456789abcdef" * 4
PEPPER = "test-pepper-b279-uppercase-registry-0123456789"
CLOCK = FrozenClock(datetime(2026, 12, 11, tzinfo=UTC))

# (reference, the registry dockerd dials, lowercased as normalize_registry gives it)
UPPERCASE_HEADS = [
    ("Ip6-localhost/x:latest", "ip6-localhost"),
    ("Ip6-loopback/x", "ip6-loopback"),
    ("Ubuntu/x", "ubuntu"),
    ("Kubernetes/x", "kubernetes"),
    ("Metadata/computeMetadata", "metadata"),
    ("aB/x", "ab"),
    ("LOCALHOST/x", "localhost"),
    (f"Xy/z@{DIGEST}", "xy"),
    (f"Ip6-localhost/x:1@{DIGEST}", "ip6-localhost"),
]
UPPERCASE_REFERENCES = [reference for reference, _ in UPPERCASE_HEADS]

LOWERCASE_ON_HUB = [
    "ip6-localhost/x:latest",
    "ubuntu/x",
    "kubernetes/x",
    "metadata/computemetadata",
    "ab/x",
    f"xy/z@{DIGEST}",
    "python:3.12-slim",
    "library/python",
]
DOTTED_UPPERCASE = [
    ("DOCKER.IO/library/alpine", "docker.io"),
    ("GHCR.IO/o/i", "ghcr.io"),
    ("Quay.Io/o/i:1", "quay.io"),
    ("Index.Docker.Io/library/alpine", "docker.io"),
]


@pytest.fixture(autouse=True)
def _no_env_allowlist(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.delenv(ALLOWED_REGISTRIES_ENV, raising=False)
    install_job_egress(None)
    yield
    install_job_egress(None)


# -- the policy function ---------------------------------------------------------------------


@pytest.mark.parametrize(("reference", "registry"), UPPERCASE_HEADS)
def test_an_uppercase_first_component_is_the_registry(reference: str, registry: str) -> None:
    assert image_registry(reference) == registry


@pytest.mark.parametrize(("reference", "registry"), UPPERCASE_HEADS)
def test_an_uppercase_first_component_is_refused_and_named(reference: str, registry: str) -> None:
    with pytest.raises(Unprocessable) as raised:
        check_user_image_reference(reference, ALLOWED)
    assert raised.value.status == 422
    assert repr(registry) in raised.value.message


@pytest.mark.parametrize("reference", UPPERCASE_REFERENCES)
def test_the_environment_allowlist_refuses_the_uppercase_family(
    reference: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(ALLOWED_REGISTRIES_ENV, ",".join(ALLOWED))
    with pytest.raises(Unprocessable):
        check_user_image_reference(reference)


@pytest.mark.parametrize("reference", LOWERCASE_ON_HUB)
def test_lowercase_first_components_stay_on_docker_hub(reference: str) -> None:
    assert image_registry(reference) == "docker.io"
    check_user_image_reference(reference, ALLOWED)


@pytest.mark.parametrize(("reference", "registry"), DOTTED_UPPERCASE)
def test_an_uppercase_dotted_registry_stays_on_its_registry(reference: str, registry: str) -> None:
    assert image_registry(reference) == registry
    check_user_image_reference(reference, ALLOWED)


def test_a_single_component_with_uppercase_is_not_a_registry() -> None:
    assert image_registry("Ubuntu") == "docker.io"
    assert image_registry(f"Ubuntu@{DIGEST}") == "docker.io"


# The uppercase heads that name a loopback host: refused without an allowlist since B278 step 4.
LOOPBACK_HEADS = [(ref, reg) for ref, reg in UPPERCASE_HEADS if reg.startswith(("ip6-", "localh"))]


@pytest.mark.parametrize(
    "reference", [ref for ref, reg in UPPERCASE_HEADS if (ref, reg) not in LOOPBACK_HEADS]
)
def test_without_an_allowlist_any_shape_valid_reference_is_accepted(reference: str) -> None:
    check_user_image_reference(reference)
    check_user_image_reference(reference, [])


@pytest.mark.parametrize(("reference", "registry"), LOOPBACK_HEADS)
def test_without_an_allowlist_a_loopback_head_is_refused_and_accepted_when_listed(
    reference: str, registry: str
) -> None:
    for allowed in (None, []):
        with pytest.raises(Unprocessable) as raised:
            check_user_image_reference(reference, allowed)
        assert repr(registry) in raised.value.message
    check_user_image_reference(reference, [registry])


# -- the three service entry points ----------------------------------------------------------


class _Snapshots:
    async def get_by_name(self, org_id: str, name: str) -> None:
        return None


class _Uow:
    def __init__(self) -> None:
        self.sandboxes: Any = SimpleNamespace()
        self.snapshots: Any = _Snapshots()

    async def __aenter__(self) -> "_Uow":
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None


class _RefusingDriver:
    name = "stub"

    def __getattr__(self, attr: str) -> Any:
        pytest.fail(f"the driver must not be reached ({attr})")


class StoreReachedError(Exception):
    """Raised by the stub unit of work: the build got past the registry check."""


def _app(tmp_path: Path) -> FastAPI:
    settings = Settings(
        driver="fake",
        api_key_pepper=PEPPER,
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'sandfort.db'}",
        allowed_registries=ALLOWED,
    )
    app = FastAPI()
    install_services(app, settings)
    return app


def _build_service() -> ImageBuildService:
    def refuse_store() -> Any:
        raise StoreReachedError

    clock: Any = SimpleNamespace(now=lambda: None)
    driver: Any = SimpleNamespace(name="stub")
    return ImageBuildService(refuse_store, driver, clock, allowed_registries=ALLOWED)


@pytest.mark.parametrize(("reference", "registry"), UPPERCASE_HEADS)
async def test_sandbox_create_refuses_an_uppercase_registry(reference: str, registry: str) -> None:
    service = SandboxService(
        cast(Any, _Uow),
        cast(Any, _RefusingDriver()),
        Settings(allowed_registries=ALLOWED),
        CLOCK,
    )

    with pytest.raises(Unprocessable) as raised:
        await service.create("org_1", "usr_1", CreateSandboxCommand(snapshot=reference))

    assert repr(registry) in raised.value.message


@pytest.mark.parametrize(("reference", "registry"), UPPERCASE_HEADS)
async def test_snapshot_register_refuses_an_uppercase_registry(
    reference: str, registry: str, tmp_path: Path
) -> None:
    service = getattr(_app(tmp_path).state, SNAPSHOT_SERVICE_ATTR)

    with pytest.raises(Unprocessable) as raised:
        await service.register("org_1", None, reference)

    assert repr(registry) in raised.value.message


@pytest.mark.parametrize(("reference", "registry"), UPPERCASE_HEADS)
async def test_a_build_base_image_with_an_uppercase_registry_is_refused(
    reference: str, registry: str, tmp_path: Path
) -> None:
    for service in (getattr(_app(tmp_path).state, IMAGE_BUILD_SERVICE_ATTR), _build_service()):
        with pytest.raises(Unprocessable) as raised:
            await service.build("org_1", None, {"base_image": reference, "files": []})
        assert repr(registry) in raised.value.message


@pytest.mark.parametrize(
    "base", ["ubuntu/x", "metadata/computemetadata", "DOCKER.IO/library/alpine", "GHCR.IO/o/i"]
)
async def test_a_build_base_image_on_an_allowed_registry_passes_the_check(base: str) -> None:
    with pytest.raises(StoreReachedError):
        await _build_service().build("org_1", None, {"base_image": base, "files": []})

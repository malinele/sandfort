"""B115: one sandbox create may mount each volume only once (daemon-free).

The Docker driver builds the docker-py ``volumes`` dict keyed by the provider volume name
(``build_host_config`` in ``src/sandfort/drivers/docker/hardening.py``), so a create that
named the same volume at two paths kept only the last mount while the API answered 201 and
listed both; writes to the dropped path landed in the container rootfs. The create service
now refuses a repeated ``volume_id`` with 422 ``UNPROCESSABLE`` before anything is stored.

Fixtures and helpers are copied from ``tests/test_volumes.py`` (that file is not a module
other tests import from).
"""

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
from sandfort.auth.api_keys import generate_api_key
from sandfort.config import Settings
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.org import ApiKey, Org, Scope
from sandfort.drivers.fake import FakeDriver
from sandfort.errors import Unprocessable
from sandfort.ids import new_api_key_id, new_org_id
from sandfort.services.volumes import MountRequest, validate_mount_requests

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
PEPPER = "test-pepper"
VOLUMES = "/v1/volumes"
SANDBOXES = "/v1/sandboxes"
DUPLICATE_VOLUME_MESSAGE = "a volume can be mounted only once per sandbox"
DUPLICATE_PATH_MESSAGE = "duplicate volume mount paths"
FULL_ACCESS = frozenset(
    {
        Scope.SANDBOXES_READ,
        Scope.SANDBOXES_WRITE,
        Scope.TOOLBOX,
        Scope.VOLUMES_READ,
        Scope.VOLUMES_WRITE,
    }
)


# --- service rule (no database) ------------------------------------------------------


def _refusal(requests: list[MountRequest]) -> Unprocessable:
    with pytest.raises(Unprocessable) as caught:
        validate_mount_requests(requests)
    return caught.value


def test_the_same_volume_at_two_paths_is_refused_and_named() -> None:
    error = _refusal([MountRequest("vol_a", "/a"), MountRequest("vol_a", "/b")])

    assert error.message == DUPLICATE_VOLUME_MESSAGE
    assert error.details == {"volume_ids": ["vol_a"]}


def test_a_read_only_and_a_read_write_mount_of_one_volume_are_refused() -> None:
    error = _refusal([MountRequest("vol_a", "/a", read_only=True), MountRequest("vol_a", "/b")])

    assert error.message == DUPLICATE_VOLUME_MESSAGE


def test_every_repeated_volume_is_listed_once_and_sorted() -> None:
    requests = [
        MountRequest("vol_b", "/1"),
        MountRequest("vol_a", "/2"),
        MountRequest("vol_b", "/3"),
        MountRequest("vol_a", "/4"),
        MountRequest("vol_b", "/5"),
        MountRequest("vol_c", "/6"),
    ]

    assert _refusal(requests).details == {"volume_ids": ["vol_a", "vol_b"]}


def test_a_repeated_path_is_still_reported_as_a_path_first() -> None:
    error = _refusal([MountRequest("vol_a", "/a"), MountRequest("vol_a", "/a")])

    assert error.message == DUPLICATE_PATH_MESSAGE
    assert error.details == {"mount_paths": ["/a"]}


def test_distinct_volumes_at_distinct_paths_pass() -> None:
    validate_mount_requests([MountRequest("vol_a", "/a"), MountRequest("vol_b", "/b")])


# --- over HTTP, fake driver ----------------------------------------------------------


@pytest.fixture
async def app(tmp_path: Path) -> AsyncIterator[FastAPI]:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    url = f"sqlite+aiosqlite:///{tmp_path / 'b115.db'}"
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "head")
    application = create_app(Settings(driver="fake", database_url=url, api_key_pepper=PEPPER))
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
async def key(app: FastAPI) -> str:
    org = Org(id=new_org_id(), name="Acme", slug="acme", created_at=NOW)
    generated = generate_api_key(PEPPER)
    stored = ApiKey(
        id=new_api_key_id(),
        org_id=org.id,
        name="ci",
        prefix=generated.prefix,
        secret_hash=generated.secret_hash,
        scopes=FULL_ACCESS,
        created_at=NOW,
    )
    async with UnitOfWork(app.state.session_factory) as uow:
        await uow.orgs.add(org)
        await uow.api_keys.add(stored)
        await uow.commit()
    return generated.key


def auth(key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}"}


async def create_volume(client: httpx.AsyncClient, key: str, name: str) -> str:
    response = await client.post(VOLUMES, headers=auth(key), json={"name": name})
    assert response.status_code == 201, response.text
    volume_id: str = response.json()["data"]["id"]
    return volume_id


async def post_create(
    client: httpx.AsyncClient, key: str, mounts: list[dict[str, Any]]
) -> httpx.Response:
    return await client.post(SANDBOXES, headers=auth(key), json={"volumes": mounts})


@pytest.mark.parametrize("second_read_only", [False, True])
async def test_create_mounting_one_volume_twice_is_422_and_creates_nothing(
    app: FastAPI, client: httpx.AsyncClient, key: str, second_read_only: bool
) -> None:
    volume_id = await create_volume(client, key, "data")
    mounts = [
        {"volume_id": volume_id, "mount_path": "/a"},
        {"volume_id": volume_id, "mount_path": "/b", "read_only": second_read_only},
    ]

    response = await post_create(client, key, mounts)

    assert response.status_code == 422, response.text
    error = response.json()["error"]
    assert error["code"] == "UNPROCESSABLE"
    assert error["message"] == DUPLICATE_VOLUME_MESSAGE
    assert error["details"] == {"volume_ids": [volume_id]}
    listed = await client.get(SANDBOXES, headers=auth(key))
    assert listed.json()["data"] == []
    driver = app.state.driver
    assert isinstance(driver, FakeDriver)
    assert await driver.list_managed() == []


async def test_create_mounting_two_volumes_at_two_paths_still_works(
    client: httpx.AsyncClient, key: str
) -> None:
    first = await create_volume(client, key, "one")
    second = await create_volume(client, key, "two")
    mounts = [
        {"volume_id": first, "mount_path": "/a"},
        {"volume_id": second, "mount_path": "/b", "read_only": True},
    ]

    response = await post_create(client, key, mounts)

    assert response.status_code == 201, response.text
    reported = {
        (item["volume_id"], item["mount_path"], item["read_only"])
        for item in response.json()["data"]["volumes"]
    }
    assert reported == {(first, "/a", False), (second, "/b", True)}


# --- client docs ---------------------------------------------------------------------

GUIDE = ROOT / "docs" / "connect-guide.md"
PILOT_GUIDE = ROOT / "marketing" / "pilot" / "beta-connect-guide.md"
needs_private_guide = pytest.mark.skipif(
    not PILOT_GUIDE.is_file(),
    reason="private pilot guide not present in public tree",
)
GUIDES = [GUIDE, pytest.param(PILOT_GUIDE, marks=needs_private_guide, id="pilot")]
GUIDE_SENTENCES = (
    "A sandbox mounts each volume at most once and each path at most once.",
    "A create that names the same `volume_id` at two paths, in one mode or in two, answers 422 "
    "`UNPROCESSABLE` with the message `a volume can be mounted only once per sandbox` and the "
    "repeated ids in `details.volume_ids`.",
    "A repeated `mount_path` answers 422 with `details.mount_paths`, also when it repeats one "
    "volume, because the path check runs first.",
    "`mount_paths`, `volume_ids` or `supported`.",
)
# The path check runs before the volume check, so one volume named twice at one path in two
# modes answers with `details.mount_paths`. The guides once said it answered with volume_ids.
STALE_GUIDE_TEXT = "twice, at two paths or in two modes,"


def flat(text: str) -> str:
    """The text with every run of whitespace, line breaks included, as one space."""
    return " ".join(text.split())


@pytest.mark.parametrize("guide", GUIDES)
@pytest.mark.parametrize("sentence", GUIDE_SENTENCES)
def test_the_connect_guides_name_the_one_mount_per_volume_rule(guide: Path, sentence: str) -> None:
    assert sentence in flat(guide.read_text(encoding="utf-8"))


@pytest.mark.parametrize("guide", GUIDES)
def test_the_connect_guides_drop_the_two_modes_wording(guide: Path) -> None:
    assert STALE_GUIDE_TEXT not in flat(guide.read_text(encoding="utf-8"))

"""B13-1e.4: a resize carries the trust files and env; it installs nothing.

The resize commits the stopped container to ``sf-resize-<id>`` and creates the new one from that
image with the row's env (``MountingLifecycle.spec``). The committed layer keeps
``/etc/sandfort/*`` and the epoch does not change, so the files still match the token. The Docker
commit stores a trust key the container added with its platform path (``commit_env``), so the
resize image's own ``Env`` keeps a working trust store too.
"""

from types import SimpleNamespace
from typing import Any

from fastapi import FastAPI
from tests import test_egress_tls_api_r108 as r108
from tests.test_egress_tls_api_r108 import (
    ALLOWLIST,
    BASE,
    TLS,
    AppFactory,
    connect,
    post_create,
    send,
    stored,
)
from tests.test_egress_trust_install_b13 import fake, read, record, ref_of

from sandfort.db.unit_of_work import UnitOfWork
from sandfort.drivers.base import SandboxSpec
from sandfort.drivers.docker import images
from sandfort.drivers.errors import DriverNotFound
from sandfort.egress.trust_bundle import BUNDLE_PATH, CA_PATH, TRUST_DIR, trust_env
from sandfort.services.sandbox_mounting import MountingLifecycle

make_app = r108.make_app  # the shared app-factory fixture
GROWN_CPU = 2000
BASE_ID = "sha256:" + "b" * 64


async def started_sandbox(app: FastAPI, **payload: Any) -> tuple[str, str, str]:
    org_id, key = await connect(app)
    response = await post_create(app, key, **payload)
    assert response.status_code == 201, response.text
    assert response.json()["data"]["state"] == "started", response.text
    return org_id, key, str(response.json()["data"]["id"])


async def stop(app: FastAPI, key: str, sandbox_id: str) -> None:
    stopped = await send(app, key, "POST", f"{BASE}/{sandbox_id}/stop")
    assert stopped.json()["data"]["state"] == "stopped", stopped.text


async def stopped_sandbox(app: FastAPI, **payload: Any) -> tuple[str, str, str]:
    org_id, key, sandbox_id = await started_sandbox(app, **payload)
    stopped = await send(app, key, "POST", f"{BASE}/{sandbox_id}/stop")
    assert stopped.json()["data"]["state"] == "stopped", stopped.text
    return org_id, key, sandbox_id


async def with_trust_env(app: FastAPI, org_id: str, sandbox_id: str) -> None:
    """The row env with the six trust variables (round 115 L7 adds them at create)."""
    async with UnitOfWork(app.state.session_factory) as uow:
        row = await uow.sandboxes.get(org_id, sandbox_id)
        assert row is not None
        changed = row.model_copy(update={"env": {**row.env, **trust_env()}})
        await uow.sandboxes.update(org_id, changed, expected_version=row.version)
        await uow.commit()


async def resize_and_start(app: FastAPI, key: str, sandbox_id: str) -> None:
    path = f"{BASE}/{sandbox_id}"
    resized = await send(app, key, "POST", f"{path}/resize", json={"cpu_millicores": GROWN_CPU})
    assert resized.status_code == 200, resized.text
    started = await send(app, key, "POST", f"{path}/start")
    assert started.json()["data"]["state"] == "started", started.text


def record_specs(app: FastAPI) -> list[SandboxSpec]:
    driver = fake(app)
    specs: list[SandboxSpec] = []
    original = driver.create

    async def create(spec: SandboxSpec) -> Any:
        specs.append(spec)
        return await original(spec)

    driver.create = create  # type: ignore[method-assign]
    return specs


async def test_both_trust_files_are_byte_equal_across_a_resize(make_app: AppFactory) -> None:
    app = make_app()
    org_id, key, sandbox_id = await started_sandbox(
        app, egress_allowlist=ALLOWLIST, egress_tls=TLS
    )
    ref = await ref_of(fake(app), sandbox_id)
    before = [await read(fake(app), ref, path) for path in (BUNDLE_PATH, CA_PATH)]
    await stop(app, key, sandbox_id)
    epoch = (await stored(app, org_id, sandbox_id)).egress_credential_epoch
    calls, _ = record(fake(app))

    await resize_and_start(app, key, sandbox_id)

    [info] = [i for i in await fake(app).list_managed() if i.sandbox_id == sandbox_id]
    assert info.resources.cpu_millicores == GROWN_CPU  # a new container
    after = [await read(fake(app), info.ref, path) for path in (BUNDLE_PATH, CA_PATH)]
    assert after == before
    assert "put_archive" not in calls and "get_archive_with_stat" not in calls
    assert (await stored(app, org_id, sandbox_id)).egress_credential_epoch == epoch


async def test_the_new_spec_env_equals_the_row_env(make_app: AppFactory) -> None:
    app = make_app()
    org_id, key, sandbox_id = await stopped_sandbox(
        app, egress_allowlist=ALLOWLIST, egress_tls=TLS
    )
    await with_trust_env(app, org_id, sandbox_id)
    specs = record_specs(app)

    await resize_and_start(app, key, sandbox_id)

    row = await stored(app, org_id, sandbox_id)
    [spec] = specs
    assert spec.image.startswith("sf-resize-")
    assert dict(spec.env) == dict(row.env)
    assert {name: spec.env[name] for name in trust_env()} == trust_env()


class CommitApi:
    """The docker API calls ``images.commit_container`` makes, over one container."""

    def __init__(self, container_env: list[str]) -> None:
        self.container_env = container_env
        self.commits: list[dict[str, Any]] = []

    def inspect_container(self, ref: str) -> dict[str, Any]:
        return {"Image": BASE_ID, "Config": {"Env": self.container_env}}

    def inspect_image(self, ref: str) -> dict[str, Any]:
        if ref == BASE_ID:
            return {"Id": BASE_ID, "Config": {"Env": ["PATH=/usr/bin:/bin"]}}
        return {"Id": "sha256:" + "c" * 64, "RootFS": {"Layers": ["a"]}}

    def commit(self, container: str, **kwargs: Any) -> dict[str, Any]:
        self.commits.append(kwargs)
        return {"Id": "sha256:" + "c" * 64}


async def test_the_resize_image_env_carries_the_platform_paths(make_app: AppFactory) -> None:
    app = make_app()
    org_id, _, sandbox_id = await stopped_sandbox(app, egress_allowlist=ALLOWLIST, egress_tls=TLS)
    await with_trust_env(app, org_id, sandbox_id)
    row = await stored(app, org_id, sandbox_id)
    env = MountingLifecycle.spec(row).env
    api = CommitApi([f"{name}={value}" for name, value in env.items()])

    await images.commit_container(SimpleNamespace(api=api), "ctr", f"sf-resize-{sandbox_id}")

    [commit] = api.commits
    stored_env = dict(entry.split("=", 1) for entry in commit["conf"]["Env"])
    assert {name: stored_env[name] for name in trust_env()} == trust_env()
    assert stored_env["HTTPS_PROXY"] == ""  # the token is still blanked
    assert stored_env["PATH"] == "/usr/bin:/bin"


async def test_a_resize_without_egress_tls_creates_no_trust_dir(make_app: AppFactory) -> None:
    app = make_app()
    _, key, sandbox_id = await stopped_sandbox(app, egress_allowlist=ALLOWLIST)
    calls, _ = record(fake(app))

    await resize_and_start(app, key, sandbox_id)

    ref = await ref_of(fake(app), sandbox_id)
    for path in (TRUST_DIR, BUNDLE_PATH):
        try:
            await read(fake(app), ref, path)
        except DriverNotFound:
            continue
        raise AssertionError(f"{path} exists after the resize")
    assert "put_archive" not in calls

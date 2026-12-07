"""B13-1e.3: a reset installs the CA again, for the epoch the reset just minted.

``Lifecycle.refresh_egress`` raises ``egress_credential_epoch`` by 1 and re-mints the token. The
proxy derives its leaves from the epoch in the policy record, so the CA written into the new
container must be the one for the new epoch: ``SandboxReset`` carries the refreshed epoch into the
row it creates from and calls the install hook after the create, with the new ref recorded first.
A stopped sandbox's reset leaves the new container created (not started) with the files present.
An install failure after the create is recorded as ``reset_failed`` and the container removed.
Every archive stream the install opens is released before the next read, including a symlink or
directory stream it never reads (an unstarted async generator skips its ``finally`` on
``aclose``, where the Docker driver closes the response). Both paths rely on two fake driver
traits tested at the end: archive calls reach a created instance (exec does not), and a read-only
image layer serves one CA bundle for exact-path reads.
"""

from collections.abc import AsyncIterator, Mapping
from datetime import UTC, datetime
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi import FastAPI
from tests import test_egress_tls_api_r108 as r108
from tests.test_egress_tls_api_r108 import (
    ALLOWLIST,
    BASE,
    PROXY_SETTINGS,
    SECRET,
    TLS,
    AppFactory,
    audit_rows,
    connect,
    post_create,
    send,
    stored,
)
from tests.test_egress_trust_install_b13 import (
    CANNOT,
    FIRST,
    NO_BUNDLE,
    RHEL,
    SECOND,
    ImageFs,
    fake,
    install,
    names_under,
    one_chunk,
    read,
    ref_of,
    tar_of,
    token_of,
)

from sandfort.domain.resources import ResourceSpec
from sandfort.domain.sandbox import SandboxState
from sandfort.drivers.base import ExecRequest, InstanceState, SandboxSpec
from sandfort.drivers.errors import DriverConflict, DriverError, DriverNotFound
from sandfort.drivers.fake import FakeDriver
from sandfort.drivers.fake_image import FAKE_CA_BUNDLE_PATH, FAKE_SYSTEM_PEM
from sandfort.egress.tls_ca import ca_subject, derive_ca_key
from sandfort.egress.tokens_v2 import verify_egress_token_v2
from sandfort.egress.trust_bundle import BUNDLE_PATH, CA_PATH, MAX_BUNDLE_BYTES
from sandfort.services.egress_trust import MAX_ARCHIVE_BYTES
from sandfort.services.sandbox_mounting import MountingLifecycle
from sandfort.services.sandbox_reset import SandboxReset

make_app = r108.make_app  # the shared app-factory fixture
TLS_SECRET = PROXY_SETTINGS["egress_tls_secret"]


async def tls_sandbox(app: FastAPI) -> tuple[str, str, str]:
    org_id, key = await connect(app)
    response = await post_create(app, key, egress_allowlist=ALLOWLIST, egress_tls=TLS)
    assert response.status_code == 201, response.text
    data = response.json()["data"]
    assert data["state"] == "started", data
    return org_id, key, str(data["id"])


async def reset(app: FastAPI, key: str, sandbox_id: str) -> Any:
    return await send(app, key, "POST", f"{BASE}/{sandbox_id}/reset")


def public_der(key: Any) -> bytes:
    return bytes(
        key.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )


async def installed_ca(app: FastAPI, sandbox_id: str) -> x509.Certificate:
    ref = await ref_of(fake(app), sandbox_id)
    return x509.load_pem_x509_certificate(await read(fake(app), ref, CA_PATH))


async def check_epoch(app: FastAPI, org_id: str, sandbox_id: str, epoch: int) -> None:
    row = await stored(app, org_id, sandbox_id)
    claims = verify_egress_token_v2(SECRET, token_of(row), datetime.now(UTC))
    ca = await installed_ca(app, sandbox_id)
    assert (row.egress_credential_epoch, claims.epoch) == (epoch, epoch)
    expected = derive_ca_key(TLS_SECRET, sandbox_id, epoch).public_key()
    assert public_der(ca.public_key()) == public_der(expected)
    assert ca.subject == ca_subject(sandbox_id, epoch)
    assert ca.not_valid_after_utc >= claims.expires_at


async def test_a_reset_writes_the_ca_of_the_new_epoch(make_app: AppFactory) -> None:
    app = make_app()
    org_id, key, sandbox_id = await tls_sandbox(app)
    old_ref = await ref_of(fake(app), sandbox_id)

    response = await reset(app, key, sandbox_id)

    assert response.status_code == 200, response.text
    assert response.json()["data"]["state"] == "started"
    await check_epoch(app, org_id, sandbox_id, 1)
    ref = await ref_of(fake(app), sandbox_id)
    assert ref == old_ref  # the fake names containers by sandbox: a fresh one under the same ref
    bundle = await read(fake(app), ref, BUNDLE_PATH)
    assert bundle == FAKE_SYSTEM_PEM + b"\n" + await read(fake(app), ref, CA_PATH)


async def test_a_second_reset_gives_epoch_2(make_app: AppFactory) -> None:
    app = make_app()
    org_id, key, sandbox_id = await tls_sandbox(app)

    assert (await reset(app, key, sandbox_id)).status_code == 200
    second = await reset(app, key, sandbox_id)

    assert second.status_code == 200, second.text
    await check_epoch(app, org_id, sandbox_id, 2)


async def test_a_stopped_reset_leaves_a_created_container_with_the_files(
    make_app: AppFactory,
) -> None:
    app = make_app()
    org_id, key, sandbox_id = await tls_sandbox(app)
    stopped = await send(app, key, "POST", f"{BASE}/{sandbox_id}/stop")
    assert stopped.json()["data"]["state"] == "stopped", stopped.text

    response = await reset(app, key, sandbox_id)

    assert response.status_code == 200, response.text
    assert response.json()["data"]["state"] == "stopped"
    [info] = [i for i in await fake(app).list_managed() if i.sandbox_id == sandbox_id]
    assert info.state is InstanceState.CREATED
    await check_epoch(app, org_id, sandbox_id, 1)


async def test_an_install_failure_after_the_reset_create_is_recorded_and_cleaned_up(
    make_app: AppFactory,
) -> None:
    app = make_app()
    org_id, key, sandbox_id = await tls_sandbox(app)
    driver = fake(app)
    started: list[str] = []
    original_start = driver.start

    async def no_bundle(ref: str, path: str) -> Any:
        raise DriverNotFound(f"no such path: {path}", ref=ref)

    async def start(ref: str) -> None:
        started.append(ref)
        await original_start(ref)

    driver.get_archive_with_stat = no_bundle  # type: ignore[method-assign]
    driver.start = start  # type: ignore[method-assign]

    response = await reset(app, key, sandbox_id)

    assert response.status_code >= 400, response.text
    row = await stored(app, org_id, sandbox_id)
    assert (row.state, row.error_code, row.error_reason) == (
        SandboxState.ERROR,
        "reset_failed",
        NO_BUNDLE,
    )
    assert started == []
    assert [i for i in await driver.list_managed() if i.sandbox_id == sandbox_id] == []
    (failed,) = await audit_rows(app, org_id, "sandbox.reset_failed")
    assert failed.details["error"] == NO_BUNDLE
    deleted = await send(app, key, "DELETE", f"{BASE}/{sandbox_id}")
    assert deleted.status_code in (200, 202), deleted.text


async def test_the_reset_records_the_new_ref_before_the_install(
    make_app: AppFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A process that dies during the install leaves the row pointing at the new container."""
    app = make_app()
    org_id, key, sandbox_id = await tls_sandbox(app)
    events: list[tuple[str, ...]] = []
    record_ref, after_create = SandboxReset._record_ref, MountingLifecycle._after_create

    async def recording_ref(self: Any, org: str, sbx: str, ref: str, state: Any) -> None:
        await record_ref(self, org, sbx, ref, state)
        events.append(("record_ref", ref))

    async def installing(self: Any, sandbox: Any, ref: str) -> None:
        row = await stored(app, org_id, sandbox_id)
        events.append(("install", ref, str(row.driver_ref)))
        await after_create(self, sandbox, ref)

    monkeypatch.setattr(SandboxReset, "_record_ref", recording_ref)
    monkeypatch.setattr(MountingLifecycle, "_after_create", installing)

    assert (await reset(app, key, sandbox_id)).status_code == 200
    ref = await ref_of(fake(app), sandbox_id)
    assert events == [("record_ref", ref), ("install", ref, ref)]


# -- the archive streams the install opens -------------------------------------------------------


class ClosingFs(ImageFs):
    """``ImageFs`` whose streams release only in a ``finally``, as the Docker ``_chunks`` does."""

    def __init__(self, *args: Any) -> None:
        super().__init__(*args)
        self.events: list[tuple[str, str]] = []

    async def get_archive_with_stat(
        self, ref: str, path: str
    ) -> tuple[Mapping[str, Any], AsyncIterator[bytes]]:
        stat, stream = await super().get_archive_with_stat(ref, path)
        self.events.append(("open", path))
        return stat, self._closing(path, stream)

    async def _closing(self, path: str, stream: AsyncIterator[bytes]) -> AsyncIterator[bytes]:
        try:
            async for chunk in stream:
                yield chunk
        finally:
            self.events.append(("close", path))


@pytest.mark.parametrize(
    ("files", "links", "dirs", "events"),
    [
        pytest.param(
            {SECOND: FAKE_SYSTEM_PEM},
            {},
            (FIRST,),
            [("open", FIRST), ("close", FIRST), ("open", SECOND), ("close", SECOND)],
            id="dir",
        ),
        pytest.param(
            {RHEL: FAKE_SYSTEM_PEM},
            {FIRST: RHEL},
            (),
            [("open", FIRST), ("close", FIRST), ("open", RHEL), ("close", RHEL)],
            id="link",
        ),
    ],
)
async def test_every_stream_is_released_before_the_next_read(
    files: dict[str, bytes],
    links: dict[str, str],
    dirs: tuple[str, ...],
    events: list[tuple[str, str]],
) -> None:
    fs = ClosingFs(files, links, dirs)

    await install(fs)

    assert fs.events == events
    assert len(fs.puts) == 1


async def test_a_refused_link_releases_both_streams() -> None:
    fs = ClosingFs({SECOND: FAKE_SYSTEM_PEM}, {FIRST: FIRST})

    with pytest.raises(DriverError, match=f"^{CANNOT}$"):
        await install(fs)

    assert fs.events == [("open", FIRST), ("close", FIRST), ("open", FIRST), ("close", FIRST)]


async def test_a_refused_over_cap_read_pulls_no_chunk_after_the_refusal() -> None:
    content = FAKE_SYSTEM_PEM * (4 * MAX_BUNDLE_BYTES // len(FAKE_SYSTEM_PEM))
    fs = ClosingFs({FIRST: content}, {})
    fs.chunks = 64
    chunk = -(-len(tar_of("f", content)) // fs.chunks)

    with pytest.raises(DriverError, match=f"^{CANNOT}$"):
        await install(fs)

    assert fs.events == [("open", FIRST), ("close", FIRST)]
    assert MAX_ARCHIVE_BYTES < fs.pulled <= MAX_ARCHIVE_BYTES + chunk


@pytest.mark.parametrize("broken", ["empty", "read-error"])
async def test_an_unread_stream_that_fails_on_release_does_not_stop_the_install(
    broken: str,
) -> None:
    fs = ClosingFs({SECOND: FAKE_SYSTEM_PEM}, {}, (FIRST,))
    opened = fs.get_archive_with_stat

    async def dir_stream() -> AsyncIterator[bytes]:
        try:
            if broken == "read-error":
                raise DriverError("docker read failed", ref="ref")
            return
            yield b""
        finally:
            fs.events.append(("close", FIRST))

    async def get(ref: str, path: str) -> tuple[Mapping[str, Any], AsyncIterator[bytes]]:
        stat, stream = await opened(ref, path)
        if path != FIRST:
            return stat, stream
        await stream.aclose()  # type: ignore[attr-defined]
        return stat, dir_stream()

    fs.get_archive_with_stat = get  # type: ignore[method-assign]

    await install(fs)

    assert fs.events == [("open", FIRST), ("close", FIRST), ("open", SECOND), ("close", SECOND)]
    assert len(fs.puts) == 1


# -- the fake driver the create and reset paths rely on ----------------------------------------


async def test_the_fake_image_layer_serves_exact_path_reads_only() -> None:
    driver = FakeDriver()
    info = await driver.create(spec_of("python:3.12-slim"))

    assert await read(driver, info.ref, FAKE_CA_BUNDLE_PATH) == FAKE_SYSTEM_PEM
    for listing in ("/etc", "/etc/ssl/certs", "/"):
        with pytest.raises(DriverNotFound):
            await read(driver, info.ref, listing)
    await driver.put_archive(info.ref, "/etc", one_chunk(tar_of("sandfort/x.pem", b"x")))
    assert await names_under(driver, info.ref, "/etc") == ["etc/sandfort/x.pem"]
    assert await names_under(driver, info.ref, "/") == ["/etc/sandfort/x.pem"]  # fake naming


async def test_a_written_file_shadows_the_image_layer_and_the_opt_out_has_none() -> None:
    driver = FakeDriver()
    plain = await driver.create(spec_of("alpine:3.20"))
    bare = await driver.create(spec_of("debian-no-ca-bundle:12", name="bare"))
    await driver.put_archive(
        plain.ref, "/etc/ssl/certs", one_chunk(tar_of("ca-certificates.crt", b"mine"))
    )

    assert await read(driver, plain.ref, FAKE_CA_BUNDLE_PATH) == b"mine"
    with pytest.raises(DriverNotFound):
        await read(driver, bare.ref, FAKE_CA_BUNDLE_PATH)


async def test_archives_work_on_a_created_instance_and_exec_does_not() -> None:
    driver = FakeDriver()
    info = await driver.create(spec_of("alpine:3.20"))

    await driver.put_archive(info.ref, "/tmp", one_chunk(tar_of("a", b"1")))
    stat, stream = await driver.get_archive_with_stat(info.ref, "/tmp/a")
    assert [chunk async for chunk in stream] and stat["size"] == 1
    assert await read(driver, info.ref, "/tmp/a") == b"1"
    with pytest.raises(DriverConflict):
        await driver.exec(info.ref, ExecRequest(argv=["true"]))
    await driver.stop(info.ref)
    with pytest.raises(DriverConflict):
        await read(driver, info.ref, "/tmp/a")


def spec_of(image: str, name: str = "one") -> SandboxSpec:
    return SandboxSpec(
        sandbox_id=f"sbx_{name}",
        org_id="org_1",
        name=f"sf-{name}",
        image=image,
        resources=ResourceSpec(),
        env={},
    )

"""B13-1e.3: the per-sandbox TLS CA is installed between ``driver.create`` and ``driver.start``.

``services.egress_trust.install_trust`` reads the image's CA bundle (the first existing path of
``BUNDLE_SOURCE_PATHS``, one symlink hop at most, a bounded read), appends the CA derived for
(secret, sandbox id, epoch) and writes ``/etc/sandfort/ca-bundle.pem`` and ``egress-ca.pem`` with
one ``put_archive`` at ``/etc``. A missing bundle or a core without the TLS secret ends the create
as ``start_failed`` with a tenant-safe reason and the created container is removed. Hermetic:
FakeDriver (its image layer is tested in the reset file), temp SQLite, the round 108 app factory.
"""

import io
import json
import logging
import tarfile
from collections.abc import AsyncIterator, Mapping
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from urllib.parse import unquote, urlsplit

import pytest
from cryptography import x509
from fastapi import FastAPI
from tests import test_egress_tls_api_r108 as r108
from tests.test_egress_tls_api_r108 import (
    ALLOWLIST,
    PROXY_SETTINGS,
    SECRET,
    TLS,
    AppFactory,
    connect,
    post_create,
    stored,
)

from sandfort.clock import SystemClock
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.sandbox import Sandbox, SandboxState
from sandfort.drivers.errors import DriverError, DriverNotFound
from sandfort.drivers.fake import FakeDriver
from sandfort.drivers.fake_image import FAKE_SYSTEM_PEM
from sandfort.egress.tls_ca import ca_subject, derive_ca_key
from sandfort.egress.tokens_v2 import verify_egress_token_v2
from sandfort.egress.trust_bundle import BUNDLE_PATH, BUNDLE_SOURCE_PATHS, CA_PATH, MAX_BUNDLE_BYTES
from sandfort.ids import new_sandbox_id
from sandfort.services import egress_trust
from sandfort.services.egress_trust import EgressTrust, install_trust
from sandfort.services.sandbox_mounting import MountingLifecycle

make_app = r108.make_app  # the shared app-factory fixture
TLS_SECRET = PROXY_SETTINGS["egress_tls_secret"]
NO_BUNDLE = "the image has no CA bundle the sandbox can extend"
NO_SECRET = "this node has no egress TLS secret"
NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
GO_MODE_SYMLINK = 1 << 27
GO_MODE_DIR = 1 << 31
OTHER_PEM = FAKE_SYSTEM_PEM.replace(b"MIIBOjCB", b"MIIBOjCC")  # distinct bytes, same shape
RECORDED = ("create", "get_archive", "get_archive_with_stat", "put_archive", "start")


def fake(app: FastAPI) -> FakeDriver:
    driver = app.state.driver
    assert isinstance(driver, FakeDriver)
    return driver


def record(driver: FakeDriver) -> tuple[list[str], list[bytes]]:
    """Wrap the driver calls the install makes; returns (call names, put_archive payloads)."""
    calls: list[str] = []
    payloads: list[bytes] = []
    for name in RECORDED:
        original = getattr(driver, name)

        def wrapped(*args: Any, _name: str = name, _original: Any = original, **kw: Any) -> Any:
            calls.append(_name)
            return _original(*args, **kw)

        setattr(driver, name, wrapped)
    put = driver.put_archive

    async def put_archive(ref: str, dest: str, data: AsyncIterator[bytes]) -> None:
        body = b"".join([chunk async for chunk in data])
        payloads.append(body)
        await put(ref, dest, one_chunk(body))

    driver.put_archive = put_archive  # type: ignore[method-assign]
    return calls, payloads


async def one_chunk(data: bytes) -> AsyncIterator[bytes]:
    yield data


async def read(driver: Any, ref: str, path: str) -> bytes:
    chunks = [chunk async for chunk in driver.get_archive(ref, path)]
    with tarfile.open(fileobj=io.BytesIO(b"".join(chunks)), mode="r") as archive:
        [member] = archive.getmembers()
        handle = archive.extractfile(member)
        assert handle is not None
        return handle.read()


async def names_under(driver: FakeDriver, ref: str, path: str) -> list[str]:
    chunks = [chunk async for chunk in driver.get_archive(ref, path)]
    with tarfile.open(fileobj=io.BytesIO(b"".join(chunks)), mode="r") as archive:
        return sorted(member.name for member in archive.getmembers())


async def ref_of(driver: FakeDriver, sandbox_id: str) -> str:
    [info] = [i for i in await driver.list_managed() if i.sandbox_id == sandbox_id]
    return info.ref


async def create(app: FastAPI, key: str, **payload: Any) -> dict[str, Any]:
    response = await post_create(app, key, **payload)
    assert response.status_code == 201, response.text
    data: dict[str, Any] = response.json()["data"]
    return data


def token_of(row: Sandbox) -> str:
    return unquote(urlsplit(row.env["HTTPS_PROXY"]).password or "")


# -- the create path -------------------------------------------------------------------------


@pytest.mark.parametrize("tls", [TLS, []], ids=["rules", "empty-list"])
async def test_a_create_installs_the_derived_ca_between_create_and_start(
    make_app: AppFactory, tls: list[Any]
) -> None:
    app = make_app()
    calls, payloads = record(fake(app))
    org_id, key = await connect(app)

    data = await create(app, key, egress_allowlist=ALLOWLIST, egress_tls=tls)

    assert data["state"] == "started"
    assert calls == ["create", "get_archive_with_stat", "put_archive", "start"]
    [payload] = payloads
    assert b"PRIVATE KEY" not in payload
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r") as archive:
        names = [member.name for member in archive.getmembers()]
    assert names == ["sandfort", "sandfort/ca-bundle.pem", "sandfort/egress-ca.pem"]
    ref = await ref_of(fake(app), data["id"])
    bundle, ca_pem = await read(fake(app), ref, BUNDLE_PATH), await read(fake(app), ref, CA_PATH)
    assert bundle == FAKE_SYSTEM_PEM + b"\n" + ca_pem  # the system certificates first
    ca = x509.load_pem_x509_certificate(ca_pem)
    assert x509.load_pem_x509_certificates(bundle)[1:] == [ca]
    row = await stored(app, org_id, data["id"])
    claims = verify_egress_token_v2(SECRET, token_of(row), datetime.now(UTC))
    assert (row.egress_credential_epoch, claims.epoch) == (0, 0)
    expected = derive_ca_key(TLS_SECRET, data["id"], 0).public_key()
    assert ca.public_key().public_numbers() == expected.public_numbers()  # type: ignore[union-attr]
    assert ca.subject == ca_subject(data["id"], 0)
    assert timedelta(0) <= ca.not_valid_after_utc - claims.expires_at < timedelta(seconds=60)


@pytest.mark.parametrize("payload", [{"egress_allowlist": ALLOWLIST}, {}])
async def test_a_create_without_egress_tls_makes_no_archive_call(
    make_app: AppFactory, payload: dict[str, Any]
) -> None:
    app = make_app()
    calls, _ = record(fake(app))
    _, key = await connect(app)

    data = await create(app, key, **payload)

    assert data["state"] == "started"
    assert calls == ["create", "start"]
    with pytest.raises(DriverNotFound):
        await read(fake(app), await ref_of(fake(app), data["id"]), BUNDLE_PATH)


async def test_a_core_without_a_trust_config_fails_an_egress_tls_create_cleanly(
    make_app: AppFactory,
) -> None:
    app = make_app()
    org_id, key = await connect(app)
    seeded = await stored(app, org_id, (await create(app, key, **tls_create()))["id"])
    pending = seeded.model_copy(
        update={
            "id": new_sandbox_id(),
            "name": "pending-tls",
            "state": SandboxState.PENDING,
            "driver_ref": None,
        }
    )
    async with UnitOfWork(app.state.session_factory) as uow:
        await uow.sandboxes.add(pending)
        await uow.commit()
    driver = FakeDriver()
    calls, _ = record(driver)
    core = MountingLifecycle(lambda: UnitOfWork(app.state.session_factory), driver, SystemClock())

    result = await core.drive_create(org_id, pending.id)

    assert (result.state, result.error_code, result.error_reason) == (
        SandboxState.ERROR,
        "start_failed",
        NO_SECRET,
    )
    assert calls == ["create"]
    assert await driver.list_managed() == []


def tls_create() -> dict[str, Any]:
    return {"egress_allowlist": ALLOWLIST, "egress_tls": TLS}


async def test_an_image_without_a_bundle_fails_the_create_and_no_secret_leaks(
    make_app: AppFactory, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    app = make_app()
    org_id, key = await connect(app)
    good = await create(app, key, **tls_create())
    calls, _ = record(fake(app))
    bad = await create(app, key, name="bad", snapshot="x-no-ca-bundle:1", **tls_create())

    failed = await stored(app, org_id, bad["id"])
    assert (failed.state, failed.error_code, failed.error_reason) == (
        SandboxState.ERROR,
        "start_failed",
        NO_BUNDLE,
    )
    assert calls == ["create", *["get_archive_with_stat"] * 3]  # no put, no start
    assert [i for i in await fake(app).list_managed() if i.sandbox_id == bad["id"]] == []

    async with UnitOfWork(app.state.session_factory) as uow:
        rows = list(await uow.audit.list(org_id, limit=200))
    texts = [json.dumps([r.action, r.details], default=str) for r in rows]
    stored_rows = [await stored(app, org_id, s["id"]) for s in (good, bad)]

    assert any(r.action == "sandbox.failed" for r in rows)
    assert TLS_SECRET not in caplog.text
    assert all(TLS_SECRET not in text for text in texts)
    assert all(TLS_SECRET not in (s.error_reason or "") for s in stored_rows)
    assert all(TLS_SECRET not in json.dumps(s.env) for s in stored_rows)
    assert TLS_SECRET not in repr(EgressTrust(TLS_SECRET, 3600))


# -- install_trust against a scripted image filesystem -------------------------------------------

ROW: Any = SimpleNamespace(id="sbx_01TRUSTROW", egress_tls=())
CANNOT = "the image CA bundle cannot be extended"
FIRST, SECOND, THIRD = BUNDLE_SOURCE_PATHS
RHEL = "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"
JUST_OVER = FAKE_SYSTEM_PEM + b"#" * (MAX_BUNDLE_BYTES + 1 - len(FAKE_SYSTEM_PEM))


class ImageFs:
    """``get_archive_with_stat`` and ``put_archive`` over scripted files, links and directories."""

    def __init__(
        self, files: Mapping[str, bytes], links: Mapping[str, str], dirs: tuple[str, ...] = ()
    ) -> None:
        self.files, self.links, self.dirs = dict(files), dict(links), dirs
        self.reads: list[str] = []
        self.puts: list[tuple[str, bytes]] = []
        self.pulled = 0
        self.chunks = 1

    async def get_archive_with_stat(
        self, ref: str, path: str
    ) -> tuple[Mapping[str, Any], AsyncIterator[bytes]]:
        self.reads.append(path)
        if path in self.links:
            stat: dict[str, Any] = {"mode": GO_MODE_SYMLINK | 0o777, "linkTarget": self.links[path]}
        elif path in self.dirs:
            stat = {"mode": GO_MODE_DIR | 0o755}
        elif path in self.files:
            stat = {"mode": 0o644}
        else:
            raise DriverNotFound(f"no such path: {path}", ref=ref)
        return stat, self._stream(tar_of("f", self.files.get(path, b"")))

    async def _stream(self, payload: bytes) -> AsyncIterator[bytes]:
        size = -(-len(payload) // self.chunks)
        for start in range(0, len(payload), size):
            self.pulled += len(payload[start : start + size])
            yield payload[start : start + size]

    async def put_archive(self, ref: str, dest_path: str, data: AsyncIterator[bytes]) -> None:
        self.puts.append((dest_path, b"".join([chunk async for chunk in data])))


def tar_of(name: str, content: bytes) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        member = tarfile.TarInfo(name)
        member.size = len(content)
        archive.addfile(member, io.BytesIO(content))
    return buffer.getvalue()


async def install(fs: ImageFs, row: Any = ROW, secret: str = TLS_SECRET) -> None:
    driver: Any = fs
    await install_trust(driver, "ref", row, secret=secret, epoch=0, lifetime_s=3600, now=NOW)


@pytest.mark.parametrize(
    ("files", "links", "dirs", "reads", "head"),
    [
        pytest.param({FIRST: FAKE_SYSTEM_PEM, SECOND: OTHER_PEM}, {}, (), [FIRST], FAKE_SYSTEM_PEM),
        pytest.param({SECOND: OTHER_PEM}, {}, (), [FIRST, SECOND], OTHER_PEM, id="second"),
        pytest.param({THIRD: OTHER_PEM}, {}, (), [FIRST, SECOND, THIRD], OTHER_PEM, id="third"),
        pytest.param({SECOND: OTHER_PEM}, {}, (FIRST,), [FIRST, SECOND], OTHER_PEM, id="dir"),
        pytest.param({RHEL: OTHER_PEM}, {FIRST: RHEL}, (), [FIRST, RHEL], OTHER_PEM, id="link"),
        pytest.param(
            {"/etc/pki/tls/certs/real.crt": OTHER_PEM},
            {FIRST: "../../pki/tls/certs/real.crt"},
            (),
            [FIRST, "/etc/pki/tls/certs/real.crt"],
            OTHER_PEM,
            id="relative-link",
        ),
    ],
)
async def test_the_bundle_comes_from_the_first_existing_source(
    files: dict[str, bytes],
    links: dict[str, str],
    dirs: tuple[str, ...],
    reads: list[str],
    head: bytes,
) -> None:
    fs = ImageFs(files, links, dirs)

    await install(fs)

    assert fs.reads == reads
    [(dest, payload)] = fs.puts
    assert dest == "/etc"
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r") as archive:
        handle = archive.extractfile("sandfort/ca-bundle.pem")
        assert handle is not None
        assert handle.read().startswith(head + b"\n")


@pytest.mark.parametrize(
    ("files", "links", "reads", "message"),
    [
        pytest.param({SECOND: OTHER_PEM}, {FIRST: FIRST}, [FIRST, FIRST], CANNOT, id="loop"),
        pytest.param(
            {"/etc/b.pem": OTHER_PEM, SECOND: OTHER_PEM},
            {FIRST: "/etc/a.pem", "/etc/a.pem": "/etc/b.pem"},
            [FIRST, "/etc/a.pem"],
            CANNOT,
            id="second-hop",
        ),
        pytest.param({SECOND: OTHER_PEM}, {FIRST: ""}, [FIRST], CANNOT, id="no-target"),
        pytest.param({FIRST: JUST_OVER}, {}, [FIRST], CANNOT, id="over-cap"),
        pytest.param({FIRST: b""}, {}, [FIRST], CANNOT, id="empty"),
        pytest.param({FIRST: b"not a pem"}, {}, [FIRST], CANNOT, id="not-pem"),
        pytest.param({FIRST: b"-----BEGIN PRIVATE KEY-----\nx\n"}, {}, [FIRST], CANNOT, id="key"),
        pytest.param({}, {}, list(BUNDLE_SOURCE_PATHS), NO_BUNDLE, id="no-bundle"),
    ],
)
async def test_a_refused_bundle_writes_nothing(
    files: dict[str, bytes], links: dict[str, str], reads: list[str], message: str
) -> None:
    fs = ImageFs(files, links)

    with pytest.raises(DriverError) as raised:
        await install(fs)

    assert type(raised.value) is DriverError
    assert raised.value.message == message
    assert (fs.reads, fs.puts) == (reads, [])


async def test_an_over_cap_bundle_is_refused_without_reading_it_all() -> None:
    fs = ImageFs({FIRST: FAKE_SYSTEM_PEM * (4 * MAX_BUNDLE_BYTES // len(FAKE_SYSTEM_PEM))}, {})
    fs.chunks = 64

    with pytest.raises(DriverError, match=f"^{CANNOT}$"):
        await install(fs)

    assert fs.puts == []
    assert fs.pulled < 2 * MAX_BUNDLE_BYTES


async def test_no_egress_tls_is_a_no_op_and_an_empty_secret_reads_nothing() -> None:
    fs = ImageFs({FIRST: FAKE_SYSTEM_PEM}, {})

    await install(fs, SimpleNamespace(id=ROW.id, egress_tls=None), secret="")
    with pytest.raises(DriverError, match=f"^{NO_SECRET}$"):
        await install(fs, secret="")

    assert (fs.reads, fs.puts) == ([], [])


def test_the_trust_config_comes_from_the_settings() -> None:
    from sandfort.config import Settings

    settings = Settings(egress_tls_secret=TLS_SECRET, egress_token_ttl_s=1234)

    assert egress_trust.egress_trust(settings) == EgressTrust(TLS_SECRET, 1234)
    assert egress_trust.egress_trust(Settings()) is None

"""B13-1e.5 on a real daemon: the CA install through the Docker driver (skipped without one).

``services.egress_trust.install_trust`` runs between ``create`` and ``start`` against the real
``DockerDriver``. Per isolation tier whose runtime the daemon has (``container``/runc,
``gvisor``/runsc, ``microvm``/kata) and per image that is already present locally (an image is
never pulled here):

1. the bundle and the CA files are readable by uid 1000, mode 0644, and the bundle is the image's
   own bundle with the sandbox CA appended (``alpine:3.20`` and ``python:3.12-slim``);
2. an image without a CA bundle is refused with the fixed message, and ``install_or_discard``
   removes the created container;
3. a symlinked first source path is resolved to the content it points at;
4. a TLS server inside the same sandbox on 127.0.0.1 with a leaf from ``tls_ca.issue_leaf`` is
   trusted through the six variables by python urllib, and a server whose leaf comes from a foreign
   CA is not. In ``python:3.12`` (which has curl) curl must trust the own server and refuse the
   foreign one, and refuse the own one without the variables. In ``python:3.12-slim`` curl is not
   there and the case asserts nothing about it. No host networking. The test-only leaf keys are
   put into the container by archive, and die with it.

Without a daemon, without a runtime or without the image the cases skip and never error.
"""

import contextlib
import io
import json
import tarfile
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from sandfort.config import Settings
from sandfort.domain.egress_tls import EgressTlsRule
from sandfort.domain.resources import ResourceSpec
from sandfort.domain.sandbox import NetworkPolicy, Sandbox
from sandfort.drivers.base import ExecRequest, SandboxSpec
from sandfort.drivers.docker.client import make_client
from sandfort.drivers.docker.driver import DockerDriver
from sandfort.drivers.errors import DriverError, DriverNotFound
from sandfort.egress.tls_ca import ca_subject, derive_ca_key, issue_leaf
from sandfort.egress.trust_bundle import BUNDLE_PATH, CA_PATH, trust_env
from sandfort.services.egress_trust import (
    NO_BUNDLE,
    EgressTrust,
    install_or_discard,
    install_trust,
)

pytestmark = pytest.mark.docker

docker = pytest.importorskip("docker")

ALPINE = "alpine:3.20"
PYTHON = "python:3.12-slim"
PYTHON_CURL = "python:3.12"  # the full bookworm image ships curl, the slim one does not
DEBIAN = "debian:bookworm-slim"  # no CA bundle installed
TIER_MAP = (("container", "runc"), ("gvisor", "runsc"), ("microvm", "kata"))
SECRET = "t" * 48
FOREIGN_SECRET = "f" * 48
MAX_TTL_S = 86400
UID = "1000"
HOST_NAME = "localhost"
WORK_DIR = "/tmp/b13"
EPOCH = 0

SERVER_PROBE = """
import json, os, shutil, socket, ssl, subprocess, sys, threading, urllib.request

DIR = sys.argv[1]
REPLY = b"HTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\nConnection: close\\r\\n\\r\\nok"
for name in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE") * (sys.argv[2] == "off"):
    os.environ.pop(name, None)


def serve(stem):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(f"{DIR}/{stem}.crt", f"{DIR}/{stem}.key")
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)

    def loop():
        while True:
            try:
                raw, _ = listener.accept()
            except OSError:
                return
            try:
                wrapped = context.wrap_socket(raw, server_side=True)
                wrapped.recv(4096)
                wrapped.sendall(REPLY)
                wrapped.close()
            except Exception:
                raw.close()

    threading.Thread(target=loop, daemon=True).start()
    return listener.getsockname()[1]


def fetch(port):
    try:
        with urllib.request.urlopen(f"https://localhost:{port}/", timeout=10) as reply:
            return reply.read().decode()
    except Exception as exc:
        return "error:" + type(exc).__name__


def curl(port):
    if shutil.which("curl") is None:
        return "absent"
    done = subprocess.run(
        ["curl", "-sS", "--max-time", "10", f"https://localhost:{port}/"],
        capture_output=True, text=True,
    )
    return done.stdout if done.returncode == 0 else "error:" + str(done.returncode)


own, foreign = serve("own"), serve("foreign")
print(json.dumps({
    "own": fetch(own), "foreign": fetch(foreign),
    "curl_own": curl(own), "curl_foreign": curl(foreign),
}))
"""


@pytest.fixture(scope="module")
def client() -> Iterator[Any]:
    try:
        docker_client = make_client()
        docker_client.ping()
    except Exception as exc:
        pytest.skip(f"no reachable Docker daemon: {exc}")
    try:
        yield docker_client
    finally:
        docker_client.close()


def require_runtime(client: Any, runtime: str) -> None:
    if runtime not in client.info().get("Runtimes", {}):
        pytest.skip(f"the daemon has no {runtime} runtime")


def require_image(client: Any, image: str) -> None:
    try:
        client.images.get(image)
    except docker.errors.ImageNotFound:
        pytest.skip(f"{image} is not available locally (never pulled here)")


def spec_for(image: str, tier: str, env: dict[str, str] | None = None) -> SandboxSpec:
    token = uuid.uuid4().hex[:8]
    return SandboxSpec(
        sandbox_id=f"sbx_b13{token}",
        org_id="org_b13",
        name=f"b13-trust-{tier}-{token}",
        image=image,
        resources=ResourceSpec(),
        network=NetworkPolicy(block_all=True),
        isolation=tier,
        env=env or {},
    )


def sandbox_for(spec: SandboxSpec, image: str) -> Sandbox:
    now = datetime.now(UTC)
    return Sandbox(
        id=spec.sandbox_id,
        org_id=spec.org_id,
        name=spec.name,
        image_ref=image,
        driver="docker",
        created_at=now,
        updated_at=now,
        egress_tls=(EgressTlsRule(host=HOST_NAME),),
    )


@contextlib.asynccontextmanager
async def created(
    client: Any, image: str, tier: str, runtime: str, env: dict[str, str] | None = None
) -> AsyncIterator[tuple[DockerDriver, str, Sandbox]]:
    require_runtime(client, runtime)
    require_image(client, image)
    driver = DockerDriver(Settings(isolation_runtimes=TIER_MAP), client=client)
    spec = spec_for(image, tier, env)
    info = await driver.create(spec)
    try:
        yield driver, info.ref, sandbox_for(spec, image)
    finally:
        with contextlib.suppress(docker.errors.NotFound):
            client.api.remove_container(info.ref, v=True, force=True)


async def run(driver: DockerDriver, ref: str, *argv: str, user: str | None = UID) -> str:
    result = await driver.exec(ref, ExecRequest(argv=list(argv), user=user, timeout_s=60))
    assert result.exit_code == 0, (argv, result.stderr)
    return result.stdout.decode()


def assert_is_the_derived_ca(sandbox: Sandbox, pem: str) -> None:
    """The file holds one certificate of this sandbox's CA (ECDSA signatures are random)."""
    certificate = x509.load_pem_x509_certificate(pem.encode())
    derived = derive_ca_key(SECRET, sandbox.id, EPOCH).public_key()
    raw = serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    assert certificate.subject == ca_subject(sandbox.id, EPOCH)
    assert certificate.public_key().public_bytes(*raw) == derived.public_bytes(*raw)  # type: ignore[call-arg,union-attr]


async def install(driver: DockerDriver, ref: str, sandbox: Sandbox) -> None:
    await install_trust(
        driver,
        ref,
        sandbox,
        secret=SECRET,
        epoch=EPOCH,
        lifetime_s=MAX_TTL_S,
        now=datetime.now(UTC),
    )


def one_file_tar(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        directory = tarfile.TarInfo(WORK_DIR.removeprefix("/tmp/"))
        directory.type = tarfile.DIRTYPE
        directory.mode = 0o755
        tar.addfile(directory)
        for name, data in files.items():
            member = tarfile.TarInfo(f"{WORK_DIR.removeprefix('/tmp/')}/{name}")
            member.size = len(data)
            member.mode = 0o644
            tar.addfile(member, io.BytesIO(data))
    return buffer.getvalue()


async def chunks(data: bytes) -> AsyncIterator[bytes]:
    yield data


@pytest.mark.parametrize("image", [ALPINE, PYTHON])
@pytest.mark.parametrize(("tier", "runtime"), [(t, r) for t, r in TIER_MAP], ids=lambda v: v)
async def test_the_install_makes_both_files_readable_by_uid_1000(
    client: Any, image: str, tier: str, runtime: str
) -> None:
    async with created(client, image, tier, runtime, trust_env()) as (driver, ref, sandbox):
        await install(driver, ref, sandbox)
        await driver.start(ref)

        bundle = await run(driver, ref, "cat", BUNDLE_PATH)
        ca = await run(driver, ref, "cat", CA_PATH)
        modes = await run(driver, ref, "stat", "-c", "%a", BUNDLE_PATH, CA_PATH)

    assert_is_the_derived_ca(sandbox, ca)
    assert bundle.endswith(ca)
    assert bundle.count("-----BEGIN CERTIFICATE-----") > ca.count("-----BEGIN CERTIFICATE-----")
    assert modes.split() == ["644", "644"]


async def test_an_image_without_a_bundle_is_refused_and_discarded(client: Any) -> None:
    require_runtime(client, "runc")
    require_image(client, DEBIAN)
    driver = DockerDriver(Settings(isolation_runtimes=TIER_MAP), client=client)
    spec = spec_for(DEBIAN, "container")
    info = await driver.create(spec)
    sandbox = sandbox_for(spec, DEBIAN)
    try:
        with pytest.raises(DriverError) as raised:
            await install_or_discard(
                driver, info.ref, sandbox, EgressTrust(SECRET, MAX_TTL_S), datetime.now(UTC)
            )
        with pytest.raises(DriverNotFound):
            await driver.inspect(info.ref)
    finally:
        with contextlib.suppress(docker.errors.NotFound):
            client.api.remove_container(info.ref, v=True, force=True)

    assert raised.value.message == NO_BUNDLE
    assert SECRET not in repr(raised.value)


async def test_a_symlinked_first_path_is_resolved_to_its_content(client: Any) -> None:
    async with created(client, ALPINE, "container", "runc") as (driver, ref, sandbox):
        await driver.start(ref)
        await run(
            driver,
            ref,
            "sh",
            "-c",
            "cp /etc/ssl/certs/ca-certificates.crt /etc/ssl/real-bundle.crt"
            " && rm /etc/ssl/certs/ca-certificates.crt"
            " && ln -s ../real-bundle.crt /etc/ssl/certs/ca-certificates.crt",
            user="0",
        )
        link = await run(driver, ref, "readlink", "/etc/ssl/certs/ca-certificates.crt")
        await install(driver, ref, sandbox)
        bundle = await run(driver, ref, "cat", BUNDLE_PATH)
        original = await run(driver, ref, "cat", "/etc/ssl/real-bundle.crt")
        ca = await run(driver, ref, "cat", CA_PATH)

    assert link.strip() == "../real-bundle.crt"
    assert bundle == original + "\n" + ca
    assert_is_the_derived_ca(sandbox, ca)


@pytest.mark.parametrize("with_curl", [False, True], ids=["python-slim", "python-with-curl"])
@pytest.mark.parametrize(("tier", "runtime"), [(t, r) for t, r in TIER_MAP], ids=lambda v: v)
async def test_the_ca_is_trusted_through_the_variables_and_a_foreign_ca_is_not(
    client: Any, tier: str, runtime: str, with_curl: bool
) -> None:
    image = PYTHON_CURL if with_curl else PYTHON
    async with created(client, image, tier, runtime, trust_env()) as (driver, ref, sandbox):
        now = datetime.now(UTC)
        files = {"probe.py": SERVER_PROBE.encode()}
        for stem, secret in (("own", SECRET), ("foreign", FOREIGN_SECRET)):
            leaf = issue_leaf(secret, sandbox.id, EPOCH, HOST_NAME, now=now)
            files[f"{stem}.crt"] = leaf.certificate_pem()
            files[f"{stem}.key"] = leaf.private_key_pem()  # test-only key, dies with the container
        await install(driver, ref, sandbox)
        await driver.put_archive(ref, "/tmp", chunks(one_file_tar(files)))
        await driver.start(ref)

        probe = ("python", f"{WORK_DIR}/probe.py", WORK_DIR)
        trusted = json.loads(await run(driver, ref, *probe, "on"))
        control = json.loads(await run(driver, ref, *probe, "off"))

    assert trusted["own"] == "ok"
    assert trusted["foreign"].startswith("error:")
    assert control["own"].startswith("error:")  # without the variables the CA is not trusted
    if with_curl:  # an absent curl would pass a weaker check, so here it must be there and work
        assert trusted["curl_own"] == "ok"
        assert trusted["curl_foreign"].startswith("error:")
        assert control["curl_own"].startswith("error:")

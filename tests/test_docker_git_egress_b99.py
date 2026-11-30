"""B99 on a real git: a credentialed clone goes through a CONNECT proxy (round 112).

Runs the git in ``alpine/git:latest`` (git 2.54) as the service runs a credentialed clone:
``env -u ...`` prefix, the hardening overrides and the exec env, plus the proxy variables
of an allowlisted sandbox. The proxy is a local stub that answers like the egress proxy
(``sandfort.egress.relay``): 407 without the sandbox credential, 403 for a host outside the
list, ``200 Connection Established`` and a byte relay for the allowed host. The allowed
host is served over TLS by the host git ``http-backend`` behind the stub.

1. an allowlisted host is cloned through the proxy and the proxy sees the credential;
2. a host outside the list is refused by the proxy with 403 and the token never leaks;
3. the old empty ``http.proxy`` pin ignores the proxy variables: nothing reaches the proxy.

Skipped without a daemon, without the image locally (it is never pulled), without
``cryptography``, or when the host git has no ``git-http-backend``.
"""

import base64
import datetime
import shlex
import shutil
import socket
import socketserver
import ssl
import subprocess
import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from sandfort.api.schemas.toolbox_git import GitCredential
from sandfort.toolbox.git import clone_argv
from sandfort.toolbox.git_credentials import render_askpass
from sandfort.toolbox.git_hardening import (
    EDITOR_ENV,
    ISOLATED_CONFIG_ENV,
    credential_overrides,
    isolated,
)
from test_docker_git import (
    GIT_TOKEN,
    GIT_USER,
    REPO_NAME,
    host_git,
    make_handler,
    seed_bare_repository,
)

pytestmark = pytest.mark.docker

IMAGE = "alpine/git:latest"
ALLOWED_HOST = "git.allowed.test"
ALLOWED_TARGET = f"{ALLOWED_HOST}:443"
DENIED_TARGET = "git.denied.test:443"
URL_ALLOWED = f"https://{ALLOWED_HOST}/{REPO_NAME}"
URL_DENIED = "https://git.denied.test/repo.git"
SANDBOX_ID = "sbx_b99test"
PROXY_TOKEN = "sfe2_b99-proxy-token"
HOST_GATEWAY = "host.docker.internal"
RUN_TIMEOUT_S = 90
HEADER_CAP = 16 * 1024
RELAY_CHUNK = 65536
REALM = 'Proxy-Authenticate: Basic realm="sandfort-egress"'


@dataclass(frozen=True)
class Tls:
    directory: Path


@dataclass
class StubProxy:
    port: int
    records: list[tuple[str, bool]]


def image_available() -> None:
    if shutil.which("docker") is None:
        pytest.skip("no docker CLI")
    probe = subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True, check=False)
    if probe.returncode != 0:
        pytest.skip(f"{IMAGE} is not available locally")


@pytest.fixture(scope="module")
def tls(tmp_path_factory: pytest.TempPathFactory) -> Tls:
    pytest.importorskip("cryptography")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = datetime.datetime.now(datetime.UTC)
    window = (now - datetime.timedelta(days=1), now + datetime.timedelta(days=1))

    def name(common: str) -> x509.Name:
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common)])

    def build(
        subject: str, issuer: x509.Name, public: object, signer: ec.EllipticCurvePrivateKey
    ) -> x509.CertificateBuilder:
        return (
            x509.CertificateBuilder()
            .subject_name(name(subject))
            .issuer_name(issuer)
            .public_key(public)  # type: ignore[arg-type]
            .serial_number(x509.random_serial_number())
            .not_valid_before(window[0])
            .not_valid_after(window[1])
        )

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_cert = (
        build("b99 test ca", name("b99 test ca"), ca_key.public_key(), ca_key)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_cert = (
        build(ALLOWED_HOST, ca_cert.subject, leaf_key.public_key(), ca_key)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(ALLOWED_HOST)]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    directory = tmp_path_factory.mktemp("b99-tls")
    pem = serialization.Encoding.PEM
    (directory / "ca.pem").write_bytes(ca_cert.public_bytes(pem))
    (directory / "leaf.pem").write_bytes(leaf_cert.public_bytes(pem))
    private = serialization.PrivateFormat.PKCS8
    no_password = serialization.NoEncryption()
    (directory / "leaf.key").write_bytes(leaf_key.private_bytes(pem, private, no_password))
    return Tls(directory)


@pytest.fixture(scope="module")
def tls_git(tls: Tls, tmp_path_factory: pytest.TempPathFactory) -> Iterator[int]:
    if shutil.which("git") is None:
        pytest.skip("the host has no git")
    root = tmp_path_factory.mktemp("b99-git")
    home = root / "home"
    home.mkdir()
    try:
        backend = Path(host_git(home, "--exec-path")) / "git-http-backend"
        bare = seed_bare_repository(root, home)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        pytest.skip(f"host git cannot prepare the test repository: {exc}")
    if not backend.exists():
        pytest.skip(f"the host git has no http-backend at {backend}")
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(bare.parent, backend, home))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tls.directory / "leaf.pem", tls.directory / "leaf.key")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield int(server.server_address[1])
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def read_head(conn: socket.socket) -> bytes:
    data = b""
    while b"\r\n\r\n" not in data and len(data) < HEADER_CAP:
        chunk = conn.recv(4096)
        if not chunk:
            break
        data += chunk
    return data


def reply_error(conn: socket.socket, status: str, *extra: str) -> None:
    lines = [f"HTTP/1.1 {status}", "Content-Length: 0", "Connection: close", *extra, "", ""]
    conn.sendall("\r\n".join(lines).encode())


def pipe(source: socket.socket, sink: socket.socket) -> None:
    try:
        while data := source.recv(RELAY_CHUNK):
            sink.sendall(data)
    except OSError:
        pass
    finally:
        for sock in (source, sink):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def make_proxy_handler(
    upstream_port: int, records: list[tuple[str, bool]], lock: threading.Lock
) -> type[socketserver.BaseRequestHandler]:
    expected = "Basic " + base64.b64encode(f"{SANDBOX_ID}:{PROXY_TOKEN}".encode()).decode()

    class ProxyHandler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            conn: socket.socket = self.request
            head = read_head(conn).decode("latin-1")
            lines = head.split("\r\n")
            parts = lines[0].split()
            headers = {
                name.strip().lower(): value.strip()
                for name, _, value in (line.partition(":") for line in lines[1:])
            }
            if len(parts) < 2 or parts[0] != "CONNECT":
                reply_error(conn, "405 Method Not Allowed")
                return
            authorized = headers.get("proxy-authorization") == expected
            with lock:
                records.append((parts[1], authorized))
            if not authorized:
                reply_error(conn, "407 Proxy Authentication Required", REALM)
                return
            if parts[1] != ALLOWED_TARGET:
                reply_error(conn, "403 Forbidden", REALM)
                return
            upstream = socket.create_connection(("127.0.0.1", upstream_port))
            conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            forward = threading.Thread(target=pipe, args=(conn, upstream), daemon=True)
            forward.start()
            pipe(upstream, conn)
            forward.join(timeout=5)

    return ProxyHandler


@pytest.fixture
def stub_proxy(tls_git: int) -> Iterator[StubProxy]:
    records: list[tuple[str, bool]] = []
    handler = make_proxy_handler(tls_git, records, threading.Lock())
    server = socketserver.ThreadingTCPServer(("0.0.0.0", 0), handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield StubProxy(port=int(server.server_address[1]), records=records)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def run_clone(
    url: str, overrides: list[str], proxy_port: int, tls: Tls, tmp: Path
) -> subprocess.CompletedProcess[bytes]:
    helper = tmp / "askpass"
    helper.write_bytes(render_askpass(GitCredential(username=GIT_USER, token=GIT_TOKEN), url))
    helper.chmod(0o755)
    proxy_url = f"http://{SANDBOX_ID}:{PROXY_TOKEN}@{HOST_GATEWAY}:{proxy_port}"
    argv = isolated(clone_argv(url, "/w/repo", branch=None, depth=None, overrides=overrides))
    env = {
        "GIT_TERMINAL_PROMPT": "0",
        **ISOLATED_CONFIG_ENV,
        **EDITOR_ENV,
        "GIT_ASKPASS": "/askpass/askpass",
        # The prefix does not clear this name: test-only trust for the stub CA.
        "GIT_SSL_CAINFO": "/ca/ca.pem",
        **dict.fromkeys(("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"), proxy_url),
        **dict.fromkeys(("no_proxy", "NO_PROXY"), "localhost,127.0.0.1"),
    }
    docker = ["docker", "run", "--rm", "--add-host", f"{HOST_GATEWAY}:host-gateway"]
    docker += ["-v", f"{tls.directory}:/ca:ro", "-v", f"{tmp}:/askpass:ro"]
    for name, value in env.items():
        docker += ["-e", f"{name}={value}"]
    script = f"{shlex.join(argv)} && cat /w/repo/README.md"
    docker += ["--entrypoint", "sh", IMAGE, "-c", script]
    return subprocess.run(docker, capture_output=True, check=False, timeout=RUN_TIMEOUT_S)


Runner = Callable[[str, list[str]], subprocess.CompletedProcess[bytes]]


@pytest.fixture
def runner(stub_proxy: StubProxy, tls: Tls, tmp_path: Path) -> Runner:
    image_available()

    def run(url: str, overrides: list[str]) -> subprocess.CompletedProcess[bytes]:
        return run_clone(url, overrides, stub_proxy.port, tls, tmp_path)

    return run


def test_allowlisted_host_is_cloned_through_the_proxy(
    runner: Runner, stub_proxy: StubProxy
) -> None:
    overrides = credential_overrides(URL_ALLOWED, GIT_USER, via_egress_proxy=True)

    done = runner(URL_ALLOWED, overrides)

    assert done.returncode == 0, done.stderr.decode(errors="replace")
    assert b"seed" in done.stdout
    assert (ALLOWED_TARGET, True) in stub_proxy.records
    assert {target for target, _ in stub_proxy.records} == {ALLOWED_TARGET}


def test_host_outside_the_allowlist_is_refused_by_the_proxy(
    runner: Runner, stub_proxy: StubProxy
) -> None:
    overrides = credential_overrides(URL_DENIED, GIT_USER, via_egress_proxy=True)

    done = runner(URL_DENIED, overrides)

    assert done.returncode != 0
    assert b"403" in done.stderr
    assert (DENIED_TARGET, True) in stub_proxy.records
    assert GIT_TOKEN.encode() not in done.stdout + done.stderr


def test_the_empty_proxy_pin_bypasses_the_proxy(runner: Runner, stub_proxy: StubProxy) -> None:
    overrides = credential_overrides(URL_ALLOWED, GIT_USER)

    done = runner(URL_ALLOWED, overrides)

    assert done.returncode != 0
    assert stub_proxy.records == []

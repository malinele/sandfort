"""B13 phase 1f (round 115 lane L5): the server and upstream TLS contexts of the egress bridge.

docs/credential-injection-design.md section 4.1 and the round 114 decision Q5: the leaf key goes
to a file only inside one function, in a private 0700 directory (``/dev/shm`` when present, else
the temp directory), as 0600 files removed in ``finally``. No fallback to a shared path. The
server context speaks TLS 1.2 or later, offers ALPN ``http/1.1`` only and refuses a handshake
whose SNI is absent or names another host. Real handshakes over loopback sockets.
"""

import asyncio
import os
import ssl
import stat
import tempfile
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from sandfort.egress import tls_ca, tls_context
from sandfort.egress.tls_ca import LeafCache, ca_certificate_pem

TLS_SECRET = "tls-secret-b13-context-0123456789-abcdef"
SANDBOX = "sbx_ctx"
A, B = "a.example.com", "b.example.com"
NOW = datetime.now(UTC)
IO_TIMEOUT_S = 5.0
REISSUE_AT = timedelta(seconds=tls_ca.LEAF_LIFETIME_S - tls_ca.LEAF_REISSUE_MARGIN_S + 1)


# ---- a throwaway PKI for test servers (shared with tests/test_egress_tls_bridge_b13.py) -------


class TestPki:
    """A test CA and the server certificates it signs, written to ``directory``."""

    __test__ = False

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.name = x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, "sandfort test upstream CA")]
        )
        self.cert = self._sign(self.name, self.key.public_key(), ca=True, names=())
        self.ca_pem = self.cert.public_bytes(serialization.Encoding.PEM).decode()

    def _sign(
        self, subject: x509.Name, public: Any, *, ca: bool, names: tuple[str, ...]
    ) -> x509.Certificate:
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self.name)
            .public_key(public)
            .serial_number(x509.random_serial_number())
            .not_valid_before(NOW - timedelta(hours=1))
            .not_valid_after(NOW + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        )
        if names:
            san = x509.SubjectAlternativeName([x509.DNSName(name) for name in names])
            builder = builder.add_extension(san, critical=False)
        return builder.sign(self.key, hashes.SHA256())

    def server_context(
        self, host: str, *, self_signed: bool = False, alpn: tuple[str, ...] = ()
    ) -> ssl.SSLContext:
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
        if self_signed:
            other = TestPki(self.directory)
            cert = other._sign(subject, key.public_key(), ca=False, names=(host,))
        else:
            cert = self._sign(subject, key.public_key(), ca=False, names=(host,))
        cert_path, key_path = self.directory / f"{host}.crt", self.directory / f"{host}.key"
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert_path, key_path)
        if alpn:
            context.set_alpn_protocols(list(alpn))
        return context


def sandbox_client_context(epoch: int, *, verify: bool = True) -> ssl.SSLContext:
    """A client that trusts the derived CA of ``SANDBOX`` at ``epoch`` (or verifies nothing)."""
    if not verify:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    pem = ca_certificate_pem(TLS_SECRET, SANDBOX, epoch, issued_at=NOW, lifetime_s=3600)
    return ssl.create_default_context(cadata=pem.decode())


@asynccontextmanager
async def tls_server(context: ssl.SSLContext) -> AsyncIterator[int]:
    async def answer(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b"ok")
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(answer, "127.0.0.1", 0, ssl=context)
    try:
        yield int(server.sockets[0].getsockname()[1])
    finally:
        server.close()
        await server.wait_closed()


async def handshake(
    server: ssl.SSLContext, client: ssl.SSLContext, server_hostname: str
) -> ssl.SSLObject:
    """Run one handshake; return the client's SSL object (raises when the handshake fails)."""
    async with tls_server(server) as port:
        connect = asyncio.open_connection(
            "127.0.0.1", port, ssl=client, server_hostname=server_hostname
        )
        reader, writer = await asyncio.wait_for(connect, IO_TIMEOUT_S)
        try:
            assert await asyncio.wait_for(reader.read(), IO_TIMEOUT_S) == b"ok"
            ssl_object = writer.get_extra_info("ssl_object")
            assert isinstance(ssl_object, ssl.SSLObject)
            return ssl_object
        finally:
            writer.close()


def _leaf(host: str = A, epoch: int = 1, now: datetime = NOW) -> tls_ca.Leaf:
    return LeafCache(TLS_SECRET).get(SANDBOX, epoch, host, now=now)


# ---- the leaf context ------------------------------------------------------------------------


async def test_a_leaf_context_completes_a_handshake_with_a_client_trusting_the_derived_ca(
    tmp_path: Path,
) -> None:
    server = tls_context.server_context(_leaf(epoch=3), A, root=str(tmp_path))
    client = sandbox_client_context(3)
    client.set_alpn_protocols(["h2", "http/1.1"])

    ssl_object = await handshake(server, client, A)

    peer = x509.load_der_x509_certificate(ssl_object.getpeercert(binary_form=True) or b"")
    san = peer.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == [A]
    assert ssl_object.selected_alpn_protocol() == "http/1.1"  # h2 is never offered


async def test_a_client_trusting_another_epochs_ca_refuses_the_leaf(tmp_path: Path) -> None:
    server = tls_context.server_context(_leaf(epoch=3), A, root=str(tmp_path))

    with pytest.raises(ssl.SSLCertVerificationError):
        await handshake(server, sandbox_client_context(2), A)


def test_the_server_context_settings(tmp_path: Path) -> None:
    context = tls_context.server_context(_leaf(), A, root=str(tmp_path))

    assert context.minimum_version == ssl.TLSVersion.TLSv1_2
    assert context.sni_callback is not None


@pytest.mark.filterwarnings("ignore:ssl.TLSVersion.TLSv1:DeprecationWarning")
async def test_tls_1_1_is_refused(tmp_path: Path) -> None:
    def old_client() -> ssl.SSLContext:
        client = sandbox_client_context(1, verify=False)
        client.minimum_version = ssl.TLSVersion.TLSv1
        client.maximum_version = ssl.TLSVersion.TLSv1_1
        client.set_ciphers("DEFAULT:@SECLEVEL=0")
        return client

    control = tls_context.server_context(_leaf(), A, root=str(tmp_path))
    control.minimum_version = ssl.TLSVersion.TLSv1_1
    control.set_ciphers("DEFAULT:@SECLEVEL=0")
    assert (await handshake(control, old_client(), A)).version() == "TLSv1.1"  # the client works

    with pytest.raises((ssl.SSLError, ConnectionError)):
        await handshake(tls_context.server_context(_leaf(), A, root=str(tmp_path)), old_client(), A)


@pytest.mark.parametrize("sni", ["b.example.com", "", "a.example.com.evil.test"])
async def test_an_absent_or_different_sni_fails_the_handshake(tmp_path: Path, sni: str) -> None:
    server = tls_context.server_context(_leaf(), A, root=str(tmp_path))

    with pytest.raises((ssl.SSLError, ConnectionError)):
        await handshake(server, sandbox_client_context(1, verify=False), sni)


@pytest.mark.parametrize("sni", [A, "A.Example.COM"])
async def test_the_connect_host_as_sni_passes_in_any_case(tmp_path: Path, sni: str) -> None:
    server = tls_context.server_context(_leaf(), A, root=str(tmp_path))

    await handshake(server, sandbox_client_context(1, verify=False), sni)


def test_require_sni_answers_the_unrecognized_name_alert() -> None:
    check = tls_context.require_sni(A)
    alert = ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME

    assert check(None, None, None) == alert  # type: ignore[arg-type]
    assert check(None, B, None) == alert  # type: ignore[arg-type]
    assert check(None, A.upper(), None) is None  # type: ignore[arg-type]


# ---- the leaf files ----------------------------------------------------------------------------


def test_key_and_cert_files_are_private_and_never_survive_the_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    observed: list[tuple[int, int, int, bytes]] = []
    original = ssl.SSLContext.load_cert_chain

    def spy(self: ssl.SSLContext, certfile: Any, keyfile: Any = None, password: Any = None) -> None:
        directory = os.path.dirname(certfile)
        modes = (os.stat(directory).st_mode, os.stat(certfile).st_mode, os.stat(keyfile).st_mode)
        observed.append((*(stat.S_IMODE(mode) for mode in modes), Path(keyfile).read_bytes()))
        assert os.path.dirname(keyfile) == directory and Path(directory).parent == tmp_path
        original(self, certfile, keyfile, password)

    monkeypatch.setattr(ssl.SSLContext, "load_cert_chain", spy)
    leaf = _leaf()

    tls_context.server_context(leaf, A, root=str(tmp_path))

    assert [entry[:3] for entry in observed] == [(0o700, 0o600, 0o600)]
    assert observed[0][3] == leaf.private_key_pem()
    assert list(tmp_path.iterdir()) == []  # files and directory are gone


def test_the_files_are_removed_when_loading_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(self: ssl.SSLContext, *args: Any, **kwargs: Any) -> None:
        raise ssl.SSLError("bad key")

    monkeypatch.setattr(ssl.SSLContext, "load_cert_chain", fail)

    with pytest.raises(ssl.SSLError):
        tls_context.server_context(_leaf(), A, root=str(tmp_path))
    assert list(tmp_path.iterdir()) == []


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory permissions")
def test_an_unwritable_root_fails_closed(tmp_path: Path) -> None:
    locked = tmp_path / "locked"
    locked.mkdir(mode=0o500)
    try:
        with pytest.raises(tls_context.LeafStoreError):
            tls_context.server_context(_leaf(), A, root=str(locked))
        with pytest.raises(tls_context.LeafStoreError):
            tls_context.server_context(_leaf(), A, root=str(tmp_path / "missing"))
    finally:
        locked.chmod(0o700)


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory permissions")
def test_a_present_but_unwritable_shm_never_falls_back_to_the_temp_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    shm = tmp_path / "shm"
    shm.mkdir(mode=0o500)
    made: list[str] = []
    original = tempfile.mkdtemp

    def tracked(*args: Any, **kwargs: Any) -> str:
        made.append(str(kwargs.get("dir")))
        return original(*args, **kwargs)

    monkeypatch.setattr(tls_context, "SHM_DIR", str(shm))
    monkeypatch.setattr(tempfile, "mkdtemp", tracked)
    try:
        with pytest.raises(tls_context.LeafStoreError):
            tls_context.server_context(_leaf(), A)
    finally:
        shm.chmod(0o700)
    assert made == [str(shm)]


def test_the_store_root_is_shm_when_present_else_the_temp_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tls_context, "SHM_DIR", str(tmp_path))
    assert tls_context.store_root() == str(tmp_path)
    monkeypatch.setattr(tls_context, "SHM_DIR", str(tmp_path / "absent"))
    assert tls_context.store_root() == tempfile.gettempdir()


# ---- the context cache -------------------------------------------------------------------------


def _cache(tmp_path: Path, size: int = 8) -> tls_context.ContextCache:
    return tls_context.ContextCache(LeafCache(TLS_SECRET), max_entries=size, root=str(tmp_path))


def test_a_cache_hit_returns_the_same_context(tmp_path: Path) -> None:
    cache = _cache(tmp_path)

    first = cache.get(SANDBOX, 1, A, now=NOW)

    assert cache.get(SANDBOX, 1, "A.example.com", now=NOW + timedelta(hours=1)) is first
    assert cache.get(SANDBOX, 2, A, now=NOW) is not first  # a new epoch is a new leaf
    assert cache.get(SANDBOX, 1, B, now=NOW) is not first


def test_a_reissued_leaf_rebuilds_the_context(tmp_path: Path) -> None:
    cache = _cache(tmp_path)
    first = cache.get(SANDBOX, 1, A, now=NOW)

    assert cache.get(SANDBOX, 1, A, now=NOW + REISSUE_AT) is not first


def test_the_cache_is_bounded_and_least_recently_used(tmp_path: Path) -> None:
    cache = _cache(tmp_path, size=2)
    first_a = cache.get(SANDBOX, 1, A, now=NOW)
    first_b = cache.get(SANDBOX, 1, B, now=NOW)
    cache.get(SANDBOX, 1, A, now=NOW)  # A is now the most recent

    cache.get(SANDBOX, 1, "c.example.com", now=NOW)

    assert len(cache) == 2 and cache.max_entries == 2
    assert cache.get(SANDBOX, 1, A, now=NOW) is first_a
    assert cache.get(SANDBOX, 1, B, now=NOW) is not first_b


def test_a_bad_cache_size_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        _cache(tmp_path, size=0)


# ---- the upstream context ----------------------------------------------------------------------


def test_the_default_upstream_context_verifies_with_the_proxy_host_roots() -> None:
    context = tls_context.default_upstream_context()

    assert context.check_hostname is True
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.minimum_version == ssl.TLSVersion.TLSv1_2


async def test_the_upstream_context_offers_http_1_1_only(tmp_path: Path) -> None:
    pki = TestPki(tmp_path)
    server = pki.server_context(A, alpn=("h2", "http/1.1"))

    ssl_object = await handshake(server, tls_context.upstream_context(pki.ca_pem), A)

    assert ssl_object.selected_alpn_protocol() == "http/1.1"


@pytest.mark.parametrize(
    "make",
    [
        pytest.param(lambda pki: pki.server_context(A, self_signed=True), id="self signed"),
        pytest.param(lambda pki: pki.server_context(B), id="another name"),
    ],
)
async def test_the_upstream_context_refuses_a_bad_certificate(
    tmp_path: Path, make: Callable[[TestPki], ssl.SSLContext]
) -> None:
    pki = TestPki(tmp_path)

    with pytest.raises(ssl.SSLCertVerificationError):
        await handshake(make(pki), tls_context.upstream_context(pki.ca_pem), A)


# ---- module shape ------------------------------------------------------------------------------


def test_tls_ca_stays_pure_and_the_writer_lives_in_tls_context() -> None:
    ca_source = Path(str(tls_ca.__file__)).read_text(encoding="utf-8")
    context_source = Path(str(tls_context.__file__)).read_text(encoding="utf-8")

    assert len(ca_source.splitlines()) < 300
    for name in ("import os", "tempfile", "open("):
        assert name not in ca_source
    assert "from sandfort.egress.tls_ca import _" not in context_source
    assert "tls_ca._" not in context_source
    assert len(context_source.splitlines()) < 400

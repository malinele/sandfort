"""B13 phase 1c: the per-sandbox TLS CA (docs/credential-injection-design.md section 4.2).

The api builds the CA certificate for the sandbox trust store. The proxy issues leaves from
(secret, sandbox_id, epoch, host) alone and never reads that certificate, so the CA key,
subject, serial and key identifier must be derived, not stored. ECDSA signatures are randomized,
so two CA certificates for one triple are not byte equal, and nothing here asks for that.
Decisions: round 114, B13 Q3 to Q6 and 1c (the answers are in section 11 of the design).
"""

import builtins
import os
import ssl
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import ExtendedKeyUsageOID
from cryptography.x509.verification import PolicyBuilder, Store

from sandfort.domain import sandbox as domain_sandbox
from sandfort.egress import tls_ca

SECRET = "tls-secret-for-tests-0123456789-abcdefghij"
SBX = "sbx_01JTESTSANDBOX0000000000"
HOST = "a.example.com"
NOW = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)
LIFETIME_S = 7 * 24 * 3600
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def _ca(issued_at: datetime = NOW, epoch: int = 1) -> x509.Certificate:
    pem = tls_ca.ca_certificate_pem(SECRET, SBX, epoch, issued_at=issued_at, lifetime_s=LIFETIME_S)
    return x509.load_pem_x509_certificate(pem)


def _ski(cert: x509.Certificate) -> bytes:
    return cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest


def _verify_chain(ca: x509.Certificate, leaf: x509.Certificate, host: str, at: datetime) -> None:
    verifier = PolicyBuilder().store(Store([ca])).time(at).build_server_verifier(x509.DNSName(host))
    verifier.verify(leaf, [])


# --- key derivation -----------------------------------------------------------------------------


def test_derive_ca_key_is_the_documented_hkdf_reduced_into_the_p256_range() -> None:
    okm = HKDF(
        algorithm=hashes.SHA256(),
        length=tls_ca.KEY_MATERIAL_BYTES,
        salt=None,
        info=f"sandfort/egress/tls-ca/v1|{SBX}|7".encode(),
    ).derive(SECRET.encode())
    expected = int.from_bytes(okm, "big") % (P256_ORDER - 1) + 1
    key = tls_ca.derive_ca_key(SECRET, SBX, 7)
    assert isinstance(key.curve, ec.SECP256R1)
    assert key.private_numbers().private_value == expected
    assert 1 <= expected <= P256_ORDER - 1


def test_derive_ca_key_is_stable_for_one_triple_and_differs_when_any_part_changes() -> None:
    def value(secret: str, sandbox_id: str, epoch: int) -> int:
        return tls_ca.derive_ca_key(secret, sandbox_id, epoch).private_numbers().private_value

    base = value(SECRET, SBX, 1)
    assert value(SECRET, SBX, 1) == base
    assert value(SECRET + "x", SBX, 1) != base
    assert value(SECRET, SBX + "X", 1) != base
    assert value(SECRET, SBX, 2) != base


# --- CA certificate -----------------------------------------------------------------------------


def test_ca_names_serial_and_ski_are_deterministic_and_the_key_is_the_derived_one() -> None:
    first, second = _ca(NOW), _ca(NOW + timedelta(hours=5))
    assert first.subject == second.subject == first.issuer
    assert first.subject == tls_ca.ca_subject(SBX, 1)
    assert first.serial_number == second.serial_number
    assert 0 < first.serial_number < 2**159
    assert _ski(first) == _ski(second)
    derived = tls_ca.derive_ca_key(SECRET, SBX, 1).public_key()
    assert first.public_key() == derived
    assert _ski(first) == x509.SubjectKeyIdentifier.from_public_key(derived).digest
    other_epoch = _ca(NOW, epoch=2)
    assert other_epoch.subject != first.subject
    assert other_epoch.serial_number != first.serial_number
    assert _ski(other_epoch) != _ski(first)


def test_ca_serial_is_the_documented_hkdf_cut_to_127_bits() -> None:
    for epoch in range(32):
        okm = HKDF(
            algorithm=hashes.SHA256(),
            length=tls_ca.SERIAL_BYTES,
            salt=None,
            info=f"sandfort/egress/tls-ca/v1/serial|{SBX}|{epoch}".encode(),
        ).derive(SECRET.encode())
        expected = (int.from_bytes(okm, "big") >> 1) or 1
        serial = tls_ca.ca_serial(SECRET, SBX, epoch)
        assert serial == expected
        assert 0 < serial < 2**127


def test_a_zero_serial_derivation_falls_back_to_serial_1(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tls_ca, "_hkdf", lambda *args: b"\x00" * tls_ca.SERIAL_BYTES)
    assert tls_ca.ca_serial(SECRET, SBX, 1) == 1


def test_ca_constraints_validity_and_no_name_constraints() -> None:
    ca = _ca()
    basic = ca.extensions.get_extension_for_class(x509.BasicConstraints)
    assert basic.critical and basic.value.ca and basic.value.path_length == 0
    usage = ca.extensions.get_extension_for_class(x509.KeyUsage)
    assert usage.critical
    assert usage.value.key_cert_sign
    for other in ("digital_signature", "content_commitment", "key_encipherment"):
        assert not getattr(usage.value, other)
    for other in ("data_encipherment", "key_agreement", "crl_sign"):
        assert not getattr(usage.value, other)
    aki = ca.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
    assert aki.key_identifier == _ski(ca)
    with pytest.raises(x509.ExtensionNotFound):
        ca.extensions.get_extension_for_class(x509.NameConstraints)
    assert ca.not_valid_before_utc == NOW - timedelta(seconds=300)
    assert ca.not_valid_after_utc == NOW + timedelta(seconds=LIFETIME_S)
    ca.verify_directly_issued_by(ca)


def test_ca_certificate_pem_is_a_certificate_only() -> None:
    pem = tls_ca.ca_certificate_pem(SECRET, SBX, 1, issued_at=NOW, lifetime_s=LIFETIME_S)
    assert pem.startswith(b"-----BEGIN CERTIFICATE-----")
    assert pem.count(b"-----BEGIN ") == 1
    assert b"PRIVATE KEY" not in pem


# --- leaves -------------------------------------------------------------------------------------


def test_a_leaf_from_the_proxy_side_chains_to_the_api_side_ca() -> None:
    leaf = tls_ca.issue_leaf(SECRET, SBX, 1, HOST, now=NOW + timedelta(hours=2)).certificate
    for ca in (_ca(NOW), _ca(NOW + timedelta(minutes=1))):
        assert leaf.issuer == ca.subject
        aki = leaf.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
        assert aki.key_identifier == _ski(ca)
        leaf.verify_directly_issued_by(ca)
        _verify_chain(ca, leaf, HOST, NOW + timedelta(hours=3))


def test_a_leaf_of_another_epoch_or_secret_does_not_chain() -> None:
    ca = _ca(NOW, epoch=1)
    for leaf in (
        tls_ca.issue_leaf(SECRET, SBX, 2, HOST, now=NOW).certificate,
        tls_ca.issue_leaf(SECRET + "x", SBX, 1, HOST, now=NOW).certificate,
    ):
        with pytest.raises((ValueError, TypeError, x509.verification.VerificationError)):
            _verify_chain(ca, leaf, HOST, NOW + timedelta(minutes=1))


def test_leaf_extensions_key_validity_and_serial() -> None:
    first = tls_ca.issue_leaf(SECRET, SBX, 1, HOST, now=NOW)
    second = tls_ca.issue_leaf(SECRET, SBX, 1, HOST, now=NOW)
    cert = first.certificate
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert list(san) == [x509.DNSName(HOST)]
    eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert list(eku) == [ExtendedKeyUsageOID.SERVER_AUTH]
    usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    assert usage.digital_signature and not usage.key_cert_sign and not usage.key_encipherment
    basic = cert.extensions.get_extension_for_class(x509.BasicConstraints)
    assert basic.critical and basic.value.ca is False
    assert cert.extensions.get_extension_for_class(x509.KeyUsage).critical
    assert cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).critical
    key = cert.public_key()
    assert isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1)
    assert first.private_key.public_key() == key
    assert second.certificate.public_key() != key
    assert cert.serial_number != second.certificate.serial_number
    assert 0 < cert.serial_number < 2**159
    assert cert.not_valid_before_utc == NOW - timedelta(seconds=300)
    assert cert.not_valid_after_utc == NOW + timedelta(hours=24)
    assert first.not_after == cert.not_valid_after_utc


def test_leaf_private_key_pem_is_pkcs8_and_matches_the_certificate() -> None:
    leaf = tls_ca.issue_leaf(SECRET, SBX, 1, HOST, now=NOW)
    assert leaf.certificate_pem().startswith(b"-----BEGIN CERTIFICATE-----")
    pem = leaf.private_key_pem()
    assert pem.startswith(b"-----BEGIN PRIVATE KEY-----")
    assert b"PRIVATE KEY" not in leaf.certificate_pem()


def test_a_host_is_lowercased_and_253_characters_are_accepted() -> None:
    leaf = tls_ca.issue_leaf(SECRET, SBX, 1, "A.Example.COM", now=NOW).certificate
    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert list(san) == [x509.DNSName("a.example.com")]
    longest = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 61])
    assert len(longest) == 253
    tls_ca.issue_leaf(SECRET, SBX, 1, longest, now=NOW)


@pytest.mark.parametrize(
    "host",
    [
        "10.0.0.1",
        "1.2.3",
        "a.1",
        "127.1",
        "0x7f000001",
        "0x7f.0x1",
        "a.0x7f",
        "a.0X7F",
        "::1",
        "[::1]",
        "2001:db8::1",
        ".example.com",
        "*.example.com",
        "a.*.example.com",
        "",
        "a" * 254,
        ".".join(["a" * 63] * 4),
        "a" * 64 + ".example.com",
        "example.com.",
        "a..example.com",
        "-a.example.com",
        "a b.example.com",
        "exämple.com",
        "K.example.com",
        "a.example.com:443",
        "a.example.com\n",
    ],
)
def test_issue_leaf_refuses_names_that_are_not_a_plain_dns_name(host: str) -> None:
    with pytest.raises(ValueError) as caught:
        tls_ca.issue_leaf(SECRET, SBX, 1, host, now=NOW)
    assert SECRET not in str(caught.value)


def test_the_ip_literal_rule_is_the_allowlist_rule() -> None:
    assert tls_ca._NUMERIC_LABEL.pattern == domain_sandbox._NUMERIC_LABEL.pattern
    for host in ("a.0x7g", "0xa.example.com", "a.1x", "x0.example.com"):
        assert tls_ca.normalize_leaf_host(host) == host


def test_a_leaf_passes_an_openssl_strict_handshake(tmp_path: Path) -> None:
    leaf = tls_ca.issue_leaf(SECRET, SBX, 1, HOST, now=datetime.now(UTC))
    ca_pem = tls_ca.ca_certificate_pem(SECRET, SBX, 1, issued_at=datetime.now(UTC), lifetime_s=60)
    (tmp_path / "leaf.pem").write_bytes(leaf.certificate_pem())
    (tmp_path / "key.pem").write_bytes(leaf.private_key_pem())
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(tmp_path / "leaf.pem", tmp_path / "key.pem")
    client_ctx = ssl.create_default_context(cadata=ca_pem.decode())
    client_ctx.verify_flags |= ssl.VERIFY_X509_STRICT
    c_in, c_out, s_in, s_out = (ssl.MemoryBIO() for _ in range(4))
    client = client_ctx.wrap_bio(c_in, c_out, server_hostname=HOST)
    server = server_ctx.wrap_bio(s_in, s_out, server_side=True)
    done: set[ssl.SSLObject] = set()
    for _ in range(10):
        for side, out, peer_in in ((client, c_out, s_in), (server, s_out, c_in)):
            try:
                side.do_handshake()
                done.add(side)
            except ssl.SSLWantReadError:
                pass
            peer_in.write(out.read())
    assert done == {client, server}
    assert client.getpeercert()["subjectAltName"] == (("DNS", HOST),)


@pytest.mark.parametrize(
    ("secret", "sandbox_id", "epoch"),
    [
        ("", SBX, 1),
        (SECRET, "", 1),
        (SECRET, "sbx|1", 1),
        (SECRET, "sbx\n", 1),
        (SECRET, "s" * 65, 1),
        (SECRET, "sbx 1", 1),
        (SECRET, " sbx", 1),
        (SECRET, SBX, -1),
        (SECRET, SBX, 2**63),
    ],
)
def test_bad_inputs_are_refused_without_echoing_the_secret(
    secret: str, sandbox_id: str, epoch: int
) -> None:
    with pytest.raises(ValueError) as caught:
        tls_ca.derive_ca_key(secret, sandbox_id, epoch)
    assert SECRET not in str(caught.value)


def test_the_bounds_themselves_are_accepted() -> None:
    tls_ca.derive_ca_key(SECRET, "s" * 64, 2**63 - 1)
    tls_ca.derive_ca_key(SECRET, SBX, 0)


def test_a_secret_that_is_not_utf8_is_refused_without_carrying_it() -> None:
    secret = "TOPSECRETVALUE\udcff"
    for call in (
        lambda: tls_ca.derive_ca_key(secret, SBX, 1),
        lambda: tls_ca.LeafCache(secret),
    ):
        with pytest.raises(ValueError) as caught:
            call()
        assert type(caught.value) is ValueError
        assert caught.value.__context__ is None and caught.value.__cause__ is None
        assert "TOPSECRET" not in repr(caught.value)
        assert all("TOPSECRET" not in str(arg) for arg in caught.value.args)


def test_epoch_must_be_an_int_and_times_must_be_aware() -> None:
    with pytest.raises(ValueError):
        tls_ca.derive_ca_key(SECRET, SBX, True)
    with pytest.raises(ValueError):
        tls_ca.ca_certificate_pem(SECRET, SBX, 1, issued_at=NOW.replace(tzinfo=None), lifetime_s=60)
    with pytest.raises(ValueError):
        tls_ca.ca_certificate_pem(SECRET, SBX, 1, issued_at=NOW, lifetime_s=0)
    with pytest.raises(ValueError):
        tls_ca.issue_leaf(SECRET, SBX, 1, HOST, now=NOW.replace(tzinfo=None))


# --- leaf cache ---------------------------------------------------------------------------------


def test_leaf_cache_defaults_to_1024_and_returns_the_cached_leaf() -> None:
    cache = tls_ca.LeafCache(SECRET)
    assert cache.max_entries == tls_ca.LEAF_CACHE_SIZE == 1024
    first = cache.get(SBX, 1, HOST, now=NOW)
    assert cache.get(SBX, 1, "A.EXAMPLE.com", now=NOW + timedelta(hours=1)) is first
    assert len(cache) == 1


def test_leaf_cache_is_bounded_and_evicts_the_least_recently_used() -> None:
    cache = tls_ca.LeafCache(SECRET, max_entries=2)
    a = cache.get(SBX, 1, "a.example.com", now=NOW)
    b = cache.get(SBX, 1, "b.example.com", now=NOW)
    assert cache.get(SBX, 1, "a.example.com", now=NOW) is a
    cache.get(SBX, 1, "c.example.com", now=NOW)
    assert len(cache) == 2
    assert cache.get(SBX, 1, "a.example.com", now=NOW) is a
    assert cache.get(SBX, 1, "b.example.com", now=NOW) is not b


def test_leaf_cache_checks_the_epoch_on_a_hit_too() -> None:
    cache = tls_ca.LeafCache(SECRET)
    cache.get(SBX, 1, HOST, now=NOW)
    for epoch in (True, 1.0):
        with pytest.raises(ValueError):
            cache.get(SBX, epoch, HOST, now=NOW)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        cache.get(SBX + "|", 1, HOST, now=NOW)


def test_a_new_epoch_never_returns_a_leaf_of_the_old_ca() -> None:
    cache = tls_ca.LeafCache(SECRET)
    old = cache.get(SBX, 1, HOST, now=NOW)
    new = cache.get(SBX, 2, HOST, now=NOW)
    assert new is not old
    assert new.certificate.issuer == tls_ca.ca_subject(SBX, 2)
    _verify_chain(_ca(NOW, epoch=2), new.certificate, HOST, NOW + timedelta(minutes=1))


def test_a_leaf_within_one_hour_of_expiry_is_reissued() -> None:
    cache = tls_ca.LeafCache(SECRET)
    first = cache.get(SBX, 1, HOST, now=NOW)
    assert cache.get(SBX, 1, HOST, now=NOW + timedelta(hours=22, minutes=59)) is first
    renewed = cache.get(SBX, 1, HOST, now=NOW + timedelta(hours=23))
    assert renewed is not first
    assert renewed.not_after == NOW + timedelta(hours=47)
    assert len(cache) == 1


def test_leaf_cache_refuses_a_non_positive_bound() -> None:
    with pytest.raises(ValueError):
        tls_ca.LeafCache(SECRET, max_entries=0)


# --- no secret in reprs, no disk, size ----------------------------------------------------------


def test_reprs_hide_the_secret_and_the_leaf_key() -> None:
    cache = tls_ca.LeafCache(SECRET)
    leaf = cache.get(SBX, 1, HOST, now=NOW)
    key_pem = leaf.private_key_pem().decode()
    key_body = "".join(key_pem.splitlines()[1:-1])
    for text in (repr(cache), str(cache), repr(leaf), str(leaf)):
        assert SECRET not in text
        assert key_body not in text
        assert "PRIVATE KEY" not in text


def test_no_function_touches_the_filesystem(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("tls_ca opened a file")

    monkeypatch.setattr(builtins, "open", refuse)
    monkeypatch.setattr(os, "open", refuse)
    tls_ca.ca_certificate_pem(SECRET, SBX, 1, issued_at=NOW, lifetime_s=LIFETIME_S)
    leaf = tls_ca.LeafCache(SECRET).get(SBX, 1, HOST, now=NOW)
    leaf.private_key_pem()
    source = Path(str(tls_ca.__file__)).read_text(encoding="utf-8")
    for name in ("import os", "pathlib", "tempfile", "open(", "write_bytes", "write_text"):
        assert name not in source


def test_tls_ca_stays_under_300_lines() -> None:
    source = Path(str(tls_ca.__file__)).read_text(encoding="utf-8")
    assert len(source.splitlines()) < 300

"""Per-sandbox TLS CA for the egress proxy (B13 phase 1c, docs/credential-injection-design.md 4.2).

Pure functions: no I/O, no disk, no clock. The caller passes the time.

The CA key is an ECDSA P-256 key derived with HKDF-SHA256 from ``SANDFORT_EGRESS_TLS_SECRET``
(a separate secret, held only by the api and the proxy, B13 Q3) with the sandbox id and the
credential epoch in the info string. Subject, serial and key identifier are derived from the same
inputs. So the api builds the CA certificate for the sandbox trust store (``ca_certificate_pem``)
and the proxy issues leaves that chain to it (``issue_leaf``) without ever reading it. ECDSA
signatures are randomized, so two CA certificates for one triple differ in bytes but carry the
same name, key and key identifier, which is all chain building needs (round 114 decision 1c).

The CA lifetime is the egress token lifetime, passed by the caller. In jobs mode that means one
CA for the token lifetime (B13 Q6). No name constraints in phase 1 (B13 Q4). Leaf keys are fresh
random P-256 keys kept in the bounded ``LeafCache`` (B13 Q5). Writing a leaf key to a file for
``ssl.load_cert_chain`` belongs to the proxy (phase 1f), not here.

The secret never appears in an error message or a repr. Error messages never echo a host either,
because the host comes from code in the sandbox.
"""

import re
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

INFO_PREFIX = "sandfort/egress/tls-ca/v1"
SERIAL_INFO_PREFIX = "sandfort/egress/tls-ca/v1/serial"
KEY_MATERIAL_BYTES = 48  # 16 bytes over the 32-byte order keep the modular bias negligible
SERIAL_BYTES = 16
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

CLOCK_SKEW_S = 300
LEAF_LIFETIME_S = 24 * 3600
LEAF_REISSUE_MARGIN_S = 3600
LEAF_CACHE_SIZE = 1024

MAX_SANDBOX_ID_CHARS = 64
MAX_EPOCH = 2**63 - 1
MAX_HOST_CHARS = 253
_SANDBOX_ID = re.compile(r"[\x21-\x7b\x7d\x7e]+")  # printable ASCII without space and "|"
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
# WHATWG "ends in a number" (127.1, 0x7f, 0x7f000001 parse as IPv4). Same pattern as the
# allowlist validator in sandfort.domain.sandbox, pinned equal by a test. An IPv6 literal never
# gets this far: ":" and "[" fail the label pattern.
_NUMERIC_LABEL = re.compile(r"[0-9]+|0x[0-9a-f]*")


# --- input checks -------------------------------------------------------------------------------


def _check_secret(secret: str) -> bytes:
    if not isinstance(secret, str) or not secret:
        raise ValueError("egress TLS secret is not set")
    try:
        return secret.encode()
    except UnicodeEncodeError:  # its args carry the whole secret: raise outside, no __context__
        pass
    raise ValueError("egress TLS secret is not valid UTF-8")


def _check_sandbox(sandbox_id: str, epoch: int) -> None:
    if not isinstance(sandbox_id, str) or len(sandbox_id) > MAX_SANDBOX_ID_CHARS:
        raise ValueError("sandbox id is not valid for the egress TLS CA")
    if _SANDBOX_ID.fullmatch(sandbox_id) is None:
        raise ValueError("sandbox id is not valid for the egress TLS CA")
    if type(epoch) is not int or not 0 <= epoch <= MAX_EPOCH:
        raise ValueError("credential epoch must be a non-negative integer")


def _check_time(value: datetime) -> None:
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise ValueError("time must be a timezone-aware datetime")


def normalize_leaf_host(host: str) -> str:
    """Lowercased DNS name for a leaf, or ``ValueError``.

    Refused: an IP literal, a leading dot, a wildcard, a trailing dot, a port, an empty name,
    a name over 253 characters, a label over 63 characters and any non-LDH character.
    """
    if not isinstance(host, str) or not host or len(host) > MAX_HOST_CHARS:
        raise ValueError("leaf host must be a DNS name of 1 to 253 characters")
    if not host.isascii():  # before lower(): U+212A KELVIN SIGN lowercases to an ASCII "k"
        raise ValueError("leaf host must be an ASCII DNS name (IDNs in their xn-- form)")
    name = host.lower()
    labels = name.split(".")
    if not all(_LABEL.fullmatch(label) for label in labels):
        raise ValueError("leaf host must be a plain DNS name (no wildcard, IP or leading dot)")
    if _NUMERIC_LABEL.fullmatch(labels[-1]):
        raise ValueError("leaf host must be a DNS name, not an IP literal")
    return name


# --- derivation ---------------------------------------------------------------------------------


def _hkdf(secret: bytes, prefix: str, sandbox_id: str, epoch: int, length: int) -> bytes:
    info = f"{prefix}|{sandbox_id}|{epoch}".encode()
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info).derive(secret)


def derive_ca_key(secret: str, sandbox_id: str, epoch: int) -> ec.EllipticCurvePrivateKey:
    """The CA key for one (secret, sandbox, epoch): HKDF-SHA256, reduced into [1, n-1] on P-256."""
    raw = _check_secret(secret)
    _check_sandbox(sandbox_id, epoch)
    okm = _hkdf(raw, INFO_PREFIX, sandbox_id, epoch, KEY_MATERIAL_BYTES)
    scalar = int.from_bytes(okm, "big") % (P256_ORDER - 1) + 1
    return ec.derive_private_key(scalar, ec.SECP256R1())


def ca_subject(sandbox_id: str, epoch: int) -> x509.Name:
    """The deterministic CA subject (also the issuer of every leaf)."""
    _check_sandbox(sandbox_id, epoch)
    return x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Sandfort"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, f"egress CA epoch {epoch}"),
            x509.NameAttribute(NameOID.COMMON_NAME, sandbox_id),
        ]
    )


def ca_serial(secret: str, sandbox_id: str, epoch: int) -> int:
    """A positive serial of at most 127 bits, derived like the key (DER stays under 20 bytes)."""
    raw = _check_secret(secret)
    _check_sandbox(sandbox_id, epoch)
    okm = _hkdf(raw, SERIAL_INFO_PREFIX, sandbox_id, epoch, SERIAL_BYTES)
    return (int.from_bytes(okm, "big") >> 1) or 1


# --- certificates -------------------------------------------------------------------------------


def ca_certificate(
    secret: str, sandbox_id: str, epoch: int, *, issued_at: datetime, lifetime_s: int
) -> x509.Certificate:
    """The CA certificate, valid from ``issued_at`` - 300 s to ``issued_at`` + ``lifetime_s``."""
    _check_time(issued_at)
    if type(lifetime_s) is not int or lifetime_s <= 0:
        raise ValueError("CA lifetime must be a positive number of seconds")
    key = derive_ca_key(secret, sandbox_id, epoch)
    public = key.public_key()
    subject = ca_subject(sandbox_id, epoch)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(public)
        .serial_number(ca_serial(secret, sandbox_id, epoch))
        .not_valid_before(issued_at - timedelta(seconds=CLOCK_SKEW_S))
        .not_valid_after(issued_at + timedelta(seconds=lifetime_s))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(_key_usage(key_cert_sign=True), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(public), critical=False)
    )
    return builder.sign(key, hashes.SHA256())


def ca_certificate_pem(
    secret: str, sandbox_id: str, epoch: int, *, issued_at: datetime, lifetime_s: int
) -> bytes:
    """The CA certificate as PEM. Certificate only: the CA key is never serialized."""
    cert = ca_certificate(secret, sandbox_id, epoch, issued_at=issued_at, lifetime_s=lifetime_s)
    return cert.public_bytes(serialization.Encoding.PEM)


def _key_usage(*, key_cert_sign: bool = False, digital_signature: bool = False) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=digital_signature,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=key_cert_sign,
        crl_sign=False,
        encipher_only=False,
        decipher_only=False,
    )


@dataclass(frozen=True)
class Leaf:
    """A leaf certificate and its fresh private key. The key stays out of the repr."""

    certificate: x509.Certificate
    private_key: ec.EllipticCurvePrivateKey = field(repr=False)

    @property
    def not_after(self) -> datetime:
        return self.certificate.not_valid_after_utc

    def certificate_pem(self) -> bytes:
        return self.certificate.public_bytes(serialization.Encoding.PEM)

    def private_key_pem(self) -> bytes:
        """Unencrypted PKCS#8 PEM, for the proxy's load step only (round 114 decision Q5)."""
        return self.private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )


def issue_leaf(secret: str, sandbox_id: str, epoch: int, host: str, *, now: datetime) -> Leaf:
    """A server leaf for ``host``, signed by the derived CA key. The CA certificate is not read.

    SAN is the one DNS name, EKU serverAuth, keyUsage digitalSignature, a fresh random P-256 key,
    a random serial, valid from ``now`` - 300 s to ``now`` + 24 h. The leaf may outlive the CA
    certificate. The CA ends with the egress token, and from then on the proxy refuses the sandbox.
    """
    name = normalize_leaf_host(host)
    _check_time(now)
    ca_key = derive_ca_key(secret, sandbox_id, epoch)
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    public = leaf_key.public_key()
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([]))
        .issuer_name(ca_subject(sandbox_id, epoch))
        .public_key(public)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(seconds=CLOCK_SKEW_S))
        .not_valid_after(now + timedelta(seconds=LEAF_LIFETIME_S))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_key_usage(digital_signature=True), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
    )
    return Leaf(certificate=builder.sign(ca_key, hashes.SHA256()), private_key=leaf_key)


# --- cache --------------------------------------------------------------------------------------


class LeafCache:
    """Bounded LRU of leaves keyed by (sandbox_id, epoch, host).

    A new epoch is a new key, so a leaf of an old CA is never returned. A leaf within one hour of
    its expiry is reissued. Not thread safe: the proxy calls it from its event loop.
    """

    def __init__(self, secret: str, *, max_entries: int = LEAF_CACHE_SIZE) -> None:
        _check_secret(secret)
        if type(max_entries) is not int or max_entries <= 0:
            raise ValueError("leaf cache size must be a positive integer")
        self._secret = secret
        self._max_entries = max_entries
        self._entries: OrderedDict[tuple[str, int, str], Leaf] = OrderedDict()

    @property
    def max_entries(self) -> int:
        return self._max_entries

    def __len__(self) -> int:
        return len(self._entries)

    def __repr__(self) -> str:
        return f"LeafCache(max_entries={self._max_entries}, size={len(self._entries)})"

    def get(self, sandbox_id: str, epoch: int, host: str, *, now: datetime) -> Leaf:
        _check_sandbox(sandbox_id, epoch)  # on a hit too: True and 1.0 hash equal to 1
        _check_time(now)
        key = (sandbox_id, epoch, normalize_leaf_host(host))
        cached = self._entries.get(key)
        margin = timedelta(seconds=LEAF_REISSUE_MARGIN_S)
        if cached is not None and now < cached.not_after - margin:
            self._entries.move_to_end(key)
            return cached
        leaf = issue_leaf(self._secret, sandbox_id, epoch, key[2], now=now)
        self._entries[key] = leaf
        self._entries.move_to_end(key)
        while len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)
        return leaf

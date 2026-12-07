"""The files that let a sandbox trust its per-sandbox CA (B13 phase 1e, design section 4.3).

Pure functions: no I/O, no clock, no imports from ``sandfort``. The CA never enters the system
trust store. Six variables point clients at ``/etc/sandfort/ca-bundle.pem`` (the image's own
bundle with the sandbox CA appended) or ``/etc/sandfort/egress-ca.pem`` (the CA alone, for Node).
The service reads the image's bundle from the first of ``BUNDLE_SOURCE_PATHS`` and writes both
files with ``put_archive`` between create and start.

The image bundle is untrusted input. It gets no X.509 parsing here: it must carry at least one
certificate block, stay under ``MAX_BUNDLE_BYTES`` and hold no private key, or the call refuses.
Errors never echo the input. ``sandfort.drivers.docker.commit_env.TRUST_KEYS`` is a driver-local
copy of ``TRUST_ENV``, pinned equal by a test, because drivers do not import this package.
"""

import io
import tarfile

TRUST_DIR = "/etc/sandfort"
BUNDLE_FILE = "ca-bundle.pem"
CA_FILE = "egress-ca.pem"
BUNDLE_PATH = f"{TRUST_DIR}/{BUNDLE_FILE}"
CA_PATH = f"{TRUST_DIR}/{CA_FILE}"
TRUST_ENV: dict[str, str] = {
    "SSL_CERT_FILE": BUNDLE_PATH,
    "REQUESTS_CA_BUNDLE": BUNDLE_PATH,
    "CURL_CA_BUNDLE": BUNDLE_PATH,
    "PIP_CERT": BUNDLE_PATH,
    "GIT_SSL_CAINFO": BUNDLE_PATH,
    "NODE_EXTRA_CA_CERTS": CA_PATH,
}
BUNDLE_SOURCE_PATHS = (
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem",
)
MAX_BUNDLE_BYTES = 4 * 1024 * 1024
CERTIFICATE_MARK = b"-----BEGIN CERTIFICATE-----"
PRIVATE_KEY_MARK = b"PRIVATE KEY"
ARCHIVE_ROOT = "sandfort"  # relative to /etc: the tar never rewrites /etc itself
DIR_MODE = 0o755
FILE_MODE = 0o644
FIXED_MTIME = 0


class TrustBundleError(ValueError):
    """An input the trust files must not be built from. The message names no content."""


def trust_env() -> dict[str, str]:
    """A fresh copy of the six trust variables with their platform paths."""
    return dict(TRUST_ENV)


def _check_pem(data: bytes, what: str) -> None:
    if not data.strip():
        raise TrustBundleError(f"the {what} is empty")
    if CERTIFICATE_MARK not in data:
        raise TrustBundleError(f"the {what} holds no certificate")
    if PRIVATE_KEY_MARK in data:
        raise TrustBundleError(f"the {what} holds a private key")
    if len(data) > MAX_BUNDLE_BYTES:
        raise TrustBundleError(f"the {what} is larger than {MAX_BUNDLE_BYTES} bytes")


def build_bundle(system_pem: bytes, ca_pem: bytes) -> bytes:
    """The system certificates first, one separating newline, then the sandbox CA."""
    _check_pem(system_pem, "image CA bundle")
    _check_pem(ca_pem, "sandbox CA")
    bundle = system_pem + b"\n" + ca_pem
    if len(bundle) > MAX_BUNDLE_BYTES:
        raise TrustBundleError(f"the CA bundle is larger than {MAX_BUNDLE_BYTES} bytes")
    return bundle


def _file_member(name: str, data: bytes) -> tarfile.TarInfo:
    member = tarfile.TarInfo(f"{ARCHIVE_ROOT}/{name}")
    member.size = len(data)
    member.mode = FILE_MODE
    member.mtime = FIXED_MTIME
    member.uid = member.gid = 0
    member.uname = member.gname = "root"
    return member


def trust_tar(bundle: bytes, ca_pem: bytes) -> bytes:
    """A tar for ``put_archive`` at ``/etc``: a 0755 ``sandfort/`` and the two 0644 files."""
    _check_pem(bundle, "CA bundle")
    _check_pem(ca_pem, "sandbox CA")
    directory = tarfile.TarInfo(ARCHIVE_ROOT)
    directory.type = tarfile.DIRTYPE
    directory.mode = DIR_MODE
    directory.mtime = FIXED_MTIME
    directory.uid = directory.gid = 0
    directory.uname = directory.gname = "root"
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        tar.addfile(directory)
        tar.addfile(_file_member(BUNDLE_FILE, bundle), io.BytesIO(bundle))
        tar.addfile(_file_member(CA_FILE, ca_pem), io.BytesIO(ca_pem))
    return buffer.getvalue()

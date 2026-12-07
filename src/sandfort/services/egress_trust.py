"""Install the per-sandbox TLS CA into a created container (B13 phase 1e.3, design section 4.3).

Runs between ``driver.create`` and ``driver.start`` (``Lifecycle._after_create``, overridden by
``MountingLifecycle``), on the create and the reset path, and only for a sandbox whose
``egress_tls`` is set (an empty list included). It reads the image's own CA bundle from the first
existing path of ``BUNDLE_SOURCE_PATHS`` through ``get_archive_with_stat``. Docker answers a
symlink with the link entry and its ``linkTarget``, so one hop is followed; a second hop or a loop
is refused. The read is bounded (the image is untrusted). The CA is derived for (secret, sandbox
id, credential epoch), valid at least as long as the egress token, and both files go into the
container with one ``put_archive`` at ``/etc`` (``trust_tar``). No exec, nothing in the system
trust store, no private key (``tls_ca.ca_certificate_pem`` serializes the certificate only).

Every refusal is a plain ``DriverError`` with a fixed, tenant-safe message, which the create path
records as ``start_failed`` and the reset path as ``reset_failed``; ``install_or_discard`` also
removes the created container. The secret never reaches a message, a log line or a repr.
"""

import io
import logging
import posixpath
import tarfile
from collections.abc import AsyncIterator, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sandfort.config import Settings
from sandfort.domain.sandbox import Sandbox
from sandfort.drivers.base import ArchiveStreamDriver, SandboxDriver
from sandfort.drivers.errors import DriverError, DriverNotFound
from sandfort.egress.tls_ca import ca_certificate_pem
from sandfort.egress.tokens import token_lifetime_s
from sandfort.egress.trust_bundle import (
    BUNDLE_SOURCE_PATHS,
    MAX_BUNDLE_BYTES,
    TRUST_DIR,
    TrustBundleError,
    build_bundle,
    trust_tar,
)

logger = logging.getLogger(__name__)

GO_MODE_DIR = 1 << 31  # docker's stat ``mode`` is a Go os.FileMode
GO_MODE_SYMLINK = 1 << 27
TAR_OVERHEAD_BYTES = 64 * 1024  # headers and padding around one file of at most the cap
MAX_ARCHIVE_BYTES = MAX_BUNDLE_BYTES + TAR_OVERHEAD_BYTES
INSTALL_DIR = posixpath.dirname(TRUST_DIR)  # "/etc": the tar holds "sandfort/" and its files

NO_SECRET = "this node has no egress TLS secret"
NO_BUNDLE = "the image has no CA bundle the sandbox can extend"
BAD_BUNDLE = "the image CA bundle cannot be extended"
NO_CA = "the egress TLS CA could not be built"
NO_ARCHIVE = "this driver cannot install the egress TLS CA"


@dataclass(frozen=True, slots=True)
class EgressTrust:
    """What the install needs from the settings: the TLS secret and the token lifetime cap."""

    secret: str = field(repr=False)
    max_ttl_s: int


def egress_trust(settings: Settings) -> EgressTrust | None:
    """The trust config of this node, ``None`` without ``SANDFORT_EGRESS_TLS_SECRET``."""
    if not settings.egress_tls_secret:
        return None
    return EgressTrust(settings.egress_tls_secret, settings.egress_token_ttl_s)


async def install_or_discard(
    driver: SandboxDriver, ref: str, sandbox: Sandbox, trust: EgressTrust | None, now: datetime
) -> None:
    """``install_trust`` with ``trust``; on a refusal the created container is removed first."""
    if sandbox.egress_tls is None:
        return
    secret, max_ttl_s = (trust.secret, trust.max_ttl_s) if trust is not None else ("", 1)
    try:
        await install_trust(
            driver,
            ref,
            sandbox,
            secret=secret,
            epoch=sandbox.egress_credential_epoch,
            lifetime_s=token_lifetime_s(max_ttl_s, sandbox.auto_delete_minutes),
            now=now,
        )
    except DriverError as exc:
        logger.warning("egress TLS CA install for %s refused: %s", sandbox.id, exc.message)
        await _discard(driver, ref)
        raise


async def install_trust(
    driver: SandboxDriver,
    ref: str,
    sandbox: Sandbox,
    *,
    secret: str,
    epoch: int,
    lifetime_s: int,
    now: datetime,
) -> None:
    """Write the CA bundle and the CA into the created container ``ref`` (see the module doc)."""
    if sandbox.egress_tls is None:
        return
    if not secret:
        raise DriverError(NO_SECRET, ref=ref)
    if not isinstance(driver, ArchiveStreamDriver):
        raise DriverError(NO_ARCHIVE, ref=ref)
    system_pem = await _image_bundle(driver, ref)
    try:
        ca_pem = ca_certificate_pem(
            secret, sandbox.id, epoch, issued_at=now, lifetime_s=lifetime_s
        )
    except ValueError:  # tls_ca messages never echo the secret; this one names nothing
        raise DriverError(NO_CA, ref=ref) from None
    try:
        archive = trust_tar(build_bundle(system_pem, ca_pem), ca_pem)
    except TrustBundleError:
        raise DriverError(BAD_BUNDLE, ref=ref) from None
    await driver.put_archive(ref, INSTALL_DIR, _one_chunk(archive))


async def _image_bundle(driver: ArchiveStreamDriver, ref: str) -> bytes:
    for path in BUNDLE_SOURCE_PATHS:
        content = await _read_file(driver, ref, path, follow=True)
        if content is not None:
            return content
    raise DriverError(NO_BUNDLE, ref=ref)


async def _read_file(
    driver: ArchiveStreamDriver, ref: str, path: str, *, follow: bool
) -> bytes | None:
    """The regular file at ``path``; ``None`` when absent or a directory; one link hop.

    The stream of ``path`` is released before a link is followed, whether it was read or not.
    """
    try:
        stat, chunks = await driver.get_archive_with_stat(ref, path)
    except DriverNotFound:
        return None
    unread, payload = True, b""
    try:
        mode = _mode(stat)
        if not mode & (GO_MODE_SYMLINK | GO_MODE_DIR):
            unread = False
            payload = await _bounded(chunks, ref)
    finally:
        await _release(chunks, unread=unread)
    if mode & GO_MODE_SYMLINK:
        target = str(stat.get("linkTarget") or "")
        if not follow or not target:
            raise DriverError(BAD_BUNDLE, ref=ref)
        hop = posixpath.normpath(posixpath.join(posixpath.dirname(path), target))
        return await _read_file(driver, ref, hop, follow=False)
    if mode & GO_MODE_DIR:
        return None
    return _single_file(payload, ref)


def _mode(stat: Mapping[str, Any]) -> int:
    try:
        return int(stat.get("mode", 0))
    except (TypeError, ValueError):
        return 0


async def _bounded(chunks: AsyncIterator[bytes], ref: str) -> bytes:
    collected = bytearray()
    async for chunk in chunks:
        collected.extend(chunk)
        if len(collected) > MAX_ARCHIVE_BYTES:
            raise DriverError(BAD_BUNDLE, ref=ref)
    return bytes(collected)


def _single_file(payload: bytes, ref: str) -> bytes:
    """The content of the first member of ``payload``, which must be a regular file."""
    try:
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
            member = archive.next()
            if member is None or not member.isfile() or member.size > MAX_BUNDLE_BYTES:
                raise DriverError(BAD_BUNDLE, ref=ref)
            handle = archive.extractfile(member)
            if handle is None:
                raise DriverError(BAD_BUNDLE, ref=ref)
            return handle.read()
    except tarfile.TarError:
        raise DriverError(BAD_BUNDLE, ref=ref) from None


async def _release(chunks: AsyncIterator[bytes], *, unread: bool) -> None:
    """Close ``chunks``; an unread stream is started first (at most one chunk is pulled).

    ``aclose`` on an async generator that never started skips its ``finally``, which is where the
    Docker driver closes the response (``drivers.docker.archive._chunks``).
    """
    try:
        if unread:
            await anext(chunks, b"")
    except DriverError:
        pass  # the stream is being discarded; its read error changes nothing
    finally:
        aclose = getattr(chunks, "aclose", None)
        if aclose is not None:
            await aclose()


async def _one_chunk(data: bytes) -> AsyncIterator[bytes]:
    yield data


async def _discard(driver: SandboxDriver, ref: str) -> None:
    """Best-effort removal of the created container whose install was refused."""
    try:
        await driver.destroy(ref)
    except DriverNotFound:
        pass
    except DriverError:
        logger.exception("could not remove container %s after a refused CA install", ref)

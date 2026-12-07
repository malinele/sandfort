"""TLS contexts of the egress bridge (B13 phase 1f, docs/credential-injection-design.md 4.1).

``server_context`` is what the proxy shows the sandbox for a terminated host: the leaf of the
sandbox CA (``sandfort.egress.tls_ca``), TLS 1.2 or later, ALPN ``http/1.1`` only, and an SNI
callback that refuses a handshake whose SNI is absent or names another host.
``upstream_context`` is what the proxy uses toward the real host: the proxy host's roots (or a
given bundle), ``check_hostname`` on, TLS 1.2 or later, ALPN ``http/1.1`` only.

``load_leaf`` is the only place a leaf key touches a file (round 114 decision Q5):
``ssl.SSLContext.load_cert_chain`` reads files only. One call makes a private 0700 directory
under ``/dev/shm`` when it exists (else the temp directory), writes the certificate and the key
as 0600 files, loads them and removes both files and the directory in ``finally``. When the
directory cannot be made it raises ``LeafStoreError`` and never falls back to a shared path.
``tls_ca`` stays pure (no file I/O, pinned by a test), which is why this module exists.

``ContextCache`` keeps built server contexts in a bounded LRU keyed like ``tls_ca.LeafCache``
and reuses one only while the leaf cache still hands out the same leaf object, so a reissued
leaf rebuilds its context. Nothing here logs a host, a path or a key.
"""

import os
import ssl
import tempfile
from collections import OrderedDict
from collections.abc import Callable
from contextlib import suppress
from datetime import datetime

from sandfort.egress.tls_ca import LEAF_CACHE_SIZE, Leaf, LeafCache, normalize_leaf_host

SHM_DIR = "/dev/shm"
TLS_MINIMUM = ssl.TLSVersion.TLSv1_2
ALPN_PROTOCOLS = ("http/1.1",)
_PRIVATE_FILE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)

type SniCallback = Callable[[ssl.SSLObject, str | None, ssl.SSLContext], int | None]


class LeafStoreError(OSError):
    """The private directory for a leaf could not be made; the bridge fails closed."""


def store_root() -> str:
    """``/dev/shm`` when the host has it, else the temp directory."""
    return SHM_DIR if os.path.isdir(SHM_DIR) else tempfile.gettempdir()


def load_leaf(context: ssl.SSLContext, leaf: Leaf, *, root: str | None = None) -> None:
    """Load ``leaf`` into ``context`` through 0600 files in a private 0700 directory.

    The files and the directory exist only during this call. ``root`` replaces ``store_root()``.
    """
    try:
        directory = tempfile.mkdtemp(prefix="sf-leaf-", dir=store_root() if root is None else root)
    except OSError:
        raise LeafStoreError("no private directory for the leaf key") from None
    cert_path = os.path.join(directory, "leaf.crt")
    key_path = os.path.join(directory, "leaf.key")
    try:
        for path, data in ((cert_path, leaf.certificate_pem()), (key_path, leaf.private_key_pem())):
            descriptor = os.open(path, _PRIVATE_FILE_FLAGS, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(data)
        context.load_cert_chain(cert_path, key_path)
    finally:
        for path in (key_path, cert_path):
            with suppress(FileNotFoundError):
                os.unlink(path)
        os.rmdir(directory)


def require_sni(host: str) -> SniCallback:
    """An SNI callback that accepts only ``host`` (any case) and refuses an absent SNI."""
    expected = host.lower()

    def check(_obj: ssl.SSLObject, server_name: str | None, _ctx: ssl.SSLContext) -> int | None:
        if server_name is None or server_name.lower() != expected:
            return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
        return None

    return check


def server_context(leaf: Leaf, host: str, *, root: str | None = None) -> ssl.SSLContext:
    """The context the sandbox's client handshakes with for ``host``."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = TLS_MINIMUM
    context.set_alpn_protocols(list(ALPN_PROTOCOLS))
    context.sni_callback = require_sni(host)
    load_leaf(context, leaf, root=root)
    return context


def upstream_context(cadata: str | None = None) -> ssl.SSLContext:
    """The verifying client context toward the real host; ``None`` uses the host's roots."""
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cadata=cadata)
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.minimum_version = TLS_MINIMUM
    context.set_alpn_protocols(list(ALPN_PROTOCOLS))
    return context


def default_upstream_context() -> ssl.SSLContext:
    """The upstream context with the proxy host's roots."""
    return upstream_context()


class ContextCache:
    """Bounded LRU of server contexts, valid while the leaf cache returns the same leaf."""

    def __init__(
        self, leaves: LeafCache, *, max_entries: int = LEAF_CACHE_SIZE, root: str | None = None
    ) -> None:
        if type(max_entries) is not int or max_entries <= 0:
            raise ValueError("context cache size must be a positive integer")
        self._leaves = leaves
        self._max_entries = max_entries
        self._root = root
        self._entries: OrderedDict[tuple[str, int, str], tuple[Leaf, ssl.SSLContext]] = (
            OrderedDict()
        )

    @property
    def max_entries(self) -> int:
        return self._max_entries

    def __len__(self) -> int:
        return len(self._entries)

    def get(self, sandbox_id: str, epoch: int, host: str, *, now: datetime) -> ssl.SSLContext:
        """The server context for one (sandbox, epoch, host); ``ValueError`` or ``OSError``."""
        leaf = self._leaves.get(sandbox_id, epoch, host, now=now)
        key = (sandbox_id, epoch, normalize_leaf_host(host))
        cached = self._entries.get(key)
        if cached is not None and cached[0] is leaf:
            self._entries.move_to_end(key)
            return cached[1]
        context = server_context(leaf, key[2], root=self._root)
        self._entries[key] = (leaf, context)
        self._entries.move_to_end(key)
        while len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)
        return context

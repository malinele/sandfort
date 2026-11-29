"""Warn when ``base_url`` sends the api key over plain http to a host that is not loopback.

Deprecation, phase 1: ``allow_insecure_http=True`` on the clients declares the choice and
silences the warning. A later minor release (sandfort-sdk 0.2.0) refuses such a url unless
that flag is set. Nothing is refused yet.
"""

import ipaddress
import warnings
from urllib.parse import urlsplit

LOOPBACK_NAME = "localhost"
# Stack: this helper, the client ``__init__``, then the caller that built the client.
CALLER_STACKLEVEL = 3


class InsecureBaseUrlWarning(UserWarning):
    """``base_url`` is ``http://`` for a host that is not loopback, so ``Authorization`` is sent
    in clear text. Use ``https://``, or pass ``allow_insecure_http=True`` for a trusted private
    network. A later minor release refuses the url without that flag."""


def insecure_host(base_url: str) -> str | None:
    """The host of ``base_url`` when it is ``http`` and not loopback, else ``None``.

    Loopback is ``localhost``, any 127.0.0.0/8 address and ``::1``. A url that cannot be
    parsed gives ``None`` (the http client reports it). Userinfo is never part of the result.
    """
    try:
        parts = urlsplit(base_url.strip())
        host = parts.hostname
    except ValueError:
        return None
    if parts.scheme != "http" or not host:
        return None
    if host.rstrip(".") == LOOPBACK_NAME:
        return None
    try:
        if ipaddress.ip_address(host).is_loopback:
            return None
    except ValueError:
        pass
    return host


def warn_if_insecure_base_url(
    base_url: str, *, allow_insecure_http: bool = False, stacklevel: int = CALLER_STACKLEVEL
) -> None:
    """Emit :class:`InsecureBaseUrlWarning` for an ``http://`` base url to a remote host.

    ``allow_insecure_http=True`` means the caller chose it, so nothing is emitted.
    """
    host = insecure_host(base_url)
    if host is None or allow_insecure_http:
        return
    warnings.warn(
        f"base_url uses http:// for host {host!r}, so the api key is sent in clear text. "
        "Use https://, or pass allow_insecure_http=True if the network is private and trusted. "
        "A later minor release will refuse an http:// base_url to a remote host unless "
        "allow_insecure_http=True is passed.",
        InsecureBaseUrlWarning,
        stacklevel=stacklevel,
    )

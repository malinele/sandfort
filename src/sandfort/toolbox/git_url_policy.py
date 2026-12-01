"""Request-level rules for git urls (round 114, B74 phase 1). Pure: stdlib only, no I/O.

``has_userinfo_password``: a ``scheme://user:secret@host`` url (any scheme) carries a password
in its userinfo. The api refuses such a value in every git url field with 422, because git
would write it to ``remote.origin.url`` and show it in the sandbox's process list. A bare
``user@`` is not a password and stays accepted. An scp-like ``user@host:path`` has no password
syntax, so it is never matched.

``insecure_credential_host``: the host a credential would be sent to in clear text, that is an
``http://`` url to a host that is not loopback (``localhost``, 127.0.0.0/8, ``::1``). Phase 1
only logs it; a later release refuses it unless the request sets ``allow_insecure_http``. The
result never contains userinfo.
"""

import ipaddress
from urllib.parse import urlsplit

LOOPBACK_NAME = "localhost"
SCHEME_SEPARATOR = "://"
USERINFO_PASSWORD_MESSAGE = (
    "a git url must not carry a password in its userinfo (user:secret@); send the secret as "
    "credential.token and give the user name as credential.username"
)


def _authority(url: str) -> str | None:
    """The ``//authority`` of a scheme url (up to the first ``/``, ``?`` or ``#``), else None.

    Extra slashes after ``://`` are skipped, as git and curl skip them: ``https:///u:pw@h/r``
    still sends ``u:pw`` as Basic auth, so its authority is ``u:pw@h``.
    """
    scheme, separator, rest = url.partition(SCHEME_SEPARATOR)
    if not separator or not scheme:
        return None
    rest = rest.lstrip("/")
    end = len(rest)
    for delimiter in "/?#":
        index = rest.find(delimiter)
        if index != -1:
            end = min(end, index)
    return rest[:end]


def has_userinfo_password(url: str) -> bool:
    """True when ``url`` is a scheme url whose userinfo has a ``:`` (a password part)."""
    authority = _authority(url.strip())
    if authority is None or "@" not in authority:
        return False
    userinfo = authority.rpartition("@")[0]
    return ":" in userinfo


def _is_loopback(host: str) -> bool:
    if host.rstrip(".").lower() == LOOPBACK_NAME:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def insecure_credential_host(url: str) -> str | None:
    """The host of ``url`` when it is ``http://`` and not loopback, else None.

    A url that cannot be parsed gives None: the git toolbox refuses it on its own path.
    """
    try:
        parts = urlsplit(url.strip())
        host = parts.hostname
    except ValueError:
        return None
    if parts.scheme.lower() != "http" or not host or _is_loopback(host):
        return None
    return host

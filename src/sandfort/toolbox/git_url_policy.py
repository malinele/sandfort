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

``is_allowed_host`` and ``allowed_host_matches`` (round 116, B87): the optional
``credential.allowed_host`` is ``host`` or ``host:port``, and a credentialed clone, push or
pull whose url names another host or port is refused with 422 before anything runs. The
comparison ignores case and the scheme's default port, and fails closed on any url whose host
is not plain ASCII ``host[:port]``.
"""

import ipaddress
import re
from urllib.parse import urlsplit

LOOPBACK_NAME = "localhost"
SCHEME_SEPARATOR = "://"
USERINFO_PASSWORD_MESSAGE = (
    "a git url must not carry a password in its userinfo (user:secret@); send the secret as "
    "credential.token and give the user name as credential.username"
)
MAX_ALLOWED_HOST_CHARS = 255
MAX_PORT = 65535
DEFAULT_PORTS = {"http": 80, "https": 443}
ALLOWED_HOST_SHAPE_MESSAGE = (
    "credential.allowed_host must be host or host:port, with no scheme, userinfo, path or "
    "whitespace, at most 255 characters and a port from 1 to 65535"
)
ALLOWED_HOST_MISMATCH_MESSAGE = (
    "the git url names another host or port than credential.allowed_host"
)
# The SDKs' shape (B87): one way to split a name into labels, a dot required between labels
# and at most 63 characters per label, so a failed match cannot backtrack exponentially.
_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_HOST = _LABEL + r"(?:\." + _LABEL + r")*\.?|\[[0-9a-f:.]{2,39}\]"
_HOST_PORT = re.compile(r"(?P<host>" + _HOST + r")(?::(?P<port>[0-9]{1,5}))?")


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


def _host_key(host_port: str, scheme: str) -> str | None:
    """``host`` or ``host:port`` of a lowercased ASCII ``host[:port]``, else None.

    The port is dropped when it is the default of ``scheme`` (``http`` 80, ``https`` 443) and
    written without leading zeros otherwise. A port outside 1 to 65535 gives None.
    """
    match = _HOST_PORT.fullmatch(host_port)
    if match is None:
        return None
    port_text = match.group("port")
    port = int(port_text) if port_text else None
    if port is not None and not 1 <= port <= MAX_PORT:
        return None
    if port is not None and port == DEFAULT_PORTS.get(scheme):
        port = None
    host = match.group("host")
    return host if port is None else f"{host}:{port}"


def is_allowed_host(value: str) -> bool:
    """True when ``value`` is a valid ``credential.allowed_host`` (``host`` or ``host:port``).

    ASCII only (so no case mapping turns another character into an ASCII letter), at most 255
    characters, no scheme, userinfo, path, query, fragment or whitespace, a port from 1 to
    65535. Case does not matter.
    """
    if not value.isascii() or len(value) > MAX_ALLOWED_HOST_CHARS:
        return False
    return _host_key(value.lower(), "") is not None


def _url_host_key(url: str) -> str | None:
    """The ``host[:port]`` key git would connect to for ``url``, or None when unclear.

    The authority is read the way ``has_userinfo_password`` reads it (extra slashes after
    ``://`` skipped, userinfo dropped at the last ``@``). Fails closed: a non-ASCII
    authority, a backslash anywhere in it, a second ``@``, or an ``@`` after a ``?`` or ``#``
    before the first ``/`` gives None, so a parser that splits the url differently than this
    one (an older ``strip_userinfo`` read ``https://h?@evil/r`` as ``evil``) can never be
    the one that matches.
    """
    text = url.strip()
    authority = _authority(text)
    if authority is None or not authority.isascii() or "\\" in authority:
        return None
    head = text.partition(SCHEME_SEPARATOR)[2].lstrip("/").partition("/")[0]
    if "@" in head[len(authority) :]:
        return None
    userinfo, _, host_port = authority.rpartition("@")
    if "@" in userinfo:
        return None
    if host_port.endswith(":"):  # an empty port is the scheme's default, as for curl
        host_port = host_port[:-1]
    scheme = text.partition(SCHEME_SEPARATOR)[0].lower()
    return _host_key(host_port.lower(), scheme)


def allowed_host_matches(url: str, allowed_host: str) -> bool:
    """True when ``url`` names the host and port of ``allowed_host`` (B87).

    Both sides are lowercased and lose the url scheme's default port, so ``GIT.example.com``
    and ``git.example.com:443`` match ``https://git.example.com/r.git``, and
    ``git.example.com:8443`` does not. A malformed ``allowed_host`` or a url whose host is
    unclear never matches.
    """
    if not is_allowed_host(allowed_host):
        return False
    url_key = _url_host_key(url)
    if url_key is None:
        return False
    scheme = url.strip().partition(SCHEME_SEPARATOR)[0].lower()
    return url_key == _host_key(allowed_host.lower(), scheme)

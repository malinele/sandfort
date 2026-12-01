"""The base url checks of ``login`` and of the configured profile: scheme, host, port, userinfo
and the status probe."""

import re
from urllib.parse import urlsplit

import httpx
import typer

from sandfort_cli.config import (
    URL_SCHEMES,
    check_configured_key,
    validate_base_url,
)
from sandfort_cli.output import (
    CliError,
)
from sandfort_cli.sanitise import (
    BRACKETED_AUTHORITY_RE,
    MAX_HOST_CHARS,
    PORT_MAX,
    USERINFO_RE,
    echo_url,
    endpoint_url,
    sanitise_text,
)

STATUS_PATH = "/v1/status"

PROBE_TIMEOUT_S = 5.0

HTTP_REDIRECT_MIN = 300
HTTP_REDIRECT_MAX = 400

SCHEME_RE = re.compile(r"^(https?)(?=://)", re.IGNORECASE)
REDIRECT_HINT = (
    "redirects are not followed; use the final url (for example the https one) as the base url"
)

# Errors raised before any byte of the request is written.
NEVER_SENT_ERRORS = (
    httpx.ConnectError,
    httpx.ConnectTimeout,
    httpx.UnsupportedProtocol,
    httpx.InvalidURL,
)

BUILD_PREFIX_LEN = 12

USERINFO_REMOVED_CONFIGURED_NOTE = (
    "note: userinfo was removed from the configured base url (it would replace the api key "
    "as a Basic authorization header)"
)


def lower_scheme(url: str) -> str:
    """``url`` trimmed, with an ``HTTP``/``Https`` scheme in any case written in lowercase."""
    return SCHEME_RE.sub(lambda match: match.group(1).lower(), url.strip())


def strip_userinfo(url: str) -> str:
    """``url`` without its ``user:password@`` part (pattern based, like :func:`redact_url`)."""
    return USERINFO_RE.sub(r"\1", url)


def is_invalid_url(exc: Exception) -> bool:
    """True when ``exc`` means the url itself is unusable, so nothing was ever sent."""
    return isinstance(exc, httpx.InvalidURL | httpx.UnsupportedProtocol | ValueError)


def probe_failure(
    base_url: str,
    reason: str,
    *,
    never_sent: bool,
    redirected: bool = False,
    invalid: bool = False,
    api_key: str = "",
    strict: bool = False,
) -> CliError:
    """The login error for a base url that did not answer the status endpoint.

    With ``invalid`` (the url cannot be used, nothing was sent) it says the url is not valid
    instead. The url and the reason go through :func:`sanitise_text`: no control characters,
    no userinfo, masked query values and fragment, and the ``api_key`` masked, so a secret in
    the url never reaches stderr or the json error. With ``strict`` (``--require-verified``)
    the hint never offers ``--no-verify`` (it cannot be combined with the strict flag).
    """
    shown = echo_url(base_url, api_key)
    reason = sanitise_text(reason, base_url=base_url, api_key=api_key)
    if invalid:
        return CliError(
            f"base url {shown} is not a valid url ({reason}); nothing was sent, check the url",
            client=True,
        )
    unchecked = "" if strict else ", or use --no-verify to save it unchecked"
    hint = f"check the url{' and retry' if strict else ''}{unchecked}"
    if redirected:
        hint = f"{REDIRECT_HINT}{unchecked}"
    return CliError(
        f"base url {shown} did not answer the status endpoint ({STATUS_PATH}): {reason}; {hint}",
        client=never_sent,
    )


def request_never_sent(exc: Exception) -> bool:
    """True when ``exc`` means the request did not leave: a bad url or a connect failure."""
    if isinstance(exc, NEVER_SENT_ERRORS):
        return True
    return not isinstance(exc, httpx.HTTPError)


def probe_server(base_url: str, api_key: str = "", *, strict: bool = False) -> str:
    """One unauthenticated ``GET /v1/status``; the build prefix (or ``unreported``) on success.

    The request goes out without the url's userinfo. Raises :class:`CliError` for a connect
    failure, a url that cannot be parsed, a non-2xx answer or a body that is not the status
    document (a json object whose ``data`` carries a ``build_sha`` key).
    """
    failure: CliError | None = None
    try:
        reply = httpx.get(
            endpoint_url(base_url, STATUS_PATH), timeout=PROBE_TIMEOUT_S, follow_redirects=False
        )
    except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
        failure = probe_failure(
            base_url,
            str(exc) or type(exc).__name__,
            never_sent=request_never_sent(exc),
            invalid=is_invalid_url(exc),
            api_key=api_key,
            strict=strict,
        )
    if failure is not None:
        raise failure  # outside the except block: no httpx request in __context__
    if not reply.is_success:
        raise probe_failure(
            base_url,
            f"HTTP {reply.status_code}",
            never_sent=False,
            redirected=is_redirect_status(reply.status_code),
            api_key=api_key,
            strict=strict,
        )
    try:
        body = reply.json()
    except (ValueError, RecursionError):  # not json, or nested so deeply that parsing gives up
        body = None
    data = body.get("data") if isinstance(body, dict) else None
    if not isinstance(data, dict) or "build_sha" not in data:
        raise probe_failure(
            base_url,
            "the reply is not a status document",
            never_sent=False,
            api_key=api_key,
            strict=strict,
        )
    build_sha = data["build_sha"]
    if isinstance(build_sha, str):
        clean_sha = sanitise_text(build_sha, base_url=base_url, api_key=api_key)
        if clean_sha:
            return clean_sha[:BUILD_PREFIX_LEN]
    return "unreported"


def is_redirect_status(status_code: int) -> bool:
    """True for a 3xx answer (redirects are never followed by the probes)."""
    return HTTP_REDIRECT_MIN <= status_code < HTTP_REDIRECT_MAX


def invalid_url_message(typed: str, reason: str, api_key: str = "") -> str:
    """``base url X is not a valid url (reason); ...`` with X sanitised (no userinfo)."""
    shown = echo_url(typed, api_key)
    return f"base url {shown} is not a valid url ({reason}); nothing was sent, check the url"


def invalid_url_error(typed: str, reason: str, api_key: str = "") -> typer.BadParameter:
    """The usage error (exit 2, nothing sent) for a base url found unusable on this machine.

    Every locally detected unusable url (unsupported scheme, no host, a port that is not a
    number or is out of range) is reported through here, with the same wording.
    """
    return typer.BadParameter(invalid_url_message(typed, reason, api_key), param_hint="--base-url")


def reject_bad_login_input(base_url: str, api_key: str) -> str:
    """The base url (scheme lowercased, trailing slash dropped) after the usage checks.

    An empty base url, an unsupported scheme and an empty api key are usage errors (exit 2,
    the json usage-error object under ``--json``), like a missing option.
    """
    typed = lower_scheme(base_url)
    if not typed:
        raise typer.BadParameter("must not be empty", param_hint="--base-url")
    if not typed.startswith(URL_SCHEMES):
        reason = "unsupported scheme, it must start with http:// or https://"
        raise invalid_url_error(typed, reason, api_key)
    if not typed.rstrip("/").startswith(URL_SCHEMES):  # ``http://`` or ``https:///``: no host
        raise invalid_url_error(typed, "no host", api_key)
    if not api_key.strip():
        raise typer.BadParameter("must not be empty", param_hint="--api-key")
    # The check every later command applies to the configured key: refused here, nothing saved.
    check_configured_key(api_key, "--api-key")
    return validate_base_url(typed)


def reject_unusable_url(typed: str, api_key: str = "") -> str:
    """``typed`` without its userinfo, after the structural checks beyond scheme and host.

    The checks are the same wherever a base url comes from (login or the configuration): no
    host, a port that is not a number or out of range, whitespace or brackets in the host and
    any url the local parsers refuse. Each raises the unified invalid-url usage error.
    """
    cleaned = strip_userinfo(typed)
    reject_empty_host(typed, cleaned, api_key)
    reject_long_host(typed, cleaned, api_key)
    reject_bad_port(typed, cleaned, api_key)
    reject_malformed_url(typed, cleaned, api_key)
    return cleaned


def check_configured_url(base_url: str, source: str, api_key: str = "") -> str:
    """The configured base url (environment variable or profile) after the login checks.

    ``source`` names where it came from (shown as the parameter of the usage error). An
    unusable url raises the same invalid-url usage error as ``login`` (exit 2, one json usage
    object under ``--json``) before any client is built.
    """
    typed = lower_scheme(base_url)
    try:
        if not typed.startswith(URL_SCHEMES):
            reason = "unsupported scheme, it must start with http:// or https://"
            raise invalid_url_error(typed, reason, api_key)
        if not typed.rstrip("/").startswith(URL_SCHEMES):
            raise invalid_url_error(typed, "no host", api_key)
        reject_unusable_url(typed, api_key)
    except typer.BadParameter as exc:
        exc.param_hint = source
        raise
    return typed


def url_authority(cleaned: str) -> str:
    """The authority (host and port) of ``cleaned``, a url whose userinfo was removed."""
    netloc = re.sub(r"^[A-Za-z][A-Za-z0-9+.-]*://", "", cleaned)
    return re.split(r"[/?#]", netloc, maxsplit=1)[0]


def reject_bad_port(typed: str, cleaned: str, api_key: str = "") -> None:
    """Raise the invalid-url usage error when the port of ``cleaned`` is unusable.

    A port that is not a number (letters, non-ASCII digits) is an ``invalid port``; a number
    outside 1-65535 (a negative one included) is ``port out of range``. Caught up front and
    before the ``--no-verify`` branch, so it is an invalid url and not a name-resolution
    failure, and an unchecked save never stores it. An empty port (``host:``) is accepted.
    """
    netloc = url_authority(cleaned)
    port = netloc.rpartition("]:")[2] if netloc.startswith("[") else netloc.rpartition(":")[2]
    if port.startswith("-") and port[1:].isascii() and port[1:].isdigit():
        raise invalid_url_error(typed, f"port out of range 1-{PORT_MAX}", api_key)
    if not port or port == netloc:
        return
    if not (port.isascii() and port.isdigit()):
        raise invalid_url_error(typed, "invalid port", api_key)
    digits = port.lstrip("0")
    if digits and len(digits) <= len(str(PORT_MAX)) and int(digits) <= PORT_MAX:
        return
    raise invalid_url_error(typed, f"port out of range 1-{PORT_MAX}", api_key)


def reject_empty_host(typed: str, cleaned: str, api_key: str = "") -> None:
    """Raise the invalid-url usage error when ``cleaned`` (``typed`` minus userinfo) has no host.

    Covers the user-only forms (``http://user@``) and a bare port (``http://:80``); a bracketed
    IPv6 host counts as a host (a malformed one is caught by :func:`reject_malformed_url`).
    """
    netloc = url_authority(cleaned)
    host = netloc if netloc.startswith("[") else netloc.partition(":")[0]
    if not host:
        raise invalid_url_error(typed, "no host", api_key)


def reject_long_host(typed: str, cleaned: str, api_key: str = "") -> None:
    """Raise the invalid-url usage error when the host of ``cleaned`` is longer than a hostname
    can be (``MAX_HOST_CHARS``); like the other structural checks it runs on every path, the
    unchecked save included."""
    netloc = url_authority(cleaned)
    host = netloc.partition("]")[0] if netloc.startswith("[") else netloc.partition(":")[0]
    if len(host) > MAX_HOST_CHARS:
        reason = f"the host is longer than {MAX_HOST_CHARS} characters"
        raise invalid_url_error(typed, reason, api_key)


def reject_malformed_url(typed: str, cleaned: str, api_key: str = "") -> None:
    """Raise the invalid-url usage error when ``cleaned`` is structurally unusable.

    Whitespace or a control character in the host, brackets that do not enclose the whole host
    (an unclosed IPv6 bracket, text after it) and any url the local parsers refuse (Python's
    ``urlsplit`` and httpx's, the one the requests use) are caught here, before the
    ``--no-verify`` branch, so nothing is sent and an unchecked save never stores them. The
    reason is a fixed phrase: a parser's own message may quote parts of the url.
    """
    authority = url_authority(cleaned)
    if any(char.isspace() or not char.isprintable() for char in authority):
        raise invalid_url_error(typed, "whitespace or a control character in the host", api_key)
    if not typed.isprintable():  # userinfo, path or query: the client would refuse it later
        raise invalid_url_error(typed, "a control character in the url", api_key)
    has_brackets = "[" in authority or "]" in authority
    if has_brackets and not BRACKETED_AUTHORITY_RE.fullmatch(authority):
        raise invalid_url_error(typed, "malformed brackets in the host", api_key)
    try:
        urlsplit(cleaned)
        httpx.URL(cleaned)
    except (ValueError, httpx.InvalidURL):
        raise invalid_url_error(typed, "the url cannot be parsed", api_key) from None

"""The api key check of ``login --verify-key``: the request, the server error envelope and the
outcome."""

from dataclasses import dataclass
from typing import Any

import httpx
from sandfort_sdk.exceptions import request_id_tail

from sandfort_cli.login_url import (
    PROBE_TIMEOUT_S,
    REDIRECT_HINT,
    is_invalid_url,
    is_redirect_status,
    request_never_sent,
)
from sandfort_cli.output import (
    CliError,
)
from sandfort_cli.sanitise import (
    MAX_RELAYED_SCOPES,
    echo_url,
    endpoint_url,
    redact_reason,
    sanitise_text,
)

SANDBOXES_PATH = "/v1/sandboxes"

HTTP_UNAUTHORIZED = 401
HTTP_FORBIDDEN = 403

HTTP_SERVER_ERROR_MIN = 500
HTTP_REQUEST_TIMEOUT = 408
HTTP_TOO_MANY_REQUESTS = 429
# Answers that say "try again" like the 5xx family does.
RETRY_STATUSES = frozenset({HTTP_REQUEST_TIMEOUT, HTTP_TOO_MANY_REQUESTS})

REQUEST_ID_HEADER = "x-request-id"
STRICT_FLAG = "--require-verified"
KEY_VERIFIED = "verified"
KEY_LIMITED_SCOPE = "limited-scope"
KEY_NOT_CHECKED = "not-checked"


@dataclass(frozen=True)
class KeyCheck:
    """The outcome of a key check that did not fail the login.

    ``verified`` is the legacy json ``key_verified`` value (``True``, ``False`` or
    ``"limited-scope"``); ``status`` is the ``key_status`` string (``verified``,
    ``limited-scope`` or ``not-checked``).
    """

    note: str
    verified: bool | str
    status: str
    # Set when a check request was answered (``where`` names it); the scopes and request id are
    # the server's own (sanitised) and go into the json result of a limited-scope key.
    where: str = ""
    missing_scopes: tuple[str, ...] = ()
    request_id: str | None = None
    server_code: str | None = None
    # Missing scopes the server named beyond the relay cap (counted, not listed).
    scopes_beyond_cap: int = 0


@dataclass(frozen=True)
class ServerReply:
    """The server's error envelope (``success`` false) as far as the body carried it."""

    code: str | None
    message: str | None
    details: dict[str, Any]
    request_id: str | None


class KeyCheckError(CliError):
    """A failed key check; ``details`` (server code and request id) go into the json error."""

    def __init__(
        self,
        message: str,
        *,
        client: bool = False,
        request_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message, client=client)
        self.request_id = request_id
        self.details: dict[str, Any] = details or {}


def text_or_none(value: object) -> str | None:
    """``value`` stripped when it is a non-blank string, else ``None``."""
    return value.strip() or None if isinstance(value, str) else None


def parse_server_reply(reply: httpx.Response) -> ServerReply | None:
    """The server's error envelope in ``reply``, or ``None`` when the body is not one.

    A body counts as the server's own when it is a json object with ``"success": false`` (a proxy
    or login page is not). The ``error`` fields are optional: absent ones come back as ``None``.
    """
    try:
        body = reply.json()
    except (ValueError, RecursionError):  # not json, or nested so deeply that parsing gives up
        return None
    if not isinstance(body, dict) or body.get("success") is not False:
        return None
    error = body.get("error")
    fields: dict[str, Any] = error if isinstance(error, dict) else {}
    details = fields.get("details")
    return ServerReply(
        code=text_or_none(fields.get("code")),
        message=text_or_none(fields.get("message")),
        details=details if isinstance(details, dict) else {},
        request_id=envelope_request_id(reply, body, fields),
    )


def envelope_request_id(
    reply: httpx.Response, body: dict[str, Any], fields: dict[str, Any]
) -> str | None:
    """The request id of an error envelope: the error's own, else the envelope ``meta``'s, else
    the ``x-request-id`` header of the response."""
    meta = body.get("meta")
    meta_id = text_or_none(meta.get("request_id")) if isinstance(meta, dict) else None
    return (
        text_or_none(fields.get("request_id"))
        or meta_id
        or text_or_none(reply.headers.get(REQUEST_ID_HEADER))
    )


def missing_scopes(server: ServerReply) -> list[str]:
    """The scope names in the envelope's ``details.missing_scopes`` (``[]`` when absent)."""
    scopes = server.details.get("missing_scopes")
    if not isinstance(scopes, list):
        return []
    return [scope for scope in scopes if isinstance(scope, str) and scope.strip()]


BEYOND_CAP_FIELD = "missing_scopes_beyond_cap"


def scopes_beyond_cap(server: ServerReply) -> int:
    """The count :func:`clean_reply` stored next to the relayed scopes (``0`` when absent)."""
    count = server.details.get(BEYOND_CAP_FIELD)
    return count if isinstance(count, int) and not isinstance(count, bool) and count > 0 else 0


def beyond_cap_note(count: int) -> str:
    """``, and N more`` for the text line of the scopes (empty when nothing was cut)."""
    return f", and {count} more" if count > 0 else ""


def clean_reply(server: ServerReply | None, base_url: str, api_key: str) -> ServerReply | None:
    """``server`` with the code, message, request id and every missing scope run through
    :func:`sanitise_text`; a field left empty by it counts as absent."""
    if server is None:
        return None

    def clean(value: str | None) -> str | None:
        if value is None:
            return None
        return sanitise_text(value, base_url=base_url, api_key=api_key) or None

    details = dict(server.details)
    if "missing_scopes" in details:
        named = missing_scopes(server)
        cleaned = (clean(scope) for scope in named[:MAX_RELAYED_SCOPES])
        details["missing_scopes"] = [scope for scope in cleaned if scope]
        details[BEYOND_CAP_FIELD] = max(0, len(named) - MAX_RELAYED_SCOPES)
    else:
        details.pop(BEYOND_CAP_FIELD, None)
    return ServerReply(
        code=clean(server.code),
        message=clean(server.message),
        details=details,
        request_id=clean(server.request_id),
    )


def server_said(server: ServerReply | None, base_url: str) -> str:
    """``; the server said CODE: message`` (url secrets masked), or ``""`` without either."""
    if server is None:
        return ""
    said = ": ".join(part for part in (server.code, server.message) if part)
    return f"; the server said {redact_reason(said, base_url)}" if said else ""


def error_details(server: ServerReply | None) -> dict[str, Any]:
    """The json ``details`` of a key-check error: the server code and request id, if sent."""
    if server is None:
        return {}
    pairs = (("server_code", server.code), ("request_id", server.request_id))
    return {key: value for key, value in pairs if value}


def forbidden_check(where: str, server: ServerReply | None) -> KeyCheck:
    """The 403 outcome: limited scope for the server's own envelope, else not checked."""
    if server is None:
        return KeyCheck(
            f"api key: NOT verified; the 403 answer ({where}) did not come from the server's "
            "API (the body is not its error envelope, for example a proxy or login page); "
            "the profile was saved anyway",
            False,
            KEY_NOT_CHECKED,
            where,
        )
    scopes = missing_scopes(server)
    beyond = scopes_beyond_cap(server)
    listed = f"{', '.join(scopes)}{beyond_cap_note(beyond)}"
    missing = f"; the server reports missing scope(s): {listed}" if scopes else ""
    text = (
        f"api key: the server answered 403 ({where}); the key is probably valid but "
        f"lacks the sandbox read scope{missing}"
    )
    text += request_id_tail(text, server.request_id)
    return KeyCheck(
        text,
        KEY_LIMITED_SCOPE,
        KEY_LIMITED_SCOPE,
        where,
        tuple(scopes),
        server.request_id,
        server.code,
        beyond,
    )


def strict_advice(step: str) -> str:
    """The advice of a failed check under ``--require-verified``: ``step`` (when it is not
    just a retry), then the strict flag as the one to drop. It never names ``--verify-key`` or
    ``--no-verify``: the user did not type the first and the second cannot be combined with
    the strict flag."""
    return f"{step}, or drop {STRICT_FLAG} if saving without the key check is acceptable"


def key_check_failure(
    status_code: int,
    where: str,
    base_url: str,
    server: ServerReply | None,
    api_key: str = "",
    *,
    strict: bool = False,
) -> KeyCheckError:
    """The error for a 401 or any other unexpected answer; names the server's code, message and
    request id when its envelope parsed. A 3xx gets the redirect hint; a 5xx, 408 or 429 the
    retry advice. With ``strict`` (``--require-verified``) the advice says retry, or drop the
    strict flag, instead of ``login without --verify-key``."""
    shown = echo_url(base_url, api_key)
    full_where = where + server_said(server, base_url)
    retry_helps = status_code >= HTTP_SERVER_ERROR_MIN or status_code in RETRY_STATUSES
    if status_code == HTTP_UNAUTHORIZED:
        text = f"server {shown} rejected the api key ({full_where}); the profile was not saved"
    elif is_redirect_status(status_code):
        advice = (
            strict_advice(REDIRECT_HINT)
            if strict
            else f"{REDIRECT_HINT}, or login without --verify-key"
        )
        text = (
            f"could not verify the api key against {shown} ({full_where}); {advice}; "
            "the profile was not saved"
        )
    else:
        check_url = "check the base url (its query string is sent too)"
        if strict:
            advice = strict_advice("retry" if retry_helps else check_url)
        elif retry_helps:
            advice = "retry or login without --verify-key"
        else:
            advice = f"{check_url} or login without --verify-key"
        text = (
            f"could not verify the api key against {shown} ({full_where}); "
            f"the profile was not saved, {advice}"
        )
    request_id = server.request_id if server else None
    return KeyCheckError(
        text + request_id_tail(text, request_id),
        request_id=request_id,
        details=error_details(server),
    )


def send_key_check(base_url: str, api_key: str, *, strict: bool = False) -> httpx.Response:
    """The one authenticated ``GET /v1/sandboxes?limit=1`` (the limit is merged into the query
    already on the base url). A failed request raises :class:`KeyCheckError`."""
    shown = echo_url(base_url, api_key)
    try:
        url = httpx.URL(endpoint_url(base_url, SANDBOXES_PATH)).copy_merge_params({"limit": 1})
        return httpx.get(
            url,
            headers={"Authorization": f"Bearer {api_key}"},
            timeout=PROBE_TIMEOUT_S,
            follow_redirects=False,
        )
    except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
        reason = sanitise_text(str(exc) or type(exc).__name__, base_url=base_url, api_key=api_key)
        if is_invalid_url(exc):
            text = (
                f"could not verify the api key: base url {shown} is not a valid url ({reason}); "
                "nothing was sent, check the url"
            )
        else:
            advice = strict_advice("retry") if strict else "retry or login without --verify-key"
            text = (
                f"could not verify the api key against {shown} (GET {SANDBOXES_PATH}): {reason}; "
                f"the profile was not saved, {advice}"
            )
        failure = KeyCheckError(text, client=request_never_sent(exc))
    raise failure  # after the handler: the httpx error holds the request and its Authorization


def verify_key(base_url: str, api_key: str, *, strict: bool = False) -> KeyCheck:
    """One authenticated ``GET /v1/sandboxes?limit=1`` with the key being saved.

    A 2xx is ``verified``. A 403 whose body is the server's error envelope is ``limited-scope``
    (the key is probably valid; missing scopes are named when the envelope lists them); a 403
    that is not the envelope (a proxy page) is ``not-checked``. 401, any other status or a failed
    request raises :class:`KeyCheckError` (the login then saves nothing).
    """
    reply = send_key_check(base_url, api_key, strict=strict)
    where = f"HTTP {reply.status_code} on GET {SANDBOXES_PATH}"
    if reply.is_success:
        return KeyCheck(f"api key: verified ({where})", True, KEY_VERIFIED, where)
    server = clean_reply(parse_server_reply(reply), base_url, api_key)
    if reply.status_code == HTTP_FORBIDDEN:
        return forbidden_check(where, server)
    raise key_check_failure(reply.status_code, where, base_url, server, api_key, strict=strict)


def require_verified_failure(check: KeyCheck) -> KeyCheckError:
    """The error of ``--require-verified`` for a check that did not end ``verified``.

    The details carry ``key_status``, the missing scopes (when named), the request id and the
    server code (when the server's envelope sent them).
    """
    if check.status == KEY_LIMITED_SCOPE:
        named = ", ".join(check.missing_scopes) + beyond_cap_note(check.scopes_beyond_cap)
        scopes = f"; missing scope(s): {named}" if named else ""
        reason = (
            f"the server answered 403 ({check.where}), the key is probably valid but lacks "
            f"the sandbox read scope{scopes}"
        )
    else:
        reason = (
            f"the 403 answer ({check.where}) did not come from the server's API "
            "(the body is not its error envelope, for example a proxy or login page)"
        )
    text = (
        f"the api key was not verified: {reason}; --require-verified saves a key only "
        "after a successful check, the profile was not saved"
    )
    details: dict[str, Any] = {"key_status": check.status}
    if check.missing_scopes or check.scopes_beyond_cap:
        details["missing_scopes"] = list(check.missing_scopes)
        details[BEYOND_CAP_FIELD] = check.scopes_beyond_cap
    if check.request_id:
        details["request_id"] = check.request_id
    if check.server_code:
        details["server_code"] = check.server_code
    return KeyCheckError(
        text + request_id_tail(text, check.request_id),
        request_id=check.request_id,
        details=details,
    )

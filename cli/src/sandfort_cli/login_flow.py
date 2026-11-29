"""The steps of ``login``: credentials, the flag conflicts, the saved profile and the result
objects."""

from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn

import typer

from sandfort_cli.config import (
    API_KEY_ENV,
    save_profile,
)
from sandfort_cli.login_key import (
    KEY_FROM_STDIN_NOTE,
    KEY_PROMPT_HINT,
    key_from_stdin,
    key_without_prompt,
    no_key_message,
    no_key_source_error,
    reads_key_from_stdin,
    reject_key_stdin_conflict,
    stdin_not_text_error,
)
from sandfort_cli.login_keycheck import (
    BEYOND_CAP_FIELD,
    KEY_LIMITED_SCOPE,
    KEY_NOT_CHECKED,
    KEY_VERIFIED,
    KeyCheck,
    KeyCheckError,
    require_verified_failure,
    verify_key,
)
from sandfort_cli.login_url import probe_server, reject_bad_login_input, reject_unusable_url
from sandfort_cli.output import (
    EXIT_FAILURE,
    AppState,
    CliError,
    error_payload,
    print_json,
)
from sandfort_cli.sanitise import (
    USAGE_MESSAGE_CHARS,
    caller_key,
    echo_url,
    sanitise_text,
)

EXIT_USAGE = 2
USAGE_ERROR_CODE = "USAGE_ERROR"

KEY_NOT_VERIFIED_NOTE = (
    "api key: NOT verified (a wrong key shows on the next command; "
    "use --verify-key to check it now)"
)

USERINFO_REMOVED_NOTE = (
    "note: userinfo was removed from the saved base url (it would replace the api key "
    "as a Basic authorization header)"
)

VERIFY_FLAG_OPTIONS = {"verify_key_flag": "--verify-key", "require_verified": "--require-verified"}
# For each key-check flag, the parameters it cannot be combined with.
VERIFY_CONFLICTS = {
    "no_verify": ("verify_key_flag", "require_verified"),
    "verify_key_flag": ("no_verify",),
    "require_verified": ("no_verify",),
}


def reject_verify_conflict(ctx: typer.Context, param: typer.CallbackParam, value: bool) -> bool:
    """Eager flag callback: ``--no-verify`` with ``--verify-key`` or ``--require-verified`` is
    a usage error (exit 2).

    The flags are eager, so this runs before any prompt; the later of two in the command line
    sees the earlier one in ``ctx.params``.
    """
    if not value or param.name is None:
        return value
    for other in VERIFY_CONFLICTS.get(param.name, ()):
        if ctx.params.get(other):
            flag = VERIFY_FLAG_OPTIONS.get(other) or VERIFY_FLAG_OPTIONS[param.name]
            raise typer.BadParameter("cannot be combined with --no-verify", param_hint=flag)
    return value


def usage_error_payload(message: str) -> dict[str, Any]:
    """The json object of a usage error: code ``USAGE_ERROR``, ``"source": "client"``.

    The message is sanitised like any relayed text (the caller's own key is masked). A url
    echoed inside it is already cut on its own (:func:`echo_url`), so the cap here is wide
    enough for the reason after it to survive.
    """
    clean = sanitise_text(message, api_key=caller_key(), limit=USAGE_MESSAGE_CHARS)
    payload = error_payload(CliError(clean, client=True))
    payload["error"]["code"] = USAGE_ERROR_CODE
    return payload


def missing_option(option: str, envvar: str | None = None) -> NoReturn:
    """Report a required login option that was not given, without prompting (json mode).

    Stdout carries one ``{"error": {...}}`` usage-error object; the exit status is 2.
    """
    hint = f" (or set {envvar})" if envvar else ""
    message = f"missing option '{option}'{hint}; with --json the login does not prompt"
    print_json(usage_error_payload(message))
    raise typer.Exit(EXIT_USAGE)


def collect_credentials(
    state: AppState,
    base_url: str | None,
    api_key: str | None,
    key_file: str | None = None,
    api_key_from_flag: bool = False,
    key_stdin: bool = False,
) -> tuple[str, str]:
    """The base url and api key; a missing key is prompted for on a terminal only.

    The key comes from ``--api-key``, ``--key-file``, ``SANDFORT_API_KEY`` or
    ``SANDFORT_API_KEY_FILE`` (:func:`key_without_prompt`), or from one line of stdin with
    ``--key-stdin``. With none of them it is read from one line of stdin when stdin is not a
    terminal (a piped key) and prompted for when it is. Under ``--json`` there is no prompt:
    a terminal without a key is a json usage error (:func:`missing_option`), so stdout never
    carries a prompt. A base url that is also missing is prompted for first, so it takes the
    first stdin line and the key the next.
    """
    if base_url is None and state.json_output:
        missing_option("--base-url")
    key: str | None = None
    if key_stdin:
        reject_key_stdin_conflict(api_key, key_file, api_key_from_flag=api_key_from_flag)
    else:
        key = key_without_prompt(api_key, key_file, api_key_from_flag=api_key_from_flag)
    from_stdin = key is None and reads_key_from_stdin(key_stdin)
    if key is None and not from_stdin and state.json_output:
        missing_option("--api-key", API_KEY_ENV)
    if base_url is None:
        base_url = typer.prompt("Base url")
    if from_stdin:
        key = key_from_stdin(key_stdin)
        if key is None:
            if state.json_output:
                message = no_key_message(key_stdin)
                if not key_stdin:
                    message = f"missing option '--api-key'; {message}"
                print_json(usage_error_payload(message))
                raise typer.Exit(EXIT_USAGE)
            raise no_key_source_error(key_stdin)
        if not state.json_output:
            typer.echo(KEY_FROM_STDIN_NOTE)  # a label only: the key is never echoed
    elif key is None:
        typer.echo(KEY_PROMPT_HINT)
        try:
            key = typer.prompt("Api key", hide_input=True)
        except UnicodeError:  # stdin is not valid text: the same usage error as a malformed key
            raise stdin_not_text_error() from None
    return base_url, key


def exit_with_key_error(state: AppState, exc: KeyCheckError) -> NoReturn:
    """Fail the login with a key-check error; the json object carries its ``details``."""
    if not state.json_output:
        raise exc
    payload = error_payload(exc)
    if exc.details:
        payload["error"]["details"] = dict(exc.details)
    print_json(payload)
    raise typer.Exit(EXIT_FAILURE)


@dataclass(frozen=True)
class LoginResult:
    """What a successful login saved and reported."""

    path: Path
    notes: list[str]
    check: KeyCheck
    userinfo_removed: bool = False


def perform_login(
    base_url: str,
    api_key: str,
    *,
    no_verify: bool,
    verify_key_flag: bool,
    require_verified: bool = False,
) -> LoginResult:
    """Check the url (and, with ``verify_key_flag`` or ``require_verified``, the key), then
    save the profile.

    The scheme is written in lowercase and userinfo is removed from the saved url, so the
    stored profile is the url that was verified. With ``require_verified`` any key check that
    does not end ``verified`` fails the login and nothing is saved.
    """
    typed = reject_bad_login_input(base_url, api_key)
    key = api_key.strip()
    cleaned = reject_unusable_url(typed, key)
    shown = echo_url(cleaned, key)
    if no_verify:
        notes = [f"server {shown}: not checked (--no-verify)"]
    else:
        notes = [f"server {shown}: build {probe_server(cleaned, key, strict=require_verified)}"]
    if cleaned != typed:
        notes.append(USERINFO_REMOVED_NOTE)
    if verify_key_flag or require_verified:
        check = verify_key(cleaned, key, strict=require_verified)
        if require_verified and check.status != KEY_VERIFIED:
            raise require_verified_failure(check)
    else:
        check = KeyCheck(KEY_NOT_VERIFIED_NOTE, False, KEY_NOT_CHECKED)
    notes.append(check.note)
    return LoginResult(save_profile(cleaned, api_key), notes, check, cleaned != typed)


def login_payload(result: LoginResult) -> dict[str, Any]:
    """The json success object: the profile path and the key check outcome.

    A limited-scope key adds ``missing_scopes``, ``missing_scopes_beyond_cap`` (the number of
    missing scopes the server named beyond the relay cap, ``0`` when none) and ``request_id``;
    ``userinfo_removed`` is ``true`` (and only then present) when userinfo was removed from the
    saved base url.
    """
    payload: dict[str, Any] = {
        "profile": str(result.path),
        "key_verified": result.check.verified,
        "key_status": result.check.status,
    }
    if result.check.status == KEY_LIMITED_SCOPE:
        payload["missing_scopes"] = list(result.check.missing_scopes)
        payload[BEYOND_CAP_FIELD] = result.check.scopes_beyond_cap
        payload["request_id"] = result.check.request_id
    if result.userinfo_removed:
        payload["userinfo_removed"] = True
    return payload


def login_message(result: LoginResult) -> str:
    """The text success line; a check that was answered but not verified is not "Logged in"."""
    if result.check.status == KEY_NOT_CHECKED and result.check.where:
        return f"Profile saved to {result.path}; the api key was not verified"
    return f"Logged in; profile saved to {result.path}"

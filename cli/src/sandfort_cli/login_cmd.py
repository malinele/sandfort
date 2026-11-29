"""``login``: store the server url and api key in the local profile."""

from typing import Annotated

import typer

from sandfort_cli.config import (
    API_KEY_ENV,
)
from sandfort_cli.login_flow import (
    collect_credentials,
    exit_with_key_error,
    login_message,
    login_payload,
    perform_login,
    reject_verify_conflict,
)
from sandfort_cli.login_key import (
    KEY_FILE_OPTION,
    KEY_STDIN_OPTION,
)
from sandfort_cli.login_keycheck import KeyCheckError
from sandfort_cli.output import (
    app_state,
    cli_errors,
    render_message,
)


def login(
    ctx: typer.Context,
    base_url: Annotated[
        str | None,
        typer.Option("--base-url", help="Server base url (prompted for when omitted)."),
    ] = None,
    api_key: Annotated[
        str | None,
        typer.Option(
            "--api-key",
            envvar=API_KEY_ENV,
            help="API key (prompted for when omitted; with --json it must be given).",
        ),
    ] = None,
    key_file: Annotated[
        str | None,
        typer.Option(
            KEY_FILE_OPTION,
            metavar="PATH",
            help="Read the API key from the first line of this private file (mode 600). "
            "The key is taken from --api-key, --key-file, SANDFORT_API_KEY, "
            "SANDFORT_API_KEY_FILE, in that order, before any prompt.",
        ),
    ] = None,
    key_stdin: Annotated[
        bool,
        typer.Option(
            KEY_STDIN_OPTION,
            help="Read the API key from one line of stdin (printf '%s\\n' \"$KEY\" | "
            "sandfort login --key-stdin). Without any key source and with stdin not a "
            "terminal this is what login does anyway. Cannot be combined with --api-key "
            "or --key-file.",
        ),
    ] = False,
    no_verify: Annotated[
        bool,
        typer.Option(
            "--no-verify",
            help="Save the profile without asking the server's status endpoint first "
            "(air-gapped hosts, servers that are not up yet).",
            is_eager=True,
            callback=reject_verify_conflict,
        ),
    ] = False,
    verify_key_flag: Annotated[
        bool,
        typer.Option(
            "--verify-key",
            help="After the status check, make one authenticated GET of the sandbox list "
            "with this key; a rejected key (401) fails the login. Cannot be combined "
            "with --no-verify.",
            is_eager=True,
            callback=reject_verify_conflict,
        ),
    ] = False,
    require_verified: Annotated[
        bool,
        typer.Option(
            "--require-verified",
            help="Strict mode for bootstrap scripts: implies the key check and succeeds only "
            "when the check is answered 2xx; any other outcome (a limited-scope 403 included) "
            "exits 1 and saves nothing. Cannot be combined with --no-verify.",
            is_eager=True,
            callback=reject_verify_conflict,
        ),
    ] = False,
) -> None:
    """Store the server url and api key in the local profile (mode 600).

    The key is read from --api-key, --key-file PATH, SANDFORT_API_KEY or SANDFORT_API_KEY_FILE
    (in that order) and only then taken from stdin: with --key-stdin, or when stdin is not a
    terminal, one line of stdin is the key (``printf '%s\\n' "$KEY" | sandfort login``), and
    more than one line or none is a usage error; on a terminal the key is prompted for.

    Unless --no-verify is given, the url is checked first with one unauthenticated GET of
    /v1/status; a url that does not answer it is not saved. The key is not checked unless
    --verify-key or --require-verified is given. Userinfo in the url is never sent and is
    removed from the saved url; echoed urls hide it and mask query values and the fragment.
    Text relayed from the server is stripped of terminal escapes and control characters, cut
    to a few hundred characters, and has the api key and userinfo masked. The json result has
    key_verified (kept for compatibility) and key_status: verified, limited-scope or
    not-checked; a limited-scope key adds missing_scopes, missing_scopes_beyond_cap (a count of
    the missing scopes not listed, 0 when none) and request_id, and userinfo_removed is true
    when userinfo was removed from the saved url. An empty api key, a malformed api key
    (inner whitespace, a control or non-ASCII character), an empty base url
    or an unusable url (unsupported scheme, no host, a port that is not a number or is outside
    1-65535, whitespace or brackets that do not parse in the host, any url that cannot be
    parsed) is a usage error (exit 2): nothing is sent and nothing is saved, also with
    --no-verify.
    """
    state = app_state(ctx)
    with cli_errors():
        source = ctx.get_parameter_source("api_key")
        from_flag = source is not None and source.name == "COMMANDLINE"
        typed_url, typed_key = collect_credentials(
            state, base_url, api_key, key_file, api_key_from_flag=from_flag, key_stdin=key_stdin
        )
        try:
            result = perform_login(
                typed_url,
                typed_key,
                no_verify=no_verify,
                verify_key_flag=verify_key_flag,
                require_verified=require_verified,
            )
        except KeyCheckError as exc:
            exit_with_key_error(state, exc)
        if not state.json_output:
            for note in result.notes:
                typer.echo(note)
        render_message(state, login_message(result), login_payload(result))

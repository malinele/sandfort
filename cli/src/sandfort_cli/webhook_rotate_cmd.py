"""``sandfort webhook rotate-secret <endpoint-id>``: replace an endpoint's signing secret (B78).

Importing this module registers the command on the ``webhook`` group (``main`` imports it once,
before the application is built; ``webhooks.py`` is at its line ceiling). The new secret is
printed only with ``--json --show-secret``, exactly as ``webhook create`` does. The command
refuses (before any request) to rotate unless the secret will be shown or ``--discard-secret`` says
the operator does not want it, because the server returns the new secret only to this call.
Output without the secret shows the endpoint and ``previous_secret_expires_at``, the end of the
window in which deliveries are signed with the old secret too.
"""

from datetime import datetime
from typing import Annotated, Any

import typer
from sandfort_sdk.webhooks import MAX_ROTATION_WINDOW_S, RotatedSecret

from sandfort_cli.config import open_client
from sandfort_cli.output import (
    CliError,
    app_state,
    cli_errors,
    print_fields,
    print_json,
    reject_empty_name,
    shown,
    utc_cell,
)
from sandfort_cli.sanitise import caller_key
from sandfort_cli.webhooks import (
    ENDPOINT_METAVAR,
    HINT_ONE_ID,
    SHOW_SECRET_HELP,
    EndpointId,
    endpoint_payload,
    endpoint_row,
    webhook_app,
)

SHOW_SECRET_USAGE = "needs the global --json (sandfort --json webhook rotate-secret ...)"
SHOW_AND_DISCARD_USAGE = "cannot be combined with --discard-secret"
DISCARD_SECRET_HELP = (
    "Rotate without printing the new secret, which cannot be read again. A second rotation "
    "inside the window ends the old secret at once."
)
NOT_SENT_MESSAGE = (
    "the rotation was not sent: the server returns the new signing secret only to the rotate "
    "call, so it must be shown or discarded on purpose. To print it run: "
    "sandfort --json webhook rotate-secret <endpoint-id> --show-secret. "
    "To rotate without keeping it add --discard-secret"
)
ROTATE_SECRET_NOTE = (
    "note: the new signing secret was discarded and cannot be read again; a second rotation "
    "inside the window ends the old secret at once, so receivers that still hold only the old "
    "secret then fail"
)
EXPIRES_HELP = (
    "Seconds the old secret keeps signing next to the new one (0 to "
    f"{MAX_ROTATION_WINDOW_S}; default: the server's, one day). 0 switches at once."
)
NO_WINDOW_CELL = "-"


def _printable(rotated: RotatedSecret) -> str:
    """The secret exactly as sent; refused (never printed) unless it is printable ascii."""
    secret = rotated.secret
    if not secret or not (secret.isascii() and secret.isprintable()) or " " in secret:
        raise CliError(
            f"the secret of endpoint {shown(rotated.endpoint.id, caller_key())} was rotated, "
            "but the server sent a new secret that is not printable; it was not shown"
        )
    return secret


def _window_end(value: datetime | None) -> str | None:
    return None if value is None else value.isoformat()


def rotate_payload(rotated: RotatedSecret) -> dict[str, Any]:
    """The json object: the endpoint and the window end, without the secret."""
    ends = _window_end(rotated.previous_secret_expires_at)
    return {**endpoint_payload(rotated.endpoint), "previous_secret_expires_at": ends}


@webhook_app.command("rotate-secret")
def rotate_secret(
    ctx: typer.Context,
    endpoint_id: EndpointId,
    expires_in_s: Annotated[
        int | None,
        typer.Option(
            "--expires-in-s", min=0, max=MAX_ROTATION_WINDOW_S, metavar="SECONDS", help=EXPIRES_HELP
        ),
    ] = None,
    show_secret: Annotated[bool, typer.Option("--show-secret", help=SHOW_SECRET_HELP)] = False,
    discard_secret: Annotated[
        bool, typer.Option("--discard-secret", help=DISCARD_SECRET_HELP)
    ] = False,
) -> None:
    """Replace the signing secret; the old one keeps signing until the printed window end."""
    state = app_state(ctx)
    reject_empty_name(endpoint_id, ENDPOINT_METAVAR)
    if show_secret and discard_secret:
        raise typer.BadParameter(SHOW_AND_DISCARD_USAGE, param_hint="--show-secret")
    if show_secret and not state.json_output:
        raise typer.BadParameter(SHOW_SECRET_USAGE, param_hint="--show-secret")
    window = {} if expires_in_s is None else {"expires_in_s": expires_in_s}
    if not (show_secret or discard_secret):
        with cli_errors():
            raise CliError(NOT_SENT_MESSAGE, client=True)
    with cli_errors(hint=HINT_ONE_ID), open_client() as client:
        rotated = client.webhooks.rotate_secret(endpoint_id, **window)
        if show_secret:
            print_json({**rotate_payload(rotated), "secret": _printable(rotated)})
            return
        if state.json_output:
            print_json(rotate_payload(rotated))
        else:
            names = ("id", "url", "enabled", "event_types", "failure_count", "created_at")
            fields = dict(zip(names, endpoint_row(rotated.endpoint), strict=True))
            ends = utc_cell(rotated.previous_secret_expires_at) or NO_WINDOW_CELL
            print_fields("webhook endpoint", {**fields, "previous_secret_expires_at": ends})
        typer.echo(ROTATE_SECRET_NOTE, err=True)

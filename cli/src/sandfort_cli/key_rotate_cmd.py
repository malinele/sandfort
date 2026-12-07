"""``sandfort key rotate <id>``: mint a copy of an API key, then revoke the old one (B85).

The command is registered on the ``key`` group by :func:`register_rotate` (called from
``keys.py``). It reaches back into ``keys.py`` for the shared key views only inside the
command, so the two modules never import each other while loading.
"""

import warnings
from datetime import timedelta
from typing import Annotated, Any

import typer
from sandfort_sdk.api_keys import CreatedApiKey, DependantKeysWarning, KeyRotationError

from sandfort_cli.config import open_client
from sandfort_cli.output import (
    CliError,
    app_state,
    cli_errors,
    print_json,
    reject_empty_name,
)
from sandfort_cli.sandbox_common import parse_whole_number

KEY_ID_METAVAR = "<key-id>"
NAME_METAVAR = "<name>"
# Bounds --expires-in-days so that the expiry date cannot overflow.
MAX_EXPIRES_IN_DAYS = 36500


def _dependants_note(old_id: str, warning: DependantKeysWarning) -> None:
    """On stderr: the live keys the old key minted, which a plain revoke left alive."""
    from sandfort_cli.keys import _cell

    ids = [_cell(dependant) for dependant in warning.dependants]
    head = f"note: {len(ids)} live key(s) minted by {_cell(old_id)} were not revoked:"
    typer.echo(f"{head} {' '.join(ids)}", err=True)
    typer.echo(f"revoke them with: sandfort key revoke {' '.join(ids)}", err=True)


def _rotate(
    ctx: typer.Context,
    key_id: Annotated[
        str, typer.Argument(metavar=KEY_ID_METAVAR, help="Id of the key to replace.")
    ],
    name: Annotated[
        str | None,
        typer.Option("--name", metavar=NAME_METAVAR, help="Name of the new key (default: same)."),
    ] = None,
    expires_in_days_text: Annotated[
        str | None,
        typer.Option(
            "--expires-in-days",
            metavar="INTEGER",
            help="The new key expires this many days from now (default: the old key's lifetime, "
            "or never when the old key never expired).",
        ),
    ] = None,
    no_expiry: Annotated[
        bool,
        typer.Option("--no-expiry", help="The new key never expires, even if the old key did."),
    ] = False,
) -> None:
    """Replace an API key: mint a copy with the same scopes and limits, then revoke the old one.

    The new secret is printed once and cannot be read back. Run it with an admin key that is
    not the key being rotated. The old key is revoked without cascade, so keys it minted keep
    working and a note lists them. A revoked, expired or platform-admin key is refused.
    """
    from sandfort_cli.keys import SECRET_WARNING, key_payload

    json_output = app_state(ctx).json_output
    reject_empty_name(key_id, KEY_ID_METAVAR)
    if name is not None:
        reject_empty_name(name, NAME_METAVAR)
    if no_expiry and expires_in_days_text is not None:
        raise typer.BadParameter("--no-expiry cannot be used with --expires-in-days")
    days = (
        None
        if expires_in_days_text is None
        else parse_whole_number(expires_in_days_text, "--expires-in-days", high=MAX_EXPIRES_IN_DAYS)
    )
    expires_in = None if days is None else timedelta(days=days)
    stranded: list[CreatedApiKey] = []  # the new key when its old key could not be revoked

    def extras() -> dict[str, Any]:
        return {"new_key": key_payload(stranded[0])} if stranded and json_output else {}

    with cli_errors(extras=extras), open_client() as client:
        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            try:
                created = client.rotate_api_key(
                    key_id, name=name, expires_in=expires_in, no_expiry=no_expiry
                )
            except ValueError as exc:  # self-rotation, a revoked or expired key, a bad name
                raise CliError(str(exc), client=True) from None
            except KeyRotationError as exc:
                stranded.append(exc.new_key)
                if not json_output:  # the secret must not be lost with the failed revoke
                    typer.echo(exc.new_key.key)
                    typer.echo(SECRET_WARNING, err=True)
                raise
    if json_output:
        print_json(key_payload(created))
    else:
        typer.echo(created.key)
        typer.echo(SECRET_WARNING, err=True)
    for item in seen:
        if isinstance(item.message, DependantKeysWarning):
            _dependants_note(key_id, item.message)
        else:  # not ours: show it as it would have been
            warnings.warn_explicit(item.message, item.category, item.filename, item.lineno)


def register_rotate(key_app: typer.Typer) -> None:
    """Add the ``rotate`` command to the ``key`` group."""
    key_app.command("rotate")(_rotate)

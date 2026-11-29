"""``sandbox brief``: print the briefing for the agent that works in a sandbox (backlog B54).

Importing this module registers the command on the ``sandbox`` group (``main`` imports it once,
before the application is built). The text comes from :func:`sandfort_sdk.briefing.build_briefing`,
which reads only the isolation tier, the network policy and the resources of the sandbox record.
"""

import typer
from sandfort_sdk.briefing import build_briefing

from sandfort_cli.config import open_client
from sandfort_cli.output import app_state, print_json, reject_empty_name, shown
from sandfort_cli.refs import resolve_sandbox_id
from sandfort_cli.sandboxes import SANDBOX_METAVAR, SandboxId, ref_errors, sandbox_app
from sandfort_cli.sanitise import caller_key


@sandbox_app.command("brief")
def brief(ctx: typer.Context, sandbox_id: SandboxId) -> None:
    """Print a short briefing for an agent that works in the sandbox.

    The text names the isolation tier, lists the resource and network limits, gives a few
    rules and ends with stop and report. It changes only what the agent knows. It does not
    enforce anything: the boundary allows what it allowed before.
    """
    reject_empty_name(sandbox_id, SANDBOX_METAVAR)
    with ref_errors(), open_client() as client:
        info = client.get(resolve_sandbox_id(client, sandbox_id)).info
    text = build_briefing(info)
    if app_state(ctx).json_output:
        print_json({"id": shown(info.id, caller_key()), "briefing": text})
        return
    typer.echo(text)

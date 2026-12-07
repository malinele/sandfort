"""``sandbox egress``: replace or show the egress allowlist of a sandbox.

Importing this module registers the ``egress`` group on the ``sandbox`` group (``main`` imports
it once, before the application is built).
"""

from typing import Annotated, Any

import typer
from sandfort_sdk import Client, EgressTlsRule, SandboxInfo
from sandfort_sdk._requests import sandbox_path
from sandfort_sdk.egress_tls import rules_payload

from sandfort_cli.config import open_client
from sandfort_cli.egress_tls_spec import OPTION as TLS_OPTION
from sandfort_cli.egress_tls_spec import EgressTlsHostOption, parse_egress_tls_hosts
from sandfort_cli.output import (
    AppState,
    app_state,
    clean_strings,
    print_fields,
    print_json,
    reject_empty_name,
    reject_empty_options,
    shown,
)
from sandfort_cli.refs import resolve_sandbox_id
from sandfort_cli.sandboxes import (
    JSON_ERROR_EPILOG,
    SANDBOX_METAVAR,
    SandboxId,
    ref_errors,
    sandbox_app,
)
from sandfort_cli.sanitise import caller_key

EXACTLY_ONE = "pass exactly one of --allow and --deny-all"
NO_TLS_OPTION = "--no-egress-tls-hosts"
NO_TLS_WITH_RULES = f"{NO_TLS_OPTION} removes every TLS rule, do not combine it with {TLS_OPTION}"
DENY_ALL_WITH_RULES = (
    f"{TLS_OPTION} needs its host in the allowlist, and --deny-all leaves none: "
    f"drop the rule with {NO_TLS_OPTION} instead"
)
NO_ALLOWLIST = "no allowlist"
BLOCKED = "empty, all connections blocked"

egress_app = typer.Typer(
    name="egress",
    help="Manage the egress allowlist.",
    epilog=JSON_ERROR_EPILOG,
    no_args_is_help=True,
)
sandbox_app.add_typer(egress_app)


def egress_payload(info: SandboxInfo) -> dict[str, Any]:
    """The ``--json`` view: id, allowlist (null when the sandbox has none) and generation."""
    allowlist = None if info.egress_allowlist is None else list(info.egress_allowlist)
    payload = {
        "id": info.id,
        "egress_allowlist": allowlist,
        "egress_policy_generation": info.egress_policy_generation,
    }
    cleaned: dict[str, Any] = clean_strings(payload, caller_key())
    return cleaned


def render_egress(state: AppState, info: SandboxInfo) -> None:
    """The allowlist and its generation, as a table or as one json object."""
    if state.json_output:
        print_json(egress_payload(info))
        return
    key = caller_key()
    if info.egress_allowlist is None:
        allowlist = NO_ALLOWLIST
    elif not info.egress_allowlist:
        allowlist = BLOCKED
    else:
        allowlist = "\n".join(shown(entry, key) for entry in info.egress_allowlist)
    fields = {
        "id": info.id,
        "egress_allowlist": allowlist,
        "egress_policy_generation": str(info.egress_policy_generation),
    }
    print_fields("egress", fields, folded=("egress_allowlist",))


def patch_egress(
    client: Client,
    sandbox_id: str,
    entries: list[str] | None,
    rules: tuple[EgressTlsRule, ...] | None,
) -> SandboxInfo:
    """Send the allowlist and/or the TLS rules (``()`` clears the rules) and return the sandbox.

    One field goes through the SDK helper. Both go in a single PATCH, because the server checks
    the stored rules against the new allowlist in the same request. The SDK has no helper for
    both at once, so that case uses the client's transport the way ``sandfort_sdk.egress`` does.
    """
    if rules is None and entries is not None:
        return client.set_egress_allowlist(sandbox_id, entries).info
    if entries is None and rules is not None:
        return client.set_egress_tls(sandbox_id, rules).info
    body = {"egress_allowlist": entries, "egress_tls": rules_payload(rules or ())}
    transport = client._transport  # noqa: SLF001 (no public combined call in the SDK yet)
    reply = transport.request("PATCH", sandbox_path(sandbox_id), json=body)
    return SandboxInfo.from_payload(reply.data)


@egress_app.command("set")
def egress_set(
    ctx: typer.Context,
    sandbox_id: SandboxId,
    allow: Annotated[
        list[str] | None,
        typer.Option("--allow", metavar="ENTRY", help="Allow this host or CIDR (repeatable)."),
    ] = None,
    deny_all: Annotated[
        bool, typer.Option("--deny-all", help="Block every outbound connection.")
    ] = False,
    egress_tls_host: EgressTlsHostOption = None,
    no_egress_tls_hosts: Annotated[
        bool,
        typer.Option(NO_TLS_OPTION, help="Remove every TLS rule (may be combined with --allow)."),
    ] = False,
) -> None:
    """Replace the egress allowlist.

    The server stores the list at once and the egress proxy applies it within its cache window.
    --egress-tls-host and --no-egress-tls-hosts replace the TLS rules as well.
    --allow with --egress-tls-host (or with --no-egress-tls-hosts) sends both changes in one
    request, so the server checks the new allowlist against the new rules together. Every rule
    host must be an entry of the allowlist, so a sandbox that has TLS rules cannot take
    --deny-all until its rules are removed: pass --deny-all --no-egress-tls-hosts. Either flag
    alone changes the TLS rules and leaves the allowlist as it is.
    """
    reject_empty_name(sandbox_id, SANDBOX_METAVAR)
    reject_empty_options(allow, "--allow")
    rules = parse_egress_tls_hosts(egress_tls_host)
    if rules is not None and no_egress_tls_hosts:
        raise typer.BadParameter(NO_TLS_WITH_RULES)
    if allow and deny_all:
        raise typer.BadParameter(EXACTLY_ONE)
    if rules is not None and deny_all:
        raise typer.BadParameter(DENY_ALL_WITH_RULES)
    tls_change = () if no_egress_tls_hosts else rules
    if not allow and not deny_all and tls_change is None:
        raise typer.BadParameter(EXACTLY_ONE)
    entries = [] if deny_all else (list(allow) if allow else None)
    with ref_errors(), open_client() as client:
        sandbox = resolve_sandbox_id(client, sandbox_id)
        render_egress(app_state(ctx), patch_egress(client, sandbox, entries, tls_change))


@egress_app.command("show")
def egress_show(ctx: typer.Context, sandbox_id: SandboxId) -> None:
    """Show the egress allowlist."""
    reject_empty_name(sandbox_id, SANDBOX_METAVAR)
    with ref_errors(), open_client() as client:
        sandbox = client.get(resolve_sandbox_id(client, sandbox_id))
        render_egress(app_state(ctx), sandbox.info)

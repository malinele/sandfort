"""``sandbox list``, ``get``, ``isolation``, ``stop``, ``start``, ``reset`` and ``rm`` (with the
hidden aliases ``ls`` and ``delete``)."""

from enum import StrEnum
from typing import Annotated, Any

import typer
from sandfort_sdk import (
    SANDBOX_STOP_CAUSE_AUTO_STOP,
    SANDBOX_STOP_CAUSE_CONTAINER_EXITED,
    SANDBOX_STOP_CAUSE_OOM_KILLED,
    SANDBOX_STOP_CAUSE_REQUESTED,
    SANDBOX_STOP_CAUSE_UNKNOWN,
    Client,
    SandboxInfo,
    SandfortSDKError,
    StopCause,
    is_known_stop_cause,
)

from sandfort_cli.config import (
    open_client,
)
from sandfort_cli.create_helpers import WAIT_HELP, parse_wait_timeout
from sandfort_cli.output import (
    CliError,
    app_state,
    cli_errors,
    is_blank,
    print_json,
    reject_empty_name,
    reject_empty_option,
    render_isolation,
    render_sandboxes,
    sandbox_payload,
    shown,
)
from sandfort_cli.refs import resolve_live_sandbox_id, resolve_sandbox_id
from sandfort_cli.sandbox_common import (
    SANDBOX_METAVAR,
    SandboxId,
    echo_value,
    parse_pairs,
    ref_errors,
    sandbox_app,
    single_value,
)
from sandfort_cli.sandbox_view import render_sandbox
from sandfort_cli.sanitise import (
    caller_key,
)


class ListOrder(StrEnum):
    """The orders ``sandbox list --order`` accepts (by creation time)."""

    ASC = "asc"
    DESC = "desc"


STOP_CAUSE_OPTION = "--stop-cause"
STOP_CAUSES = (
    SANDBOX_STOP_CAUSE_REQUESTED,
    SANDBOX_STOP_CAUSE_AUTO_STOP,
    SANDBOX_STOP_CAUSE_CONTAINER_EXITED,
    SANDBOX_STOP_CAUSE_OOM_KILLED,
    SANDBOX_STOP_CAUSE_UNKNOWN,
)
STOP_CAUSE_METAVAR = "CAUSE"


def check_stop_cause(value: str | None) -> StopCause | None:
    """``--stop-cause`` checked against the SDK's five values (exit 2 before any request).

    ``None`` (not given) passes. A blank or unknown value is a usage error that names the
    accepted values.
    """
    if value is None:
        return None
    if is_known_stop_cause(value):
        return value
    raise typer.BadParameter(
        f"{stop_cause_reason(value)}; expected one of: {', '.join(STOP_CAUSES)}",
        param_hint=STOP_CAUSE_OPTION,
    )


def stop_cause_reason(value: str) -> str:
    """Why ``value`` is not a stop cause; a hint when whitespace or letter case is the fault."""
    if is_blank(value):
        return "must not be empty"
    if value != value.strip() and is_known_stop_cause(value.strip()):
        return "unknown stop cause: surrounding whitespace is not allowed"
    unknown = f"unknown stop cause {echo_value(value)}"
    return f"{unknown}: values are lowercase" if is_known_stop_cause(value.lower()) else unknown


@sandbox_app.command("list")
def list_sandboxes(
    ctx: typer.Context,
    state_values: Annotated[
        list[str] | None, typer.Option("--state", help="Only sandboxes in this state.")
    ] = None,
    label: Annotated[
        list[str] | None,
        typer.Option("--label", "-l", help="Only sandboxes with label KEY=VALUE (repeatable)."),
    ] = None,
    show_all: Annotated[
        bool,
        typer.Option("--all", help="Include destroyed sandboxes (tombstones, hidden by default)."),
    ] = False,
    order_values: Annotated[
        list[ListOrder] | None,
        typer.Option("--order", help="asc or desc (newest first); the server default if unset."),
    ] = None,
    stop_cause_values: Annotated[
        list[str] | None,
        typer.Option(
            STOP_CAUSE_OPTION,
            metavar=STOP_CAUSE_METAVAR,
            help="Only sandboxes stopped for this cause (the five values are listed below).",
        ),
    ] = None,
) -> None:
    """List sandboxes.

    Destroyed sandboxes are hidden unless --all or --state destroyed is given.
    --stop-cause keeps only the sandboxes that stopped for that cause.
    --state, --order and --stop-cause take one value each; --label may be repeated.

    The REASON column shows the error code and reason of a failed sandbox.
    For a stopped sandbox it shows the stop_cause.
    The five values, which are also the ones --stop-cause accepts:

    requested, auto_stop, container_exited, oom_killed, unknown
    """
    state = single_value(state_values, "--state")
    order = single_value(order_values, "--order")
    cause = check_stop_cause(single_value(stop_cause_values, STOP_CAUSE_OPTION))
    reject_empty_option(state, "--state")
    labels = parse_pairs(label, "label")
    with cli_errors():
        with open_client() as client:
            sandboxes = client.iter_sandboxes(
                state=state, labels=labels, include_destroyed=show_all,
                order=None if order is None else order.value, stop_cause=cause,
            )  # fmt: skip
            render_sandboxes(app_state(ctx), [sandbox.info for sandbox in sandboxes])


# `sandbox ls`: the same command as `list`, hidden from --help.
sandbox_app.command("ls", hidden=True)(list_sandboxes)


@sandbox_app.command("get")
def get(ctx: typer.Context, sandbox_id: SandboxId) -> None:
    """Show one sandbox.

    A stopped sandbox has a stop_cause row (why it stopped: requested, auto_stop,
    container_exited, oom_killed, unknown), the value the REASON column of `sandbox list`
    shows; a failed one has error_code and error_reason rows.
    """
    reject_empty_name(sandbox_id, SANDBOX_METAVAR)
    with ref_errors(), open_client() as client:
        render_sandbox(app_state(ctx), client.get(resolve_sandbox_id(client, sandbox_id)).info)


@sandbox_app.command("isolation")
def isolation_tiers(ctx: typer.Context) -> None:
    """Show the default isolation tier and the tiers this server offers."""
    with cli_errors(), open_client() as client:
        render_isolation(app_state(ctx), client.isolation())


@sandbox_app.command("stop")
def stop(ctx: typer.Context, sandbox_id: SandboxId) -> None:
    """Stop a sandbox."""
    reject_empty_name(sandbox_id, SANDBOX_METAVAR)
    with ref_errors(), open_client() as client:
        render_sandbox(app_state(ctx), client.stop(resolve_sandbox_id(client, sandbox_id)).info)


def _start(client: Client, sandbox_id: str, wait: bool, wait_timeout: float | None) -> SandboxInfo:
    """Start; with ``wait``, the SDK blocks until started under one deadline (``wait_timeout``
    seconds, the SDK's default if None) that also covers the start request."""
    return client.start(sandbox_id, wait=wait, wait_timeout_s=wait_timeout).info


@sandbox_app.command("start")
def start(
    ctx: typer.Context,
    sandbox_id: SandboxId,
    wait: Annotated[bool, typer.Option("--wait", help="Block until started.")] = False,
    wait_timeout_text: Annotated[
        str | None, typer.Option("--wait-timeout", metavar="SECONDS", help=WAIT_HELP)
    ] = None,
) -> None:
    """Start a stopped sandbox."""
    reject_empty_name(sandbox_id, SANDBOX_METAVAR)
    wait_timeout = parse_wait_timeout(wait, wait_timeout_text)
    with ref_errors(), open_client() as client:
        info = _start(client, resolve_sandbox_id(client, sandbox_id), wait, wait_timeout)
        render_sandbox(app_state(ctx), info)


@sandbox_app.command("reset")
def reset(ctx: typer.Context, sandbox_id: SandboxId) -> None:
    """Replace a sandbox's container with a fresh one (same id, spec and volumes)."""
    reject_empty_name(sandbox_id, SANDBOX_METAVAR)
    with ref_errors(), open_client() as client:
        sandbox = client.get(resolve_sandbox_id(client, sandbox_id))
        render_sandbox(app_state(ctx), sandbox.reset().info)


def _delete_one(client: Client, ref: str, if_exists: bool) -> SandboxInfo | None:
    """Delete ``ref``; ``None`` when ``if_exists`` and the sandbox was already gone.

    "Already gone" is decided before the delete call; whatever the delete answers afterwards
    (deleting, destroying or destroyed) counts as a delete.
    """
    if not if_exists:
        return client.delete(resolve_sandbox_id(client, ref)).info
    sandbox_id = resolve_live_sandbox_id(client, ref)
    if sandbox_id is None:
        typer.echo(f"{ref}: not found, skipped", err=True)
        return None
    return client.delete(sandbox_id).info


def _rm_payloads(refs: list[str], results: list[SandboxInfo | None]) -> list[dict[str, Any]]:
    """One json object per processed ref: the sandbox, or ``{"ref": ..., "skipped": ...}``."""
    return [
        {"ref": ref, "skipped": "not_found"} if info is None else sandbox_payload(info)
        for ref, info in zip(refs, results, strict=False)
    ]


@sandbox_app.command("rm")
def rm(
    ctx: typer.Context,
    refs: Annotated[
        list[str],
        typer.Argument(metavar="<sandbox>...", help="Sandbox ids or names, deleted in order."),
    ],
    if_exists: Annotated[
        bool,
        typer.Option(
            "--if-exists",
            help="Skip a sandbox that does not exist or is already destroyed (note on stderr, "
            "exit code unchanged). Other errors still fail.",
        ),
    ] = False,
) -> None:
    """Delete sandboxes; prints one id per line (--json: the sandbox object, or a list).

    With --json every processed ref is reported, also when a later ref fails: then ONE document
    holds the error and the processed refs ({"error": {...}, "processed": [...]}). A skipped
    ref is {"ref": ..., "skipped": "not_found"}.
    """
    json_output = app_state(ctx).json_output
    for ref in refs:
        reject_empty_name(ref, SANDBOX_METAVAR)
    results: list[SandboxInfo | None] = []

    def processed() -> dict[str, Any]:
        return {"processed": _rm_payloads(refs, results)} if results else {}

    with ref_errors(extras=processed), open_client() as client:
        reported = False
        try:
            for ref in refs:
                info = _delete_one(client, ref, if_exists)
                results.append(info)
                if info is not None and not json_output:
                    typer.echo(shown(info.id, caller_key()))
        except (SandfortSDKError, CliError):
            # ``ref_errors`` prints the ONE document: the error with the processed refs.
            reported = True
            raise
        finally:
            # Success, or a failure nobody else reports (an unexpected exception, an
            # interrupt): the processed refs are still printed as json.
            if json_output and results and not reported:
                payloads = _rm_payloads(refs, results)
                print_json(payloads[0] if len(refs) == 1 else payloads)


# `sandbox delete`: the same command as `rm` (arguments, options, output), hidden from --help.
sandbox_app.command("delete", hidden=True)(rm)

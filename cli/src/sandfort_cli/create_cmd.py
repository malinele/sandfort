"""``sandbox create``."""

from enum import StrEnum
from typing import Annotated, Any

import typer
from sandfort_sdk import (
    ApiError,
    SandboxFailedError,
)

from sandfort_cli.config import (
    open_client,
)
from sandfort_cli.create_helpers import (
    ERROR_STATE,
    WAIT_HELP,
    build_resources,
    parse_wait_timeout,
    quiet_name_check,
    report_immediate_error,
    settle_failed_start,
)
from sandfort_cli.egress_tls_spec import EgressTlsHostOption, parse_egress_tls_hosts
from sandfort_cli.mounts import (
    MOUNT_HELP,
    name_mount_option,
)
from sandfort_cli.output import (
    app_state,
    cli_errors,
    reject_empty_name,
    reject_empty_option,
    reject_empty_options,
)
from sandfort_cli.sandbox_common import (
    INTEGER_METAVAR,
    NAME_METAVAR,
    parse_mount,
    parse_optional_whole_number,
    parse_pairs,
    sandbox_app,
)
from sandfort_cli.sandbox_view import render_sandbox
from sandfort_cli.volume_refs import MOUNT_OPTION, resolve_volume_refs


class IsolationTier(StrEnum):
    """The tiers ``--isolation`` accepts; the server decides which of them it offers."""

    CONTAINER = "container"
    GVISOR = "gvisor"
    MICROVM = "microvm"


@sandbox_app.command("create")
def create(
    ctx: typer.Context,
    name: Annotated[str, typer.Argument(metavar=NAME_METAVAR, help="Sandbox name.")],
    snapshot: Annotated[
        str | None, typer.Option("--snapshot", "-s", help="Snapshot image to start from.")
    ] = None,
    wait: Annotated[bool, typer.Option("--wait", help="Block until started.")] = False,
    wait_timeout_text: Annotated[
        str | None, typer.Option("--wait-timeout", metavar="SECONDS", help=WAIT_HELP)
    ] = None,
    keep_on_failure: Annotated[
        bool,
        typer.Option(
            "--keep-on-failure",
            help="With --wait: keep a sandbox whose start ends in the error state for "
            "inspection (default: it is deleted before the error is reported).",
        ),
    ] = False,
    mount: Annotated[
        list[str] | None,
        typer.Option(MOUNT_OPTION, "-m", help=MOUNT_HELP),
    ] = None,
    egress: Annotated[
        list[str] | None,
        typer.Option(
            "--egress",
            help="Restrict outbound traffic to this host through the egress proxy (repeatable).",
        ),
    ] = None,
    egress_tls_host: EgressTlsHostOption = None,
    block_network: Annotated[
        bool | None,
        typer.Option(
            "--block-network/--no-block-network",
            help="Block all outbound network traffic, or explicitly keep it open "
            "(default: the server's setting).",
        ),
    ] = None,
    auto_stop_text: Annotated[
        str | None,
        typer.Option(
            "--auto-stop",
            metavar=INTEGER_METAVAR,
            help="Stop the sandbox after this many idle minutes.",
        ),
    ] = None,
    auto_delete_text: Annotated[
        str | None,
        typer.Option(
            "--auto-delete",
            metavar=INTEGER_METAVAR,
            help="Delete the sandbox this many minutes after it stops "
            "(negative: never, 0: once stopped, on the next sweep, within about a minute).",
        ),
    ] = None,
    env: Annotated[
        list[str] | None,
        typer.Option("--env", "-e", help="Environment variable as KEY=VALUE (repeatable)."),
    ] = None,
    label: Annotated[
        list[str] | None,
        typer.Option("--label", "-l", help="Label as KEY=VALUE (repeatable)."),
    ] = None,
    cpu_text: Annotated[
        str | None,
        typer.Option("--cpu-millicores", metavar=INTEGER_METAVAR, help="CPU in millicores."),
    ] = None,
    memory_text: Annotated[
        str | None, typer.Option("--memory-mib", metavar=INTEGER_METAVAR, help="Memory in MiB.")
    ] = None,
    disk_text: Annotated[
        str | None, typer.Option("--disk-gib", metavar=INTEGER_METAVAR, help="Disk in GiB.")
    ] = None,
    isolation: Annotated[
        IsolationTier | None,
        typer.Option(
            "--isolation",
            help="Isolation tier to run on (default: the server's; see 'sandbox isolation').",
        ),
    ] = None,
    inherit_resources: Annotated[
        bool,
        typer.Option(
            "--inherit-resources",
            help="Fill resource fields you leave out from the snapshot's recorded resources.",
        ),
    ] = False,
    snapshot_only: Annotated[
        bool,
        typer.Option(
            "--snapshot-only",
            help="Answer 404 when --snapshot is a name no snapshot has, instead of an image pull.",
        ),
    ] = False,
) -> None:
    """Create a sandbox."""
    reject_empty_name(name, NAME_METAVAR)
    reject_empty_option(snapshot, "--snapshot")
    reject_empty_options(egress, "--egress")
    egress_tls = parse_egress_tls_hosts(egress_tls_host)
    mounts = [parse_mount(value) for value in mount] if mount else None
    auto_stop = parse_optional_whole_number(auto_stop_text, "--auto-stop")
    auto_delete = parse_optional_whole_number(auto_delete_text, "--auto-delete")
    cpu_millicores = parse_optional_whole_number(cpu_text, "--cpu-millicores")
    memory_mib = parse_optional_whole_number(memory_text, "--memory-mib")
    disk_gib = parse_optional_whole_number(disk_text, "--disk-gib")
    wait_timeout = parse_wait_timeout(wait, wait_timeout_text)
    env_vars = parse_pairs(env, "env")
    labels = parse_pairs(label, "label")
    with cli_errors():
        egress_allowlist = list(egress) if egress else None
        resources = build_resources(cpu_millicores, memory_mib, disk_gib)
        timeout_args: dict[str, Any] = {}
        if wait_timeout is not None:
            timeout_args["wait_timeout_s"] = wait_timeout
        with open_client() as client, quiet_name_check():
            if mounts:
                mounts = resolve_volume_refs(client, mounts)
            try:
                sandbox = client.create_sandbox(
                    name=name,
                    snapshot=snapshot,
                    wait=wait,
                    delete_on_failure=not keep_on_failure,
                    **timeout_args,
                    mounts=mounts,
                    egress_allowlist=egress_allowlist,
                    egress_tls=egress_tls,
                    block_network=block_network,
                    auto_stop_minutes=auto_stop,
                    auto_delete_minutes=auto_delete,
                    env=env_vars,
                    labels=labels,
                    resources=resources,
                    isolation=None if isolation is None else isolation.value,
                    inherit_resources=inherit_resources,
                    snapshot_only=snapshot_only,
                )
            except SandboxFailedError as failed:
                settled = settle_failed_start(client, failed, keep=keep_on_failure)
                raise settled from None  # its str() and the text line end with the request id
            except ApiError as refused:
                raise name_mount_option(refused, mount or []) from None
            if not wait and sandbox.info.state == ERROR_STATE:
                report_immediate_error(app_state(ctx), sandbox.info, sandbox.request_id)
            render_sandbox(app_state(ctx), sandbox.info)

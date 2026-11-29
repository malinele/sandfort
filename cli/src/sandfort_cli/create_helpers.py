"""Helpers of ``sandbox create`` and ``sandbox start``: resources, wait timeout, failed-start
cleanup and the quiet name pre-check."""

import logging
import math
from collections.abc import Iterator
from contextlib import contextmanager

import typer
from sandfort_sdk import (
    Client,
    Resources,
    SandboxFailedError,
    SandboxInfo,
    SandfortSDKError,
)
from sandfort_sdk.exceptions import TransportError

from sandfort_cli.number_parsing import (
    parse_plain_decimal,
    whole_number_hints,
)
from sandfort_cli.output import (
    EXIT_FAILURE,
    AppState,
    clean_hint,
    describe_error,
    error_payload,
    print_json,
)

ERROR_STATE = "error"

WAIT_HELP = "With --wait: give up after this many seconds (must be > 0; default: the SDK's)."


def build_resources(
    cpu_millicores: int | None, memory_mib: int | None, disk_gib: int | None
) -> Resources | None:
    """``Resources`` with SDK defaults for the unset values; ``None`` when none was given."""
    if cpu_millicores is None and memory_mib is None and disk_gib is None:
        return None
    defaults = Resources()
    return Resources(
        cpu_millicores=defaults.cpu_millicores if cpu_millicores is None else cpu_millicores,
        memory_mib=defaults.memory_mib if memory_mib is None else memory_mib,
        disk_gib=defaults.disk_gib if disk_gib is None else disk_gib,
    )


def report_immediate_error(
    state: AppState, info: SandboxInfo, request_id: str | None = None
) -> None:
    """Report a create (without ``--wait``) whose reply is already in state ``error``; exit 1.

    The failure line is the one the ``--wait`` path prints; the hint names ``--wait`` and
    ``sandbox rm``. With ``--json`` the error object (with ``error.hint``) goes to stdout.
    ``request_id`` is the create reply's (``Sandbox.request_id``); the failure carries it.
    """
    reason = f": {info.error_reason}" if info.error_reason else ""
    failed = SandboxFailedError(
        f"sandbox {info.id} is {info.state}{reason}",
        sandbox_id=info.id,
        state=info.state,
        request_id=request_id,
        error_reason=info.error_reason,
        error_code=info.error_code,
    )
    hint = (
        "the sandbox was kept; repeat the create with --wait to have it deleted on failure, "
        f"or delete it with: sandfort sandbox rm {info.id}"
    )
    if state.json_output:
        print_json(error_payload(failed, hint))
    else:
        typer.echo(f"error: {describe_error(failed)}", err=True)
        typer.echo(clean_hint(hint), err=True)
    raise typer.Exit(EXIT_FAILURE)


FAILED_START_STATES = frozenset({ERROR_STATE, "start_failed"})
DELETE_REASON_CHARS = 120


def with_note(failed: SandboxFailedError, note: str) -> SandboxFailedError:
    """``failed`` with ``(<note>)`` after its message; every other field is kept."""
    return type(failed)(
        f"{failed.message} ({note})",
        sandbox_id=failed.sandbox_id,
        state=failed.state,
        request_id=failed.request_id,
        error_reason=failed.error_reason,
        deleted=failed.deleted,
        error_code=failed.error_code,
    )


def delete_refusal(exc: SandfortSDKError) -> str:
    """Why a delete failed, as a short phrase (the server's message when it sent one)."""
    text = str(getattr(exc, "message", None) or exc).strip() or type(exc).__name__
    return text[:DELETE_REASON_CHARS]


def settle_failed_start(
    client: Client, failed: SandboxFailedError, *, keep: bool
) -> SandboxFailedError:
    """Mirror the SDK for a ``create --wait`` that ended in a failed start.

    A sandbox in the ``error`` (or ``start_failed``) state is deleted unless ``keep`` is set or
    the SDK already deleted it; the returned error says whether it was deleted or kept, and why
    (``--keep-on-failure`` or the refused delete), with the ``sandbox rm`` command to remove it.
    The id, state, reason, code and request id stay on the error, so ``--json`` carries them.
    """
    if failed.deleted or failed.state not in FAILED_START_STATES:
        return failed
    remove = f"delete it with: sandfort sandbox rm {failed.sandbox_id}"
    if keep:
        return with_note(failed, f"the failed sandbox was kept (--keep-on-failure); {remove}")
    try:
        client.delete(failed.sandbox_id)
    except SandfortSDKError as exc:
        why = f"the failed sandbox was kept: it could not be deleted ({delete_refusal(exc)})"
        return with_note(failed, f"{why}; {remove}")
    return failed.as_deleted()


WAIT_TIMEOUT_RANGE = "must be a finite number greater than 0"


def parse_wait_timeout(wait: bool, raw: str | None) -> float | None:
    """The ``--wait-timeout`` value as seconds; ``None`` when not given.

    The option is taken as text and converted here, so a value that is not a plain ASCII
    number gets the same usage error (exit 2, also under ``--json``) as ``nan``, ``inf``, zero
    and a negative number: it requires ``--wait`` and must be a finite number greater than 0.
    A refused value gets the whole-number options' hints (surrounding whitespace, characters
    that are not plain ASCII digits).
    """
    if raw is None:
        return None
    seconds = parse_plain_decimal(raw)
    out_of_range = not math.isfinite(seconds) or seconds <= 0
    hints = whole_number_hints(raw) if out_of_range else ""
    if not wait and out_of_range:
        raise typer.BadParameter(
            f"requires --wait, and {WAIT_TIMEOUT_RANGE}{hints}", param_hint="--wait-timeout"
        )
    if not wait:
        raise typer.BadParameter("requires --wait", param_hint="--wait-timeout")
    if out_of_range:
        raise typer.BadParameter(f"{WAIT_TIMEOUT_RANGE}{hints}", param_hint="--wait-timeout")
    return seconds


NAME_CHECK_LOGGER = "sandfort_sdk._create_cleanup"


class _QuietNameCheck(logging.Filter):
    """Keep the SDK's name pre-check warnings from printing a traceback on stderr.

    A name check that fails on a transport error is dropped (the create itself reports the
    same connect error cleanly); any other record loses only its traceback.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        info = record.exc_info
        if info is not None and isinstance(info[1], TransportError):
            return False
        record.exc_info = None
        record.exc_text = None
        return True


@contextmanager
def quiet_name_check() -> Iterator[None]:
    """Run a create with the name pre-check's logging stripped of tracebacks."""
    logger = logging.getLogger(NAME_CHECK_LOGGER)
    quiet = _QuietNameCheck()
    logger.addFilter(quiet)
    try:
        yield
    finally:
        logger.removeFilter(quiet)

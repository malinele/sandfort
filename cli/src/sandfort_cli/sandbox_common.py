"""Shared pieces of the sandbox commands: the ``sandbox`` group, the argument metavars,
the whole-number and KEY=VALUE parsers and the sandbox reference error context."""

import re
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Annotated

import typer
from sandfort_sdk import (
    VolumeMount,
)

from sandfort_cli.mounts import (
    MOUNT_SHAPE,
    path_problem,
    source_problem,
    split_mount_mode,
)
from sandfort_cli.number_parsing import (
    whole_number_hints,
)
from sandfort_cli.output import (
    EXIT_FAILURE,
    ErrorExtras,
    _json_errors,
    cli_errors,
    error_payload,
    is_blank,
    print_json,
    reject_empty_name,
)
from sandfort_cli.refs import SandboxNameNotFound
from sandfort_cli.sanitise import (
    ELLIPSIS,
    MAX_ECHOED_VALUE_CHARS,
    MAX_RAW_CHARS,
    caller_key,
    sanitise_text,
)
from sandfort_cli.volume_refs import MOUNT_OPTION

# The --help epilog of the root app and of every group that prints the json error.
JSON_ERROR_EPILOG = (
    'With --json a failure prints one {"error": {...}} object with code, message, details and '
    'request_id. "source": "client" means no request of the failed step reached the server '
    "(connect failure, bad local input); without it a request may have reached it."
)
sandbox_app = typer.Typer(
    name="sandbox", help="Manage sandboxes.", epilog=JSON_ERROR_EPILOG, no_args_is_help=True
)

# The ``<...>`` usage placeholders are rendered by ``output.AngleArgument``, installed when
# ``sandfort_cli.output`` is imported (every command module imports it).
SANDBOX_METAVAR = "<sandbox>"
NAME_METAVAR = "<name>"
INTEGER_METAVAR = "INTEGER"

SandboxId = Annotated[str, typer.Argument(metavar=SANDBOX_METAVAR, help="Sandbox id or name.")]
NOT_FOUND_CODE = "NOT_FOUND"


@contextmanager
def ref_errors(
    exit_code: int = EXIT_FAILURE,
    sandbox_ref: str | None = None,
    extras: ErrorExtras | None = None,
) -> Iterator[None]:
    """:func:`cli_errors`, with a sandbox name that matches no live sandbox reported under
    ``--json`` with the not-found code of a missing id (``NOT_FOUND``), so a script branches on
    one code. There is no ``"source"`` field: the name lookup (a list or get call) did reach the
    server, and ``"source": "client"`` means no request of the failed step did. The text line
    and the exit code are unchanged. ``extras`` joins the one json error document (see
    :func:`cli_errors`).
    """
    with cli_errors(exit_code, sandbox_ref, extras):
        try:
            yield
        except SandboxNameNotFound as exc:
            if not _json_errors.get():
                raise
            payload = error_payload(exc)
            payload["error"]["code"] = NOT_FOUND_CODE
            print_json({**payload, **(extras() if extras else {})})
            raise typer.Exit(exit_code) from None


def range_text(low: int | None, high: int | None) -> str:
    """The bound of a whole number as the usage error words it (empty when there is none)."""
    if low is not None and high is not None:
        return f" from {low} to {high}"
    if low is not None:
        return " greater than 0" if low == 1 else f" of at least {low}"
    return "" if high is None else f" of at most {high}"


# A whole number as a user types it: ASCII digits, an optional leading minus (the range check
# decides whether a negative value is allowed), nothing else.
WHOLE_NUMBER_RE = re.compile(r"-?[0-9]+")


def parse_whole_number(
    raw: str, param_hint: str, *, high: int | None = None, low: int | None = 1
) -> int:
    """``raw`` as a whole number from ``low`` (default 1; ``None``: no lower bound) to ``high``
    (``None``: no upper bound); any other value is the unified usage error (``Invalid value for
    X: ...``, exit 2). Only plain ASCII digits with an optional leading minus are a number:
    ``+5``, `` 5 ``, ``1_000`` and non-ASCII digits are refused although ``int()`` takes them."""
    value: int | None = None
    if WHOLE_NUMBER_RE.fullmatch(raw):
        try:
            value = int(raw)
        except ValueError:  # beyond int()'s digit limit
            value = None
    below = value is not None and low is not None and value < low
    above = value is not None and high is not None and value > high
    if value is None or below or above:
        raise typer.BadParameter(
            f"must be a whole number{range_text(low, high)}, got {echo_value(raw)}"
            f"{whole_number_hints(raw)}",
            param_hint=param_hint,
        )
    return value


def parse_optional_whole_number(
    raw: str | None, param_hint: str, *, high: int | None = None, low: int | None = None
) -> int | None:
    """:func:`parse_whole_number` for an option that may be absent (``None``); here ``low``
    defaults to no lower bound, which is what a plain integer option accepts."""
    return None if raw is None else parse_whole_number(raw, param_hint, high=high, low=low)


def single_value[T](values: list[T] | None, option: str) -> T | None:
    """The one value of an option that takes a single value; ``None`` when it was not given.

    Given more than once it is a usage error naming the option (exit 2, before any request),
    like a repeated KEY in ``--label``: it is never silently last-wins.
    """
    if not values:
        return None
    if len(values) > 1:
        raise typer.BadParameter("is given more than once", param_hint=option)
    return values[0]


def parse_mount(value: str) -> VolumeMount:
    """``VOLUME:PATH[:ro|rw]`` (split at the first colon) as a :class:`VolumeMount`.

    ``VOLUME`` is a ``vol_`` id or a volume name; the name is resolved later, by the create
    command. A blank value is the shared ``must not be empty`` usage error; a value without the
    colon, with a blank volume or path, or with a mode-like but unknown mode is a usage error
    naming the expected shape (exit 2).
    """
    reject_empty_name(value, MOUNT_OPTION)
    volume_id, separator, rest = value.partition(":")
    parsed = split_mount_mode(rest)
    if separator and not is_blank(volume_id):
        problem = source_problem(volume_id, rest) or path_problem(rest, parsed)
        if problem is not None:
            raise typer.BadParameter(
                f"invalid mount {echo_value(value)}; {problem}; expected {MOUNT_SHAPE}",
                param_hint=MOUNT_OPTION,
            )
    if not separator or is_blank(volume_id) or parsed is None or is_blank(parsed[0]):
        raise typer.BadParameter(
            f"invalid mount {echo_value(value)}; expected {MOUNT_SHAPE}", param_hint=MOUNT_OPTION
        )
    return VolumeMount(volume_id.strip(), parsed[0].strip(), parsed[1])


def echo_value(value: str) -> str:
    """``value`` as a usage message may echo it (quoted): sanitised, cut to its own cap.

    The cut is on the value, not on the message, so the reason that follows it is never lost.
    """
    shown = sanitise_text(value, api_key=caller_key(), limit=MAX_ECHOED_VALUE_CHARS)
    if not shown and len(value) > MAX_RAW_CHARS:
        shown = ELLIPSIS
    return repr(shown)


def parse_pairs(values: list[str] | None, kind: str) -> dict[str, str] | None:
    """Repeated ``KEY=VALUE`` options (``--label``, ``--env``, the list ``--label``; split at
    the first ``=``) as a dict; ``None`` if none.

    A blank value is legal; a blank key (:func:`is_blank`: also one made only of invisible or
    control characters) is a usage error, and so is a key given twice, compared after
    stripping (the key that is sent), in any of these KEY=VALUE options. It is never silently
    last-wins."""
    if not values:
        return None
    pairs: dict[str, str] = {}
    for value in values:
        key, separator, item = value.partition("=")
        if separator and key and is_blank(key):
            raise typer.BadParameter(
                f"invalid {kind} {echo_value(value)}; {kind} key is blank or invisible",
                param_hint=f"--{kind}",
            )
        if not separator or is_blank(key):
            raise typer.BadParameter(
                f"invalid {kind} {echo_value(value)}; expected KEY=VALUE", param_hint=f"--{kind}"
            )
        name = key.strip()
        if name in pairs:
            raise typer.BadParameter(
                f"{kind} key {echo_value(name)} is given more than once", param_hint=f"--{kind}"
            )
        pairs[name] = item
    return pairs

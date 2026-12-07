"""Rendering helpers: rich tables for humans, raw json for scripts, and error reporting."""

import json
import os
import re
import unicodedata
from collections.abc import Callable, Container, Iterator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any

import httpx
import typer
from rich.console import Console
from rich.text import Text
from sandfort_sdk import (
    ApiError,
    InvalidPathSegment,
    InvalidResponseError,
    IsolationInfo,
    RequestTimedOut,
    SandboxFailedError,
    SandboxInfo,
    SandboxTimeoutError,
    SandfortSDKError,
    TransportError,
)
from sandfort_sdk.exceptions import request_id_tail
from typer import main as typer_main
from typer.core import TyperArgument, TyperCommand

from sandfort_cli.error_hints import hint_for, plain_error_names
from sandfort_cli.escapes import (
    CSI_SEQUENCE_RE,
    DANGEROUS_SEQUENCE_RE,
    without_escape_sequences,
)
from sandfort_cli.name_rules import plain_name_rule, plain_name_rules
from sandfort_cli.sanitise import (
    ELLIPSIS,
    MAX_ECHOED_VALUE_CHARS,
    MAX_RAW_CHARS,
    MAX_RELAYED_CHARS,
    MAX_RELAYED_CODE_CHARS,
    MAX_RELAYED_DEPTH,
    MAX_RELAYED_ENTRIES,
    MAX_RELAYED_ID_CHARS,
    USAGE_MESSAGE_CHARS,
    caller_key,
    clean_value,
    flatten_text,
    is_invisible,
    sanitise_text,
    scrub_local,
)
from sandfort_cli.table_layout import (
    default_free_columns,
    hidden_columns,
    layout_table,
    whole_column_table,
)

# The text helpers moved to sanitise.py, the escape patterns to escapes.py, the grapheme cluster
# block to output_cells.py and the relayed-text and error line helpers to output_errors.py; these
# names keep their import path from here.
# isort: off
# fmt: off
from sandfort_cli.output_cells import (
    EXTEND_CLASSES, EXTEND_RANGES, HANGUL_L, HANGUL_SYLLABLES, HANGUL_T, HANGUL_T_COUNT,
    HANGUL_V, HARD_BREAK_CLASSES, INDIC_BLOCKS, INDIC_CONSONANT_SPAN,
    INDIC_EXTRA_CONSONANTS, INDIC_LINKERS, PICTOGRAPHIC_RANGES, PREPEND_RANGES,
    REGIONAL_INDICATORS, SPACING_MARK_RANGES, ZWJ, _break_class, _ClusterState,
    _hangul_class, _hangul_joins, _in, _is_indic_consonant, _joins, _next_state,
    cut_at_cluster, grapheme_clusters,
)
from sandfort_cli.output_errors import (
    BEYOND_CAP_SUFFIX, MAX_VALIDATION_LINES, MAX_VALIDATION_LOC_PARTS,
    MAX_VALIDATION_MESSAGE_CHARS, REPR_LITERAL_RE, VALIDATION_ERRORS_KEY, CliError,
    RelayedEntry, RelayedMapping, _api_error_line, _clean_id, _detail_text, _details_pairs,
    _entry_text, _free_key, _message_text, _relay_list, _relay_mapping, _validation_line,
    _validation_location, api_error_text, clean_hint, clean_repr_literals, describe_details,
    describe_error, details_text, omitted_note, relay_mapping, relay_value,
    strip_dangerous_terminal, validation_head, validation_summary, with_error_code,
)
# fmt: on
# isort: on
# fmt: off
__all__ = [
    "BEYOND_CAP_SUFFIX", "CSI_SEQUENCE_RE", "CliError", "Container", "DANGEROUS_SEQUENCE_RE",
    "ELLIPSIS", "EXTEND_CLASSES", "EXTEND_RANGES", "HANGUL_L", "HANGUL_SYLLABLES", "HANGUL_T",
    "HANGUL_T_COUNT", "HANGUL_V", "HARD_BREAK_CLASSES", "INDIC_BLOCKS",
    "INDIC_CONSONANT_SPAN", "INDIC_EXTRA_CONSONANTS", "INDIC_LINKERS", "InvalidResponseError",
    "MAX_ECHOED_VALUE_CHARS", "MAX_RAW_CHARS", "MAX_RELAYED_CHARS",
    "MAX_RELAYED_CODE_CHARS", "MAX_RELAYED_DEPTH", "MAX_RELAYED_ENTRIES",
    "MAX_RELAYED_ID_CHARS", "MAX_VALIDATION_LINES", "MAX_VALIDATION_LOC_PARTS",
    "MAX_VALIDATION_MESSAGE_CHARS", "PICTOGRAPHIC_RANGES", "PREPEND_RANGES",
    "REGIONAL_INDICATORS", "REPR_LITERAL_RE", "RelayedEntry", "RelayedMapping",
    "SPACING_MARK_RANGES", "USAGE_MESSAGE_CHARS", "VALIDATION_ERRORS_KEY", "ZWJ",
    "_ClusterState", "_api_error_line", "_break_class", "_clean_id", "_detail_text",
    "_details_pairs", "_entry_text", "_free_key", "_hangul_class", "_hangul_joins", "_in",
    "_is_indic_consonant", "_joins", "_message_text", "_next_state", "_relay_list",
    "_relay_mapping", "_validation_line", "_validation_location", "api_error_text",
    "clean_hint", "clean_repr_literals", "clean_value", "cut_at_cluster",
    "describe_details", "describe_error", "details_text", "flatten_text",
    "grapheme_clusters", "is_invisible", "omitted_note", "plain_error_names", "relay_mapping",
    "relay_value", "request_id_tail", "sanitise_text", "scrub_local",
    "strip_dangerous_terminal", "validation_head", "validation_summary", "with_error_code",
    "without_escape_sequences",
]
# fmt: on

# Width used when stdout is not a terminal and COLUMNS is unset: in effect unbounded, since a
# pipe takes long lines. Decision: a piped table is never cut and never loses a column, because
# scripts parse it (a cut cell or a dropped column would be silent data loss). Rich sizes a
# table to its content, so nothing is padded to this width and the layout (``plan_layout``)
# finds everything fitting. Only a terminal, or an explicit COLUMNS, makes a table narrow.
PIPED_TABLE_WIDTH = 1_000_000
COLUMNS_ENV = "COLUMNS"
# Longest LABELS / REASON cell in the sandbox table; longer values end in an ellipsis.
TABLE_CELL_MAX = 32
# The field-view row that lists every label whole (one ``key=value`` per line).
LABELS_FIELD = "labels"
ID_FIELD_RE = re.compile(r"(?:^|[ _])id$", re.IGNORECASE)
HIDDEN_COLUMNS_NOTE = "(hidden at this width: {}; widen the terminal or use --json)"
EXIT_FAILURE = 1
# Same convention as docker run: the platform or CLI failed, not the remote command.
PLATFORM_ERROR_EXIT_CODE = 125
HTTP_CONFLICT = 409
# Phrases of the platform's 409 answers for a call on a sandbox that is not running: the toolbox
# guard ("... require a started sandbox") and the driver ("instance ... is not running").
NOT_RUNNING_PHRASES = ("not started", "not running", "require a started", "requires a started")
CLI_ERROR_CODE = "CLI_ERROR"
# How the SDK's create-timeout message says its cleanup removed the sandbox.
DELETED_PHRASE = "was deleted"
TABLE_TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
SANDBOX_FAILED_CODE = "SANDBOX_FAILED"
# ``error.source`` of a json error for which no request reached the server (``never_sent``).
CLIENT_SOURCE = "client"

# Deepest json level of a success payload that is walked string by string; a deeper level
# becomes the ellipsis (a hostile reply cannot make the walk recurse without bound).
MAX_PAYLOAD_DEPTH = 32

# Set by the main callback from the global ``--json`` flag; read by ``cli_errors``.
_json_errors: ContextVar[bool] = ContextVar("sandfort_cli_json_errors", default=False)

# Positional placeholders are written in angle brackets; curly braces are for REST routes.
ANGLE_METAVAR_PREFIX = "<"


class AngleArgument(TyperArgument):
    """A typer argument whose explicit ``<...>`` metavar is shown on the usage line as written
    (in ``[]`` when optional) instead of typer's curly braces. Any other argument, and every
    non-usage use of the metavar, is exactly typer's."""

    def make_metavar(self, ctx: Any, *, usage: bool = False) -> str:
        metavar = self.metavar
        if usage and metavar is not None and metavar.startswith(ANGLE_METAVAR_PREFIX):
            return metavar if self.required else f"[{metavar}]"
        return super().make_metavar(ctx, usage=usage)


# Set on a command function by :func:`accepts_negative_numbers`; read by ``AngleCommand``.
NEGATIVE_NUMBER_ATTR = "sandfort_negative_numbers"
NEGATIVE_INT_RE = re.compile(r"-\d+")
OPTIONS_END = "--"


def accepts_negative_numbers[CommandFunction: Callable[..., Any]](
    function: CommandFunction,
) -> CommandFunction:
    """Mark a command function whose positional arguments may be negative whole numbers, so
    ``cmd sbx -5`` reaches the argument check instead of failing as an unknown option."""
    setattr(function, NEGATIVE_NUMBER_ATTR, True)
    return function


def hoist_negative_numbers(args: list[str], value_options: frozenset[str]) -> list[str]:
    """``args`` with every lone negative whole number that is not an option's value moved behind
    ``--`` (the other tokens keep their order), so the parser reads it as a positional value.

    Unchanged when there is none, or when the caller already used ``--``.
    """
    if OPTIONS_END in args:
        return args
    kept: list[str] = []
    hoisted: list[str] = []
    takes_value = False
    for arg in args:
        if takes_value:
            kept.append(arg)
            takes_value = False
        elif arg in value_options:
            kept.append(arg)
            takes_value = True
        elif NEGATIVE_INT_RE.fullmatch(arg):
            hoisted.append(arg)
        else:
            kept.append(arg)
    return [*kept, OPTIONS_END, *hoisted] if hoisted else args


class AngleCommand(TyperCommand):
    """A typer command that, when its function is marked with
    :func:`accepts_negative_numbers`, reads a lone negative number as a positional value."""

    def parse_args(self, ctx: Any, args: list[str]) -> list[str]:
        if getattr(self.callback, NEGATIVE_NUMBER_ATTR, False):
            value_options = frozenset(
                name
                for param in self.params
                if getattr(param, "is_flag", True) is False
                for name in (*getattr(param, "opts", ()), *getattr(param, "secondary_opts", ()))
            )
            args = hoist_negative_numbers(list(args), value_options)
        return super().parse_args(ctx, args)


def install_angle_arguments() -> None:
    """Make typer build :class:`AngleArgument` and :class:`AngleCommand` for every argument and
    command.

    typer's own classes are left untouched (the old fix replaced a method for the whole
    process). typer looks the classes up by name in ``typer.main`` when it builds a command, so
    rebinding those names is enough; it is idempotent. This module is imported by every command
    module, so the result does not depend on which of them is imported first. The sanitiser is
    not touched here: its url fragment mask keeps a closing parenthesis on its own.
    """
    if vars(typer_main).get("TyperArgument") is not AngleArgument:
        vars(typer_main)["TyperArgument"] = AngleArgument
    if vars(typer_main).get("TyperCommand") is not AngleCommand:
        vars(typer_main)["TyperCommand"] = AngleCommand


install_angle_arguments()


@dataclass(frozen=True)
class AppState:
    """Global options shared with every subcommand through ``ctx.obj``."""

    json_output: bool = False


CONTROL_CATEGORY = "Cc"
EMPTY_MESSAGE = "must not be empty"
# Added when the name held something, but only terminal sequences or control characters.
AFTER_SEQUENCES_NOTE = " (after removing terminal control sequences)"
# The printed name of a label key that sanitising changed and left empty or whitespace only (a key
# made of invisible characters would print as '').
INVISIBLE_KEY_NAME = "(invisible)"
SPACE = " "


def is_blank_char(char: str) -> bool:
    """True for a character that shows nothing: whitespace, an invisible character (zero-width
    space, joiners, bidi marks and the other default-ignorable code points) or a control
    character (C0, DEL, C1, the single-byte CSI introducer among them)."""
    return char.isspace() or is_invisible(char) or unicodedata.category(char) == CONTROL_CATEGORY


def is_blank(text: str) -> bool:
    """True when ``text`` is empty or made only of :func:`is_blank_char` characters once its
    terminal escape sequences are removed (so ``ESC [ 0 m`` alone is blank). A text that mixes
    such characters with visible ones is not blank (the sanitiser cleans it on output)."""
    return all(is_blank_char(char) for char in without_escape_sequences(text))


def reject_empty_name(name: str, param_hint: str = "<name>") -> None:
    """An empty or blank name (:func:`is_blank`) is a usage error (exit 2), found before any
    request is sent: nothing of it is visible. A name that held terminal escape sequences or
    control characters says they were removed (it was not typed empty)."""
    if is_blank(name):
        raise typer.BadParameter(EMPTY_MESSAGE + empty_note(name), param_hint=param_hint)


def empty_note(name: str) -> str:
    """:data:`AFTER_SEQUENCES_NOTE` when the blank ``name`` held an escape sequence or a control
    character, else nothing (an empty or whitespace-only name is plainly empty)."""
    has_sequence = without_escape_sequences(name) != name
    has_control = any(unicodedata.category(char) == CONTROL_CATEGORY for char in name)
    return AFTER_SEQUENCES_NOTE if has_sequence or has_control else ""


def reject_empty_option(value: str | None, option: str) -> None:
    """:func:`reject_empty_name` for an optional option value; ``None`` (not given) passes."""
    if value is not None:
        reject_empty_name(value, option)


def reject_empty_options(values: Sequence[str] | None, option: str) -> None:
    """:func:`reject_empty_name` for every value of a repeatable option."""
    for value in values or ():
        reject_empty_name(value, option)


def app_state(ctx: typer.Context) -> AppState:
    obj = ctx.obj
    return obj if isinstance(obj, AppState) else AppState()


def writes_to_terminal(console: Console) -> bool:
    """True when the console's file is a tty. Rich's ``is_terminal`` is not used: FORCE_COLOR
    makes it true for a pipe, and the width then falls back to 80 columns."""
    isatty = getattr(console.file, "isatty", None)
    if isatty is None:
        return False
    try:
        return bool(isatty())
    except ValueError:  # a closed stream
        return False


def _console() -> Console:
    """A terminal (or a set COLUMNS) keeps Rich's width; a pipe without COLUMNS is not cut."""
    # Built per call so it binds to whatever stdout is current (tests swap it).
    probe = Console()
    if writes_to_terminal(probe) or (os.environ.get(COLUMNS_ENV) or "").isdigit():
        return probe
    return Console(width=PIPED_TABLE_WIDTH)


def _json_default(value: object) -> str:
    """json fallback: a datetime as ISO 8601; anything else is still a programming error."""
    if isinstance(value, datetime):
        return value.isoformat()
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def print_json(payload: Any) -> None:
    typer.echo(json.dumps(payload, indent=2, sort_keys=True, default=_json_default))


def print_table(
    title: str,
    columns: Sequence[str],
    rows: Sequence[Sequence[str | Text]],
    whole_columns: Sequence[str] = (),
    free: Sequence[str] | None = None,
    uncut: Sequence[str] = (),
) -> None:
    """Print a table; cells of ``whole_columns`` are never truncated or folded.

    Without ``whole_columns`` every column stays on one line (see :mod:`sandfort_cli.table_layout`):
    the columns named in ``free`` (free text, highest priority first; by default the columns
    with a free-text header, else the last column) are cut with an ellipsis or dropped when the
    width is short, and every other column keeps its full width. With ``whole_columns``, those
    columns get their full width and the others may fold onto several lines.
    A column of ``free`` also named in ``uncut`` (an id) is never cut, only dropped whole.
    When columns are dropped, one note on stderr names them. A cell given as :class:`Text`
    keeps its own wrap and overflow settings.
    """
    console = _console()
    hidden: tuple[str, ...] = ()
    if whole_columns:
        table = whole_column_table(title, columns, rows, whole_columns)
    else:
        marked = default_free_columns(columns) if free is None else free
        table, layout = layout_table(
            title, columns, rows, marked, console.width, cut_at_cluster, uncut
        )
        console.width = layout.width
        hidden = hidden_columns(columns, layout)
    console.print(table)
    if hidden:
        typer.echo(HIDDEN_COLUMNS_NOTE.format(", ".join(hidden)), err=True)


def is_id_field(name: str) -> bool:
    """True for a field that holds an id (``id``, ``sandbox_id``, ``request id``)."""
    return ID_FIELD_RE.search(name) is not None


def print_fields(title: str, fields: Mapping[str, str], folded: Sequence[str] = ()) -> None:
    """A FIELD / VALUE table; the value of a field named in ``folded``, and every id value
    (users copy ids into other commands), is never cut: it keeps its line breaks and folds onto
    further lines when the width is short."""
    rows = [
        (
            name,
            Text(value, no_wrap=False, overflow="fold")
            if name in folded or is_id_field(name)
            else value,
        )
        for name, value in fields.items()
    ]
    print_table(title, ("FIELD", "VALUE"), rows)


def shown(value: object, api_key: str) -> str:
    """One server value as a success view may print it: ``str(value)`` through the sanitiser
    (terminal sequences and controls out, credentials and the caller's key masked, whitespace
    flattened), cut only at the raw bound."""
    return sanitise_text(str(value), api_key=api_key, limit=MAX_RAW_CHARS)


def scalar_text(value: object, key: str) -> str:
    """``value`` as ``--json`` prints it: a number or boolean in its json form, never through
    the text sanitiser (a typed value carries no text to mask, so ``0`` stays ``0``); a string
    sanitised like the json view; null as blank."""
    if value is None:
        return ""
    if isinstance(value, bool | int | float):
        return json.dumps(value)
    return shown(value, key)


def clean_key_names(keys: Sequence[Any], api_key: str) -> list[str]:
    """The printed name of every key of one mapping, in the mapping's order.

    A key that sanitising left as it was keeps its exact name, also one shaped like ``a#2``. A
    key that sanitising changed takes its cleaned name when that is free, else ``<name>#<n>``
    with the lowest free number (changed keys are numbered in the mapping's order). So a key
    with a hidden character can never take the plain name of a genuine key, whichever order
    the server sent them in. A non-empty key made only of invisible characters (cleaned to a
    blank name) is named :data:`INVISIBLE_KEY_NAME`, numbered like the others on collision.
    """
    raw = [str(key) for key in keys]
    cleaned = [visible_key_name(text, shown(text, api_key)) for text in raw]
    taken: set[str] = set()
    names: dict[int, str] = {}
    for index, (text, name) in enumerate(zip(raw, cleaned, strict=True)):
        if name == text and name not in taken:
            taken.add(name)
            names[index] = name
    for index, name in enumerate(cleaned):
        if index not in names:
            names[index] = _free_key(name, taken)
            taken.add(names[index])
    return [names[index] for index in range(len(cleaned))]


def visible_key_name(raw: str, cleaned: str) -> str:
    """``cleaned``, or :data:`INVISIBLE_KEY_NAME` when sanitising changed the key and left
    nothing visible of it (empty or whitespace only after cleaning, so a key of invisible
    characters, or of whitespace and a hidden character, is named too). A key sanitising left
    as typed keeps its name, a whitespace-only one included."""
    if cleaned != raw and not cleaned.strip():
        return INVISIBLE_KEY_NAME
    return cleaned


def clean_strings(value: Any, api_key: str, depth: int = 0) -> Any:
    """``value`` (json-like) with every string, mapping keys included, sanitised by :func:`shown`.

    Numbers, booleans and ``None`` stay typed and the shape is kept (no entry cap, unlike
    :func:`clean_value`, which is for error text). A level deeper than ``MAX_PAYLOAD_DEPTH``
    becomes the ellipsis. Keys that collide after sanitising are named by
    :func:`clean_key_names` (a key that was already clean keeps its plain name).
    """
    if isinstance(value, str):
        return shown(value, api_key)
    if isinstance(value, Mapping | list | tuple) and depth >= MAX_PAYLOAD_DEPTH:
        return ELLIPSIS
    if isinstance(value, Mapping):
        names = clean_key_names(list(value.keys()), api_key)
        return {
            name: clean_strings(item, api_key, depth + 1)
            for name, item in zip(names, value.values(), strict=True)
        }
    if isinstance(value, list | tuple):
        return [clean_strings(item, api_key, depth + 1) for item in value]
    return value


def is_spaces_only(value: object) -> bool:
    """True for a non-empty string of plain spaces (a label value the sanitiser would flatten
    to nothing)."""
    return isinstance(value, str) and value != "" and value.strip(SPACE) == ""


def exact_labels(cleaned: Any, raw: Mapping[str, Any] | None) -> Any:
    """The ``--json`` labels mapping ``cleaned`` (from :func:`clean_strings`) with every value
    that is only spaces put back exactly as stored; nothing else changes."""
    if not isinstance(cleaned, dict) or not raw or len(cleaned) != len(raw):
        return cleaned
    return {
        name: value if is_spaces_only(value) else shown_value
        for (name, shown_value), value in zip(cleaned.items(), raw.values(), strict=True)
    }


def sandbox_payload(info: SandboxInfo) -> dict[str, Any]:
    """The sandbox object for ``--json``: every datetime as an ISO 8601 string, every string
    from the server sanitised (numbers, booleans and null stay typed)."""
    payload = asdict(info)
    for name, value in payload.items():
        if isinstance(value, datetime):
            payload[name] = value.isoformat()
    cleaned: dict[str, Any] = clean_strings(payload, caller_key())
    cleaned["labels"] = exact_labels(cleaned.get("labels"), info.labels)
    return cleaned


def label_pair(key: str, value: str, name: str, api_key: str) -> str:
    """One label as ``key=value``: the joined text is sanitised as a whole (a secret spanning
    the ``=`` is masked), then split at its first ``=``. When the key part is the key as
    sanitised alone, it is replaced by ``name`` (:func:`clean_key_names`); otherwise the
    joined text is printed as it was sanitised. A value of only spaces is quoted
    (``key="  "``) so the spaces are visible."""
    if is_spaces_only(value):
        return f'{name}="{value}"'
    joined = shown(f"{key}={value}", api_key)
    head, separator, tail = joined.partition("=")
    if separator and head == shown(key, api_key):
        return f"{name}={tail}"
    return joined


def label_pairs(labels: Mapping[str, str], api_key: str) -> list[str]:
    """Every label as a sanitised ``key=value`` (:func:`label_pair`); the keys are named by
    :func:`clean_key_names` exactly as in ``--json``, so two keys that sanitise alike never
    print as one key twice."""
    names = clean_key_names(list(labels.keys()), api_key)
    return [
        label_pair(str(key), str(value), name, api_key)
        for (key, value), name in zip(labels.items(), names, strict=True)
    ]


def labels_lines(labels: Mapping[str, str]) -> str:
    """Every label as ``key=value`` (:func:`label_pairs`), one per line, each sanitised like
    the table cell (so a line break inside a label cannot fake another label) but never cut to
    the cell width; ``-`` when there is none."""
    lines = label_pairs(labels, caller_key())
    return "\n".join(lines) if lines else "-"


def sandbox_fields(info: SandboxInfo) -> dict[str, str]:
    key = caller_key()

    def cell(value: object) -> str:
        return shown(value, key)

    fields = {
        "id": cell(info.id),
        "name": cell(info.name),
        "state": cell(info.state),
        "isolation": cell(info.isolation),
        "snapshot": cell(info.snapshot) if info.snapshot else "-",
        "cpu_millicores": cell(info.resources.cpu_millicores),
        "memory_mib": cell(info.resources.memory_mib),
        "disk_gib": cell(info.resources.disk_gib),
        "block_network": str(info.block_network).lower(),
        "public": str(info.public).lower(),
        "auto_stop_minutes": cell(info.auto_stop_minutes),
        "auto_delete_minutes": cell(info.auto_delete_minutes),
        LABELS_FIELD: labels_lines(info.labels),
    }
    if info.created_at is not None:
        fields["created_at"] = info.created_at.isoformat()
    if info.updated_at is not None:
        fields["updated_at"] = info.updated_at.isoformat()
    if info.error_reason:
        fields["error_reason"] = cell(info.error_reason)
    if info.error_code:
        fields["error_code"] = cell(info.error_code)
    if info.stop_cause:
        fields["stop_cause"] = cell(info.stop_cause)
    if info.stopped_at is not None:
        fields["stopped_at"] = info.stopped_at.isoformat()
    return fields


def error_cell(info: SandboxInfo) -> str:
    """The REASON cell: ``<code>: <reason>`` when a code is set, else the reason alone; with
    neither, the stop cause (empty when there is none either)."""
    reason = info.error_reason or ""
    if not info.error_code:
        return truncate_cell(reason or info.stop_cause or "")
    return truncate_cell(f"{info.error_code}: {reason}" if reason else info.error_code)


def render_sandbox(state: AppState, info: SandboxInfo) -> None:
    if state.json_output:
        print_json(sandbox_payload(info))
    else:
        print_fields("sandbox", sandbox_fields(info), folded=(LABELS_FIELD,))


def truncate_cell(value: str, limit: int = TABLE_CELL_MAX) -> str:
    """``value`` sanitised (see :func:`shown`, which also flattens it) and cut to at most
    ``limit`` characters at a grapheme cluster boundary; a cut value ends in an ellipsis."""
    return cut_at_cluster(shown(value, caller_key()), limit)


def labels_cell(labels: Mapping[str, str], limit: int = TABLE_CELL_MAX) -> str:
    """``key=value`` pairs (:func:`label_pairs`) joined by commas, truncated for a table cell.

    ``limit`` is the cut; a table that lays its labels column out itself passes a large one and
    lets the layout cut to the width the terminal leaves.

    The pairs are already sanitised; the join is flattened once more, unless a value of only
    spaces is quoted in it (flattening would hide the spaces the quotes are there to show)."""
    joined = ",".join(label_pairs(labels, caller_key()))
    if any(is_spaces_only(value) for value in labels.values()):
        return cut_at_cluster(joined, limit)
    return truncate_cell(joined, limit)


def utc_cell(value: datetime | None) -> str:
    """``value`` in UTC as ``YYYY-MM-DD HH:MM:SS`` (a naive value counts as UTC); blank if None."""
    if value is None:
        return ""
    aware = value if value.tzinfo is not None else value.replace(tzinfo=UTC)
    return aware.astimezone(UTC).strftime(TABLE_TIME_FORMAT)


def render_sandboxes(state: AppState, infos: Sequence[SandboxInfo]) -> None:
    if state.json_output:
        print_json([sandbox_payload(info) for info in infos])
        return
    key = caller_key()
    rows = [
        (
            shown(info.id, key),
            shown(info.name, key),
            shown(info.state, key),
            shown(info.isolation, key),
            shown(info.resources.cpu_millicores, key),
            shown(info.resources.memory_mib, key),
            shown(info.resources.disk_gib, key),
            utc_cell(info.created_at),
            labels_cell(info.labels),
            error_cell(info),
        )
        for info in infos
    ]
    columns = (
        "ID",
        "NAME",
        "STATE",
        "ISOLATION",
        "CPU (m)",
        "MEM (MiB)",
        "DISK (GiB)",
        "CREATED",
        "LABELS",
        "REASON",
    )
    # Free text, highest priority first; STATE, ISOLATION and the numbers are never squeezed.
    print_table("sandboxes", columns, rows, free=("NAME", "REASON", "LABELS"))


def render_isolation(state: AppState, info: IsolationInfo) -> None:
    """The default tier and the tiers a create may name, as a table or the json object."""
    key = caller_key()
    if state.json_output:
        payload = {"default": info.default, "available": list(info.available)}
        print_json(clean_strings(payload, key))
        return
    rows = [(shown(tier, key), "yes" if tier == info.default else "") for tier in info.available]
    print_table("isolation", ("TIER", "DEFAULT"), rows)


def render_message(state: AppState, message: str, payload: Mapping[str, Any]) -> None:
    if state.json_output:
        print_json(dict(payload))
    else:
        typer.echo(message)


def set_json_errors(enabled: bool) -> None:
    """Record whether the global ``--json`` flag is on, for ``cli_errors`` to read."""
    _json_errors.set(enabled)


def is_not_running_conflict(exc: SandfortSDKError | CliError) -> bool:
    """True for a 409 whose message says the sandbox is not started or not running."""
    if not isinstance(exc, ApiError) or exc.status_code != HTTP_CONFLICT:
        return False
    message = exc.message.lower()
    return any(phrase in message for phrase in NOT_RUNNING_PHRASES)


STOP_CAUSE_KEY = "stop_cause"


def conflict_stop_cause(exc: SandfortSDKError | CliError) -> str | None:
    """The ``stop_cause`` the server put in the error details, sanitised and short; ``None``
    when there is none (the field is optional, and details may not even be an object)."""
    details = getattr(exc, "details", None)
    cause = details.get(STOP_CAUSE_KEY) if isinstance(details, Mapping) else None
    if not isinstance(cause, str):
        return None
    return sanitise_text(cause, api_key=caller_key(), limit=MAX_RELAYED_CODE_CHARS) or None


def start_hint(sandbox_ref: str, stop_cause: str | None = None) -> str:
    """How to start the sandbox, with the reference exactly as the user gave it; with a
    ``stop_cause``, ``; stopped because: <cause>`` follows."""
    hint = f"start it with: sandfort sandbox start {sandbox_ref}"
    return f"{hint}; stopped because: {stop_cause}" if stop_cause else hint


def timeout_details(exc: SandboxTimeoutError) -> dict[str, Any]:
    """``sandbox_id`` (when known) and ``deleted`` of a wait that ran out of time.

    ``deleted`` is the SDK attribute when the error has one, else whether the message says the
    sandbox was deleted.
    """
    details: dict[str, Any] = {}
    sandbox_id = getattr(exc, "sandbox_id", None)
    if sandbox_id:
        details["sandbox_id"] = sandbox_id
    deleted = getattr(exc, "deleted", None)
    details["deleted"] = deleted if isinstance(deleted, bool) else DELETED_PHRASE in str(exc)
    return details


def _exception_chain(exc: BaseException) -> Iterator[BaseException]:
    """``exc``'s causes and contexts (``raise ... from None`` keeps the context), oldest last."""
    seen: set[int] = set()
    link = exc.__cause__ or exc.__context__
    while link is not None and id(link) not in seen:
        seen.add(id(link))
        yield link
        link = link.__cause__ or link.__context__


def never_sent(exc: BaseException) -> bool:
    """True when no request of the failed step reached the server: a connect failure, a timeout
    before sending, an id refused as a path segment, a :class:`CliError` with ``client=True``
    unless an SDK error in its chain reached the server. An ambiguous name is found in a list
    reply, so it is never one."""
    if isinstance(exc, CliError):
        chained = (e for e in _exception_chain(exc) if isinstance(e, SandfortSDKError))
        return exc.client and all(never_sent(e) for e in chained)
    if isinstance(exc, InvalidPathSegment):
        return True
    if isinstance(exc, RequestTimedOut):
        return not exc.request_sent
    # ``getattr``: the CLI also runs on an older SDK, whose TransportError has no cause_type.
    return isinstance(exc, TransportError) and (
        getattr(exc, "cause_type", None) == "ConnectError"
        or isinstance(exc.__cause__, httpx.ConnectError)
    )


def error_payload(exc: SandfortSDKError | CliError, hint: str | None = None) -> dict[str, Any]:
    """The ``{"error": {...}}`` object printed for ``exc`` when ``--json`` is on.

    ``request_id`` is the exception's or ``None``; ``"source": "client"`` only when
    :func:`never_sent`; ``hint``, when given, is added as ``"hint"``; without one, the error's
    own hint (a CAPACITY error has one, see :mod:`sandfort_cli.error_hints`).

    Every string that came from the server (code, message, details, ids, reasons) is sanitised
    and capped exactly as in the text line: no terminal escapes, credentials or caller key.
    """
    api_key = caller_key()

    def text(value: str | None, limit: int = MAX_RELAYED_ID_CHARS) -> str | None:
        return None if value is None else sanitise_text(value, api_key=api_key, limit=limit)

    request_id = _clean_id(getattr(exc, "request_id", None), api_key)
    details_omitted = 0
    if isinstance(exc, ApiError):
        cleaned_details, details_omitted = relay_value(plain_name_rules(exc.details), api_key)
        error: dict[str, Any] = {
            "code": text(exc.code, MAX_RELAYED_CODE_CHARS),
            "message": sanitise_text(plain_name_rule(exc.message), api_key=api_key),
            "details": cleaned_details,
            "request_id": request_id,
        }
    else:
        error = {
            "code": CLI_ERROR_CODE,
            "message": _message_text(exc, api_key),
            "details": (
                relay_value(timeout_details(exc), api_key)[0]
                if isinstance(exc, SandboxTimeoutError)
                else {}
            ),
            "request_id": request_id,
        }
    if details_omitted:
        error[f"details{BEYOND_CAP_SUFFIX}"] = details_omitted
    if never_sent(exc):
        error["source"] = CLIENT_SOURCE
    if isinstance(exc, SandboxFailedError):
        error.update(
            code=SANDBOX_FAILED_CODE,
            message=sanitise_text(exc.message, api_key=api_key, limit=USAGE_MESSAGE_CHARS),
            sandbox_id=text(exc.sandbox_id),
            state=text(exc.state, MAX_RELAYED_CODE_CHARS),
            error_reason=text(exc.error_reason, USAGE_MESSAGE_CHARS),
            error_code=text(exc.error_code, MAX_RELAYED_CODE_CHARS),
            deleted=exc.deleted,
            request_id=request_id,
        )
    hint = hint if hint is not None else hint_for(exc)
    if hint is not None:
        error["hint"] = clean_hint(hint, api_key)
    return {"error": error}


ErrorExtras = Callable[[], Mapping[str, Any]]
# Called with the failure; the line it returns (or None) is the hint under the error.
ErrorHint = Callable[[SandfortSDKError | CliError], str | None]


@contextmanager
def cli_errors(
    exit_code: int = EXIT_FAILURE,
    sandbox_ref: str | None = None,
    extras: ErrorExtras | None = None,
    hint: ErrorHint | None = None,
) -> Iterator[None]:
    """Turn SDK and CLI failures into one error report and ``exit_code``.

    The report is ``error: <description>`` on stderr, or with ``--json`` a single json object
    on stdout (:func:`error_payload`). With ``sandbox_ref`` (the sandbox as the user typed it),
    a not-running conflict adds the line ``start it with: sandfort sandbox start <ref>`` (json:
    an ``error.hint`` field). ``extras``, when given, is called at the failure and its fields
    join the json document next to ``error`` (one document, never two). ``hint``, when given, is
    called with the failure and may return a hint line (``error.hint`` with --json); it wins
    over the start hint.
    """
    try:
        yield
    except (SandfortSDKError, CliError) as exc:
        line = hint(exc) if hint else None
        if line is None and sandbox_ref and is_not_running_conflict(exc):
            line = start_hint(sandbox_ref, conflict_stop_cause(exc))
        if _json_errors.get():
            print_json({**error_payload(exc, line), **(extras() if extras else {})})
        else:
            typer.echo(f"error: {describe_error(exc)}", err=True)
            if line is not None:
                typer.echo(clean_hint(line), err=True)
        raise typer.Exit(exit_code) from None

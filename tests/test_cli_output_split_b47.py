"""B47, CLI output split: ``output`` keeps its names, the monkeypatch traps and its size.

The grapheme cluster block moved to ``output_cells`` and the error and exit code rendering
helpers to ``output_errors``. The facade ``output`` re-exports every moved name, so every
import path in the CLI, the tests and the SDK is unchanged.
"""

import ast
import importlib
import inspect
from pathlib import Path

import pytest
from rich.console import Console
from sandfort_cli import output

ROOT = Path(__file__).resolve().parent.parent
CLI_SRC = ROOT / "cli" / "src" / "sandfort_cli"
OUTPUT_PY = CLI_SRC / "output.py"
OUTPUT_MAX_LINES = 900
NEW_MODULE_LIMIT = 400
CELLS_MODULE = "sandfort_cli.output_cells"
ERRORS_MODULE = "sandfort_cli.output_errors"

# Every name ``sandfort_cli.output`` exposed before the split (captured from the tree before it),
# less the plain module imports (``ast``) and the ``NamedTuple`` typing import, which no code in
# the repository takes from ``output``. The names the old module took in with ``from`` imports
# are part of the set. All of them stay importable from ``output``.
PUBLIC_NAMES = (
    "AFTER_SEQUENCES_NOTE", "ANGLE_METAVAR_PREFIX", "AngleArgument", "AngleCommand", "AppState",
    "BEYOND_CAP_SUFFIX", "CLIENT_SOURCE", "CLI_ERROR_CODE", "COLUMNS_ENV", "CONTROL_CATEGORY",
    "CSI_SEQUENCE_RE", "CliError", "DANGEROUS_SEQUENCE_RE", "DELETED_PHRASE", "ELLIPSIS",
    "EMPTY_MESSAGE", "EXIT_FAILURE", "EXTEND_CLASSES", "EXTEND_RANGES", "ErrorExtras",
    "ErrorHint", "HANGUL_L", "HANGUL_SYLLABLES", "HANGUL_T", "HANGUL_T_COUNT", "HANGUL_V",
    "HARD_BREAK_CLASSES", "HIDDEN_COLUMNS_NOTE", "HTTP_CONFLICT", "ID_FIELD_RE", "INDIC_BLOCKS",
    "INDIC_CONSONANT_SPAN", "INDIC_EXTRA_CONSONANTS", "INDIC_LINKERS", "INVISIBLE_KEY_NAME",
    "LABELS_FIELD", "MAX_ECHOED_VALUE_CHARS", "MAX_PAYLOAD_DEPTH", "MAX_RAW_CHARS",
    "MAX_RELAYED_CHARS", "MAX_RELAYED_CODE_CHARS", "MAX_RELAYED_DEPTH", "MAX_RELAYED_ENTRIES",
    "MAX_RELAYED_ID_CHARS", "MAX_VALIDATION_LINES", "MAX_VALIDATION_LOC_PARTS",
    "MAX_VALIDATION_MESSAGE_CHARS", "NEGATIVE_INT_RE", "NEGATIVE_NUMBER_ATTR",
    "NOT_RUNNING_PHRASES", "OPTIONS_END", "PICTOGRAPHIC_RANGES", "PIPED_TABLE_WIDTH",
    "PLATFORM_ERROR_EXIT_CODE", "PREPEND_RANGES", "REGIONAL_INDICATORS", "REPR_LITERAL_RE",
    "RelayedEntry", "RelayedMapping", "SANDBOX_FAILED_CODE", "SPACE", "SPACING_MARK_RANGES",
    "STOP_CAUSE_KEY", "TABLE_CELL_MAX", "TABLE_TIME_FORMAT", "USAGE_MESSAGE_CHARS", "UTC",
    "VALIDATION_ERRORS_KEY", "ZWJ", "_ClusterState", "_api_error_line", "_break_class",
    "_clean_id", "_console", "_detail_text", "_details_pairs", "_entry_text",
    "_exception_chain", "_free_key", "_hangul_class", "_hangul_joins", "_in",
    "_is_indic_consonant", "_joins", "_json_default", "_json_errors", "_message_text",
    "_next_state", "_relay_list", "_relay_mapping", "_validation_line", "_validation_location",
    "accepts_negative_numbers", "api_error_text", "app_state", "clean_hint", "clean_key_names",
    "clean_repr_literals", "clean_strings", "cli_errors", "conflict_stop_cause",
    "cut_at_cluster", "describe_details", "describe_error", "details_text", "empty_note",
    "error_cell", "error_payload", "exact_labels", "flatten_text", "grapheme_clusters",
    "hoist_negative_numbers", "install_angle_arguments", "is_blank", "is_blank_char",
    "is_id_field", "is_not_running_conflict", "is_spaces_only", "label_pair", "label_pairs",
    "labels_cell", "labels_lines", "never_sent", "omitted_note", "print_fields", "print_json",
    "print_table", "reject_empty_name", "reject_empty_option", "reject_empty_options",
    "relay_mapping", "relay_value", "render_isolation", "render_message", "render_sandbox",
    "render_sandboxes", "sandbox_fields", "sandbox_payload", "scalar_text", "set_json_errors",
    "shown", "start_hint", "strip_dangerous_terminal", "timeout_details", "truncate_cell",
    "utc_cell", "validation_head", "validation_summary", "visible_key_name",
    "with_error_code", "without_escape_sequences", "writes_to_terminal",
    # taken in by ``from`` imports that moved with the error helpers: the old module held them
    "Container", "InvalidResponseError", "plain_error_names", "request_id_tail",
)  # fmt: skip

# These four now come from their origin module, and ``output`` hands out the same objects.
IMPORTED_BY_OUTPUT_BEFORE = {
    "Container": ("collections.abc", "Container"),
    "InvalidResponseError": ("sandfort_sdk", "InvalidResponseError"),
    "plain_error_names": ("sandfort_cli.error_hints", "plain_error_names"),
    "request_id_tail": ("sandfort_sdk.exceptions", "request_id_tail"),
}

CELLS_MOVED = (
    "ZWJ", "HANGUL_L", "HANGUL_V", "HANGUL_T", "HANGUL_SYLLABLES", "HANGUL_T_COUNT",
    "REGIONAL_INDICATORS", "EXTEND_RANGES", "SPACING_MARK_RANGES", "PREPEND_RANGES",
    "PICTOGRAPHIC_RANGES", "INDIC_LINKERS", "INDIC_BLOCKS", "INDIC_CONSONANT_SPAN",
    "INDIC_EXTRA_CONSONANTS", "HARD_BREAK_CLASSES", "EXTEND_CLASSES", "_in",
    "_is_indic_consonant", "_hangul_class", "_break_class", "_ClusterState", "_hangul_joins",
    "_joins", "_next_state", "grapheme_clusters", "cut_at_cluster",
)  # fmt: skip

ERRORS_MOVED = (
    "CliError", "_free_key", "REPR_LITERAL_RE", "BEYOND_CAP_SUFFIX", "MAX_VALIDATION_LINES",
    "MAX_VALIDATION_LOC_PARTS", "MAX_VALIDATION_MESSAGE_CHARS", "VALIDATION_ERRORS_KEY",
    "RelayedEntry", "RelayedMapping", "relay_mapping", "_relay_mapping", "relay_value",
    "_relay_list", "omitted_note", "_detail_text", "_validation_location", "_validation_line",
    "validation_head", "validation_summary", "_entry_text", "_details_pairs", "describe_details",
    "details_text", "_clean_id", "clean_hint", "clean_repr_literals", "strip_dangerous_terminal",
    "_message_text", "api_error_text", "_api_error_line", "describe_error", "with_error_code",
)  # fmt: skip

# The exit code and json payload side stays in ``output`` with ``cli_errors`` and the json switch.
STAYS_IN_OUTPUT = (
    "CLI_ERROR_CODE", "DELETED_PHRASE", "SANDBOX_FAILED_CODE", "CLIENT_SOURCE", "HTTP_CONFLICT",
    "NOT_RUNNING_PHRASES", "STOP_CAUSE_KEY", "is_not_running_conflict", "conflict_stop_cause",
    "start_hint", "timeout_details", "_exception_chain", "never_sent", "error_payload",
    "cli_errors", "set_json_errors", "print_json", "print_table", "_console",
    "writes_to_terminal", "PIPED_TABLE_WIDTH", "truncate_cell",
)  # fmt: skip

NARROW_WIDTH = 60
LONG_CELL = "x" * 90
FAMILY = "\U0001f468‍\U0001f469‍\U0001f467"
ELLIPSIS_CHAR = "…"


def _line_count(path: Path) -> int:
    return len(path.read_text(encoding="utf-8").splitlines())


def _imports_from_output() -> set[str]:
    wanted: set[str] = set()
    roots = (CLI_SRC.parent, ROOT / "tests", ROOT / "src", ROOT / "sdk" / "python" / "src")
    for root in roots:
        for path in root.rglob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module == "sandfort_cli.output":
                    wanted.update(alias.name for alias in node.names)
    return wanted


@pytest.mark.parametrize("name", PUBLIC_NAMES)
def test_every_name_output_exposed_before_the_split_is_still_there(name: str) -> None:
    assert hasattr(output, name)


def test_every_name_other_modules_import_from_output_still_resolves() -> None:
    missing = sorted(name for name in _imports_from_output() if not hasattr(output, name))

    assert missing == []


@pytest.mark.parametrize(("name", "origin"), sorted(IMPORTED_BY_OUTPUT_BEFORE.items()))
def test_a_name_output_used_to_import_is_the_object_of_its_origin(
    name: str, origin: tuple[str, str]
) -> None:
    module, attribute = origin

    assert getattr(output, name) is getattr(importlib.import_module(module), attribute)


@pytest.mark.parametrize("name", CELLS_MOVED)
def test_a_cell_name_is_the_object_of_output_cells(name: str) -> None:
    cells = importlib.import_module(CELLS_MODULE)

    assert getattr(output, name) is getattr(cells, name)


@pytest.mark.parametrize("name", ERRORS_MOVED)
def test_an_error_name_is_the_object_of_output_errors(name: str) -> None:
    errors = importlib.import_module(ERRORS_MODULE)

    assert getattr(output, name) is getattr(errors, name)


@pytest.mark.parametrize("name", STAYS_IN_OUTPUT)
def test_the_monkeypatch_and_exit_code_names_are_defined_in_output(name: str) -> None:
    value = getattr(output, name)
    owner = getattr(value, "__module__", "sandfort_cli.output")

    assert owner == "sandfort_cli.output"


@pytest.mark.parametrize(
    ("module", "names"), [(CELLS_MODULE, CELLS_MOVED), (ERRORS_MODULE, ERRORS_MOVED)]
)
def test_moved_functions_and_classes_are_defined_in_their_new_module(
    module: str, names: tuple[str, ...]
) -> None:
    new = importlib.import_module(module)
    moved = [getattr(new, name) for name in names]
    code = [obj for obj in moved if inspect.isfunction(obj) or inspect.isclass(obj)]

    assert code, "the new module defines functions"
    assert [obj.__qualname__ for obj in code if obj.__module__ != module] == []


@pytest.mark.parametrize("module", ["output_cells", "output_errors"])
def test_a_new_module_never_imports_the_facade(module: str) -> None:
    tree = ast.parse((CLI_SRC / f"{module}.py").read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            imported.add(node.module or "")
            imported.update(f"{node.module}.{alias.name}" for alias in node.names)
        elif isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)

    assert "sandfort_cli.output" not in imported


def test_the_facade_is_at_most_900_lines_and_each_new_module_is_under_400() -> None:
    assert _line_count(OUTPUT_PY) <= OUTPUT_MAX_LINES
    assert _line_count(CLI_SRC / "output_cells.py") < NEW_MODULE_LIMIT
    assert _line_count(CLI_SRC / "output_errors.py") < NEW_MODULE_LIMIT


def test_patching_writes_to_terminal_on_output_still_changes_print_table(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("COLUMNS", raising=False)
    monkeypatch.setattr(output, "writes_to_terminal", lambda console: True)

    console = output._console()

    assert console.width != output.PIPED_TABLE_WIDTH


def test_patching_piped_table_width_on_output_still_narrows_print_table(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("COLUMNS", raising=False)
    monkeypatch.setattr(output, "writes_to_terminal", lambda console: False)
    monkeypatch.setattr(output, "PIPED_TABLE_WIDTH", NARROW_WIDTH)

    output.print_table("t", ("ID", "NOTE"), [("a", LONG_CELL)], free=("NOTE",))

    lines = capsys.readouterr().out.splitlines()
    assert max(len(line) for line in lines) <= NARROW_WIDTH
    assert LONG_CELL not in "\n".join(lines)


def test_output_console_is_not_a_terminal_console_when_the_probe_says_pipe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("COLUMNS", raising=False)
    monkeypatch.setattr(output, "writes_to_terminal", lambda console: False)
    seen: list[Console] = []
    monkeypatch.setattr(output, "PIPED_TABLE_WIDTH", NARROW_WIDTH)

    seen.append(output._console())

    assert seen[0].width == NARROW_WIDTH


def test_truncate_cell_cuts_at_a_cluster_through_the_moved_helper() -> None:
    cut = output.truncate_cell("ab" + FAMILY + "cdef", 6)

    assert cut == "ab" + ELLIPSIS_CHAR
    assert output.truncate_cell("ab" + FAMILY, 8) == "ab" + FAMILY

"""Round 108 (B47): ``sandfort_cli/sandboxes.py`` was split into modules under 400 lines.

The split changes no command, option, help text, exit code or json document. These tests pin
the size limit of every file that came out of it, the names other modules and tests still import
from ``sandfort_cli.sandboxes``, and the registration order of the ``sandbox`` commands (which
decides the order of ``sandfort sandbox --help``).
"""

import importlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python" / "src"))
sys.path.insert(0, str(ROOT / "cli" / "src"))

import pytest  # noqa: E402
import typer.main  # noqa: E402
from sandfort_cli import sandboxes  # noqa: E402
from sandfort_cli.main import create_app  # noqa: E402

CLI_SRC = ROOT / "cli" / "src" / "sandfort_cli"
LINE_LIMIT = 400
SPLIT_MODULES = (
    "sandboxes",
    "sandbox_common",
    "sandbox_view",
    "create_helpers",
    "create_cmd",
    "sandbox_cmd",
    "login_url",
    "login_keycheck",
    "login_flow",
    "login_cmd",
)

# Every name another module or a test imports from ``sandfort_cli.sandboxes``, or reads from it.
REEXPORTED = (
    "BARE_USERINFO_RE",
    "EXIT_USAGE",
    "INTEGER_METAVAR",
    "JSON_ERROR_EPILOG",
    "MASK",
    "MAX_ECHOED_URL_CHARS",
    "MAX_HOST_CHARS",
    "MAX_RAW_CHARS",
    "MAX_RELAYED_CHARS",
    "MAX_RELAYED_SCOPES",
    "NAME_CHECK_LOGGER",
    "PLAIN_DECIMAL_RE",
    "PLAIN_DIGITS_HINT",
    "PLUS_SIGN",
    "SANDBOX_METAVAR",
    "STOP_CAUSES",
    "STOP_CAUSE_METAVAR",
    "SURROUNDING_SPACES_HINT",
    "SandboxId",
    "UNDERSCORE_HINT",
    "USAGE_MESSAGE_CHARS",
    "USERINFO_ACROSS_BREAKS_RE",
    "USERINFO_ANYWHERE_RE",
    "USERINFO_REMOVED_CONFIGURED_NOTE",
    "check_configured_url",
    "drop_partial_url",
    "echo_url",
    "echo_value",
    "login",
    "misleads_as_digits",
    "parse_mount",
    "parse_optional_whole_number",
    "parse_pairs",
    "parse_plain_decimal",
    "parse_wait_timeout",
    "parse_whole_number",
    "probe_failure",
    "quiet_name_check",
    "ref_errors",
    "render_sandbox",
    "sandbox_app",
    "sanitise_text",
    "strip_userinfo",
    "usage_error_payload",
    "whole_number_hints",
)

SANDBOX_COMMAND_ORDER = (
    ("create", False),
    ("list", False),
    ("ls", True),
    ("get", False),
    ("isolation", False),
    ("stop", False),
    ("start", False),
    ("reset", False),
    ("rm", False),
    ("delete", True),
    ("brief", False),
    ("report-issue", False),
    ("issues", False),
    ("resize", False),
    ("egress", False),
)


@pytest.mark.parametrize("name", SPLIT_MODULES)
def test_every_file_of_the_split_stays_under_the_line_limit(name: str) -> None:
    path = CLI_SRC / f"{name}.py"

    assert path.is_file(), f"{path} does not exist"
    lines = len(path.read_text().splitlines())
    assert lines < LINE_LIMIT, f"{path.name} has {lines} lines, the limit is {LINE_LIMIT}"


@pytest.mark.parametrize("name", REEXPORTED)
def test_the_old_import_path_still_serves_the_name(name: str) -> None:
    assert hasattr(sandboxes, name), f"sandfort_cli.sandboxes lost {name}"


@pytest.mark.parametrize(
    ("name", "home"),
    [
        ("parse_whole_number", "sandbox_common"),
        ("sandbox_app", "sandbox_common"),
        ("quiet_name_check", "create_helpers"),
        ("render_sandbox", "sandbox_view"),
        ("check_configured_url", "login_url"),
        ("probe_failure", "login_url"),
        ("usage_error_payload", "login_flow"),
        ("login", "login_cmd"),
    ],
)
def test_a_reexported_name_is_the_object_of_its_new_module(name: str, home: str) -> None:
    module = importlib.import_module(f"sandfort_cli.{home}")

    assert getattr(sandboxes, name) is getattr(module, name)


def test_sandbox_commands_keep_their_registration_order() -> None:
    root = typer.main.get_command(create_app(None))

    commands = root.commands["sandbox"].commands  # type: ignore[attr-defined]

    assert tuple((name, bool(command.hidden)) for name, command in commands.items()) == (
        SANDBOX_COMMAND_ORDER
    )

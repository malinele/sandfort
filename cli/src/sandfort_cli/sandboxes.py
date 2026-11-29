"""The old home of ``login`` and the ``sandbox`` group, now a re-export hub.

The code lives in smaller modules; every name other modules and tests import from here keeps
this import path:

* ``sandbox_common``: the ``sandbox`` group, metavars, whole-number and KEY=VALUE parsers.
* ``create_helpers`` and ``create_cmd``: ``sandbox create`` (and the wait options of ``start``).
* ``sandbox_cmd`` and ``sandbox_view``: list, get, isolation, stop, start, reset and rm.
* ``login_url``, ``login_keycheck``, ``login_flow`` and ``login_cmd``: ``login``.
* ``sanitise`` and ``number_parsing``: the text sanitiser and the number helpers.

Importing this module registers the ``sandbox`` commands in the order ``create``, ``list``,
``ls``, ``get``, ``isolation``, ``stop``, ``start``, ``reset``, ``rm``, ``delete``, because
``create_cmd`` is imported before ``sandbox_cmd``. The order decides the order of
``sandfort sandbox --help``; ``tests/test_cli_sandboxes_split_r108.py`` pins it.
"""

from sandfort_cli.create_cmd import IsolationTier
from sandfort_cli.create_helpers import NAME_CHECK_LOGGER, parse_wait_timeout, quiet_name_check
from sandfort_cli.login_cmd import login
from sandfort_cli.login_flow import EXIT_USAGE, usage_error_payload
from sandfort_cli.login_url import (
    USERINFO_REMOVED_CONFIGURED_NOTE,
    check_configured_url,
    probe_failure,
    strip_userinfo,
)
from sandfort_cli.number_parsing import (
    PLAIN_DECIMAL_RE,
    PLAIN_DIGITS_HINT,
    PLUS_SIGN,
    SURROUNDING_SPACES_HINT,
    UNDERSCORE_HINT,
    misleads_as_digits,
    parse_plain_decimal,
    whole_number_hints,
)
from sandfort_cli.sandbox_cmd import STOP_CAUSE_METAVAR, STOP_CAUSES, ListOrder
from sandfort_cli.sandbox_common import (
    INTEGER_METAVAR,
    JSON_ERROR_EPILOG,
    SANDBOX_METAVAR,
    SandboxId,
    echo_value,
    parse_mount,
    parse_optional_whole_number,
    parse_pairs,
    parse_whole_number,
    ref_errors,
    sandbox_app,
)
from sandfort_cli.sandbox_view import render_sandbox
from sandfort_cli.sanitise import (
    BARE_USERINFO_RE,
    MASK,
    MAX_ECHOED_URL_CHARS,
    MAX_HOST_CHARS,
    MAX_RAW_CHARS,
    MAX_RELAYED_CHARS,
    MAX_RELAYED_SCOPES,
    USAGE_MESSAGE_CHARS,
    USERINFO_ACROSS_BREAKS_RE,
    USERINFO_ANYWHERE_RE,
    drop_partial_url,
    echo_url,
    sanitise_text,
)

__all__ = [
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
    "UNDERSCORE_HINT",
    "USAGE_MESSAGE_CHARS",
    "USERINFO_ACROSS_BREAKS_RE",
    "USERINFO_ANYWHERE_RE",
    "USERINFO_REMOVED_CONFIGURED_NOTE",
    "IsolationTier",
    "ListOrder",
    "SandboxId",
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
]

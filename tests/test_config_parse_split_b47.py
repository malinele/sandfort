"""B47: the pure parse helpers of ``sandfort.config`` live in ``sandfort.config_parse``.

``sandfort.config`` re-exports each moved name as the very same object, so every existing
``from sandfort.config import ...`` keeps working. ``config_parse`` never imports ``config``.
"""

import ast
import types
from pathlib import Path

import pytest

import sandfort.config as config
import sandfort.config_parse as config_parse

ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = ROOT / "src/sandfort/config.py"
PARSE_PATH = ROOT / "src/sandfort/config_parse.py"
CONFIG_LINE_CEILING = 980
PARSE_LINE_CEILING = 400

MOVED_FUNCTIONS = (
    "parse_fault_injection",
    "parse_cidrs",
    "parse_ports",
    "parse_dns_sink_address",
    "brings_own_network_stack",
    "parse_nameservers",
    "parse_tier_list",
    "is_reserved_env_name",
)
MOVED_CONSTANTS = (
    "ENV_PREFIX",
    "MAX_PORT",
    "GVISOR_RUNTIME_PREFIX",
    "KATA_RUNTIME_MARKER",
    "FAULT_RESIZE_COMMIT_FAIL",
    "FAULT_RESIZE_CREATE_FAIL",
    "FAULT_RESTORE_EXTRACT_HOLD",
    "FAULT_VOLUME_RECOVERY_CLEAR_FAIL",
    "VALID_FAULTS",
    "LIST_SEPARATOR",
    "TIER_LIST_SEPARATOR",
    "GVISOR_DNS_SEPARATOR",
    "DNS_SINK_PORT",
    "DNS_SINK_ADDRESS_VAR",
)


@pytest.mark.parametrize("name", MOVED_FUNCTIONS + MOVED_CONSTANTS)
def test_config_re_exports_the_config_parse_object(name: str) -> None:
    assert getattr(config, name) is getattr(config_parse, name)


def test_config_parse_keeps_the_separator_and_dns_sink_constants() -> None:
    assert config_parse.LIST_SEPARATOR == ","
    assert config_parse.TIER_LIST_SEPARATOR == ","
    assert config_parse.GVISOR_DNS_SEPARATOR == ","
    assert config_parse.DNS_SINK_PORT == "53"
    assert config_parse.DNS_SINK_ADDRESS_VAR == "SANDFORT_EGRESS_DNS_SINK_ADDRESS"


@pytest.mark.parametrize("name", MOVED_FUNCTIONS)
def test_each_moved_function_is_defined_in_config_parse(name: str) -> None:
    function = getattr(config_parse, name)

    assert isinstance(function, types.FunctionType)
    assert function.__module__ == "sandfort.config_parse"


def _imports_config(path: Path) -> bool:
    """True when the file imports ``sandfort.config`` itself or anything under it."""
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            if any(alias.name.split(".")[:2] == ["sandfort", "config"] for alias in node.names):
                return True
        elif isinstance(node, ast.ImportFrom):
            parts = (node.module or "").split(".")
            if node.level == 0 and parts[:2] == ["sandfort", "config"]:
                return True
            if (
                node.level == 0
                and parts == ["sandfort"]
                and any(alias.name == "config" for alias in node.names)
            ):
                return True
            if node.level > 0 and (
                parts[0] == "config" or any(alias.name == "config" for alias in node.names)
            ):
                return True
    return False


def test_config_parse_imports_nothing_from_sandfort_config() -> None:
    assert not _imports_config(PARSE_PATH)


def test_the_import_check_sees_a_config_import() -> None:
    assert _imports_config(CONFIG_PATH.parent / "api" / "app.py")


def test_config_py_and_config_parse_py_stay_under_their_line_ceilings() -> None:
    config_lines = len(CONFIG_PATH.read_text(encoding="utf-8").splitlines())
    parse_lines = len(PARSE_PATH.read_text(encoding="utf-8").splitlines())

    assert config_lines <= CONFIG_LINE_CEILING
    assert parse_lines < PARSE_LINE_CEILING


def test_the_moved_names_are_no_longer_defined_in_config_py() -> None:
    tree = ast.parse(CONFIG_PATH.read_text(encoding="utf-8"))
    defined = {node.name for node in tree.body if isinstance(node, ast.FunctionDef)}

    assert not defined & set(MOVED_FUNCTIONS)


# Error texts and canonical outputs, pinned so the move stays byte for byte.


def test_parse_fault_injection_text_and_result() -> None:
    assert config.parse_fault_injection(" Resize_Commit_Fail, resize_commit_fail ,") == (
        "resize_commit_fail",
    )
    with pytest.raises(ValueError) as caught:
        config.parse_fault_injection("nope")
    assert str(caught.value) == (
        "SANDFORT_FAULT_INJECTION: unknown fault 'nope'; known: "
        "('resize_commit_fail', 'resize_create_fail', 'restore_extract_hold', "
        "'volume_recovery_clear_fail')"
    )


def test_parse_cidrs_text_and_result() -> None:
    assert config.parse_cidrs("10.0.0.1/8, ::1/128,") == ("10.0.0.0/8", "::1/128")
    assert config.parse_cidrs("") == ()
    with pytest.raises(ValueError) as caught:
        config.parse_cidrs("10.0.0.0/8,zzz")
    assert str(caught.value) == "not a CIDR list: '10.0.0.0/8,zzz'"


@pytest.mark.parametrize("bad", ["0", "65536", "", "4 4", "x", "443,", "-1"])
def test_parse_ports_refuses_a_bad_entry_with_the_same_text(bad: str) -> None:
    with pytest.raises(ValueError) as caught:
        config.parse_ports(bad)

    assert str(caught.value) == f"not a port list: {bad!r}"


def test_parse_ports_result() -> None:
    assert config.parse_ports("443, 80") == (443, 80)
    assert config.parse_ports("65535") == (65535,)


def test_parse_dns_sink_address_text_and_result() -> None:
    assert config.parse_dns_sink_address(" 172.19.0.1:53 ") == "172.19.0.1"
    assert config.parse_dns_sink_address("   ") == ""
    for bad in ("172.19.0.1:54", "::1", "host", "1.2.3.4:"):
        with pytest.raises(ValueError) as caught:
            config.parse_dns_sink_address(bad, "X_VAR")
        assert str(caught.value) == (
            f"X_VAR {bad!r} is not a single IPv4 address (optionally with :53)"
        )
    with pytest.raises(ValueError) as default_name:
        config.parse_dns_sink_address("bad")
    assert str(default_name.value).startswith("SANDFORT_EGRESS_DNS_SINK_ADDRESS 'bad' ")


def test_brings_own_network_stack_follows_the_runtime_families() -> None:
    assert config.brings_own_network_stack("runsc") is True
    assert config.brings_own_network_stack(" Kata-QEMU ") is True
    assert config.brings_own_network_stack("runc") is False


def test_parse_nameservers_text_and_result() -> None:
    assert config.parse_nameservers("1.1.1.1, 2001:0db8::1") == ("1.1.1.1", "2001:db8::1")
    assert config.parse_nameservers("  ") == ()
    for bad in ("fe80::1%eth0", "dns"):
        with pytest.raises(ValueError) as caught:
            config.parse_nameservers(bad)
        assert str(caught.value) == (
            f"SANDFORT_GVISOR_DNS entry {bad!r} is not an IPv4 or IPv6 address"
        )
    with pytest.raises(ValueError) as empty:
        config.parse_nameservers("1.1.1.1,")
    assert str(empty.value) == "SANDFORT_GVISOR_DNS entry '' is not an IPv4 or IPv6 address"


def test_parse_tier_list_text_and_result() -> None:
    assert config.parse_tier_list(" GVISOR, container, gvisor,", "X") == ("gvisor", "container")
    assert config.parse_tier_list("", "X") == ()
    with pytest.raises(ValueError) as caught:
        config.parse_tier_list("bogus", "USERNS_HOST_TIERS")
    assert str(caught.value) == (
        "SANDFORT_USERNS_HOST_TIERS entry 'bogus' is not a tier;"
        " valid tiers: container, gvisor, microvm"
    )


def test_is_reserved_env_name_is_case_insensitive() -> None:
    assert config.is_reserved_env_name("sandfort_database_url")
    assert not config.is_reserved_env_name("PATH")

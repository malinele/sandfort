"""B47 (part 2): the egress, auth and runtime groups of ``sandfort.config`` move out, unchanged.

``sandfort.config`` stays the public facade: every name it exposed before the split is still
importable from it, ``Settings.from_env`` reads the same variables with the same defaults and
the same error texts, and the three new modules never import ``sandfort.config``.
"""

import ast
import dataclasses
import types
from pathlib import Path

import pytest

import sandfort.config as config
import sandfort.config_auth as config_auth
import sandfort.config_egress as config_egress
import sandfort.config_runtime as config_runtime

SRC = Path(__file__).resolve().parents[1] / "src" / "sandfort"
CONFIG_PATH = SRC / "config.py"
NEW_MODULES = {
    "config_egress": config_egress,
    "config_auth": config_auth,
    "config_runtime": config_runtime,
}
CONFIG_LINE_CEILING = 800
NEW_MODULE_LINE_CEILING = 400

# Names that moved, with the module that now defines them.
MOVED_FUNCTIONS = {
    "egress_limits_from": config_egress,
    "audit_chain_key_from": config_auth,
    "metrics_token_from": config_auth,
    "audit_signing_key_from": config_auth,
    "audit_signer_of": config_auth,
    "audit_chain_accept_unkeyed_from": config_auth,
    "check_tier_families": config_runtime,
    "parse_allowed_registries": config_runtime,
}
MOVED_CLASSES = {"EgressLimits": config_egress}
MOVED_CONSTANTS = {
    "DEFAULT_EGRESS_DENIED_CIDRS": config_egress,
    "DEFAULT_EGRESS_ALLOWED_PORTS": config_egress,
    "DEFAULT_EGRESS_MAX_CONNECTIONS": config_egress,
    "DEFAULT_EGRESS_IDLE_TIMEOUT_S": config_egress,
    "DEFAULT_EGRESS_TOKEN_TTL_S": config_egress,
    "MIN_EGRESS_TOKEN_TTL_S": config_egress,
    "MAX_EGRESS_TOKEN_TTL_S": config_egress,
    "MIN_SESSION_SECRET_CHARS": config_auth,
    "MIN_SESSION_TTL_S": config_auth,
    "MAX_SESSION_TTL_S": config_auth,
    "LOCAL_HOSTS": config_auth,
    "AUDIT_CHAIN_KEY_ENV": config_auth,
    "AUDIT_CHAIN_ACCEPT_UNKEYED_ENV": config_auth,
    "MIN_AUDIT_CHAIN_KEY_BYTES": config_auth,
    "METRICS_TOKEN_ENV": config_auth,
    "METRICS_TOKEN_PATTERN": config_auth,
    "SIGNING_WITHOUT_CHAIN_KEY": config_auth,
    "NODE_INTERNAL_URL_PATTERN": config_auth,
    "TRUE_WORDS": config_auth,
    "FALSE_WORDS": config_auth,
    "PREVIEW_DOMAIN_PATTERN": config_runtime,
    "PREVIEW_URL_SCHEMES": config_runtime,
    "PUBLIC_API_URL_PATTERN": config_runtime,
    "MAX_PREVIEW_IDLE_S": config_runtime,
    "CGROUP_PARENT_PATTERN": config_runtime,
    "BUILD_NETWORK_ENV": config_runtime,
    "BUILD_NETWORK_PATTERN": config_runtime,
    "ALLOWED_REGISTRIES_ENV": config_runtime,
    "REGISTRY_LIST_SEPARATOR": config_runtime,
    "REGISTRY_HOST_PATTERN": config_runtime,
    "RUNC_VERSION_PATTERN": config_runtime,
    "DEFAULT_GVISOR_DNS": config_runtime,
    "DEFAULT_USERNS_HOST_TIERS": config_runtime,
    "DEFAULT_REQUIRE_BUILD_RUNTIME": config_runtime,
    "DEFAULT_ALLOW_ROOT_SHARED_KERNEL": config_runtime,
    "DEFAULT_ALLOW_DEFAULT_RUNTIME_TIER": config_runtime,
}
# Private helpers that moved; Settings.from_env still reaches them through the facade.
MOVED_PRIVATE = {
    "_check_session_settings": config_auth,
    "_check_routing_settings": config_auth,
    "_isolation_settings": config_runtime,
    "_check_public_preview_url": config_runtime,
}

# Captured from the tree before the split (round 116 wave 2). Module objects such as ``os`` and
# ``re`` that config.py happens to import are left out on purpose.
# fmt: off
GOLDEN_ENV = {
    'SANDFORT_ENVIRONMENT': 'prod', 'SANDFORT_PORT': '9001',
    'SANDFORT_SESSION_SECRET': 'ssssssssssssssssssssssssssssssssssssssss',
    'SANDFORT_SESSION_TTL_S': '7200', 'SANDFORT_OIDC_ISSUER': 'https://idp.example',
    'SANDFORT_OIDC_JWKS_URL': 'https://idp.example/jwks', 'SANDFORT_OIDC_JWKS_CACHE_S': '60',
    'SANDFORT_AUDIT_CHAIN_KEY': 'kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk',
    'SANDFORT_AUDIT_CHAIN_ACCEPT_UNKEYED': 'no',
    'SANDFORT_METRICS_TOKEN': 'mmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmm',
    'SANDFORT_NODE_INTERNAL_URL': 'http://node-a:8000',
    'SANDFORT_ROUTING_SECRET': 'rrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr',
    'SANDFORT_EGRESS_ALLOWED_PORTS': '443,8443', 'SANDFORT_EGRESS_DENIED_CIDRS': '10.1.2.3/8',
    'SANDFORT_EGRESS_MAX_CONNECTIONS_PER_SANDBOX': '10',
    'SANDFORT_EGRESS_IDLE_TIMEOUT_S': '30', 'SANDFORT_EGRESS_TOKEN_TTL_S': '3600',
    'SANDFORT_EGRESS_SECRET': 'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee',
    'SANDFORT_PREVIEW_DOMAIN': 'Preview.Example.COM',
    'SANDFORT_PUBLIC_PREVIEW_URL': 'HTTPS://preview.example.com:8443/',
    'SANDFORT_ISOLATION_RUNTIMES': 'container=,gvisor=runsc',
    'SANDFORT_DEFAULT_ISOLATION': 'gvisor',
    'SANDFORT_ALLOWED_REGISTRIES': 'GHCR.io, registry.example.com:5000',
    'SANDFORT_CGROUP_PARENT': 'sandfort.slice', 'SANDFORT_BUILD_NETWORK': 'my-net',
    'SANDFORT_MIN_RUNC_VERSION': '1.1.12', 'SANDFORT_SCIM_DEFAULT_ROLE': 'developer',
    'SANDFORT_USERNS_HOST_TIERS': 'microvm,gvisor', 'SANDFORT_GVISOR_DNS': '9.9.9.9',
    'SANDFORT_ALLOW_ROOT_SHARED_KERNEL': 'true', 'SANDFORT_REQUIRE_BUILD_RUNTIME': '0',
}

GOLDEN_SETTINGS = {
    'allow_default_runtime_tier': False, 'allow_root_shared_kernel': True,
    'allow_unbounded_host': False,
    'allowed_registries': ('ghcr.io', 'registry.example.com:5000'), 'api_key_pepper': '',
    'audit_chain_accept_unkeyed': False,
    'audit_chain_key': 'kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk', 'audit_retention_days': 0,
    'audit_retention_interval_s': 3600, 'audit_signing_key': '',
    'auth_failure_limit_per_minute': 0, 'autostop_enabled': True, 'autostop_interval_s': 30,
    'build_network': 'my-net', 'build_sha': '', 'build_sha_file': '/app/BUILD_SHA',
    'cgroup_parent': 'sandfort.slice', 'container_runtime': '', 'database_max_overflow': 10,
    'database_pool_size': 5, 'database_url': 'sqlite+aiosqlite:///./sandfort.db',
    'default_block_network': False, 'default_exec_timeout_s': 60,
    'default_isolation': 'gvisor', 'default_org_max_disk_gib': None,
    'default_org_max_memory_mib': None, 'default_org_max_sandboxes': None,
    'default_org_max_vcpus': None, 'docker_bulk_threads': 48, 'docker_thread_limit': 64,
    'driver': 'docker', 'egress_acknowledged': False, 'egress_allowed_ports': (443, 8443),
    'egress_allowlist_max_entries': 16, 'egress_denied_cidrs': ('10.0.0.0/8',),
    'egress_dns_sink_address': '', 'egress_idle_timeout_s': 30, 'egress_max_connections': 10,
    'egress_policy_route_enabled': False, 'egress_probe': None,
    'egress_report_route_enabled': False, 'egress_summary_window_s': 3600,
    'egress_probe_image': 'alpine:3.20', 'egress_proxy_address': '',
    'egress_secret': 'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee', 'egress_tls_secret': '',
    'egress_token_ttl_s': 3600, 'enforce_block_network': False, 'enforce_disk_quota': False,
    'env': 'dev', 'environment': 'prod', 'exec_transcript_org_ids': [], 'fault_injection': (),
    'forwarded_allow_ips': '127.0.0.1', 'gc_enabled': True, 'gc_interval_s': 300,
    'gvisor_dns': '9.9.9.9', 'host': '127.0.0.1', 'host_capacity_cpu_millicores': 0,
    'host_capacity_memory_mib': 0, 'host_overcommit_factor': 1.0,
    'isolation_runtimes': (('container', ''), ('gvisor', 'runsc')),
    'job_execution_enabled': True, 'log_level': 'INFO', 'max_async_commands_per_org': 16,
    'max_exec_timeout_s': 3600, 'max_log_streams_per_org': 16, 'max_output_bytes': 1048576,
    'max_ptys_per_org': 8, 'max_request_body_bytes': 16777216,
    'max_sandbox_cpu_millicores': 4000, 'max_sandbox_disk_gib': 20,
    'max_sandbox_memory_mib': 8192, 'max_volume_transfers': 8,
    'max_volume_transfers_per_org': 2, 'metering_enabled': True,
    'metering_rollup_interval_s': 3600, 'metering_rollup_lookback_hours': 3,
    'metering_sample_interval_s': 300,
    'metrics_token': 'mmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmm', 'min_runc_version': '1.1.12',
    'node_heartbeat_enabled': True, 'node_heartbeat_interval_s': 15, 'node_id': 'local',
    'node_internal_url': 'http://node-a:8000', 'node_max_sandboxes': 0, 'oidc_audience': '',
    'oidc_issuer': 'https://idp.example', 'oidc_jwks_cache_s': 60,
    'oidc_jwks_url': 'https://idp.example/jwks', 'oidc_org_id': '', 'orphan_grace_s': 300,
    'port': 9001, 'preview_domain': 'preview.example.com', 'preview_idle_timeout_s': 300.0,
    'preview_max_concurrent': 4096, 'preview_max_concurrent_per_sandbox': 768,
    'preview_response_header_timeout_s': 300.0, 'proxy_enabled': False, 'proxy_port': 8001,
    'public_api_url': '', 'public_preview_url': 'https://preview.example.com:8443',
    'rate_limit_burst': 1000, 'rate_limit_enabled': True, 'rate_limit_refill_per_s': 100,
    'reconcile_enabled': True, 'reconcile_interval_s': 30, 'require_build_runtime': False,
    'require_userns_remap': False, 'role': 'all',
    'routing_secret': 'rrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr', 'routing_timeout_s': 5.0,
    'sandbox_jobs_enabled': False, 'scim_default_role': 'developer', 'scim_enabled': False,
    'seccomp_profile_path': '', 'session_secret': 'ssssssssssssssssssssssssssssssssssssssss',
    'session_ttl_s': 7200, 'status_notice_file': '', 'tracing_enabled': True,
    'tracing_exporter': 'none', 'unkeyed_audit_chain_acknowledged': False,
    'userns_host_tiers': ('microvm', 'gvisor'), 'volume_max_bytes': 0, 'warm_pool_size': 0,
    'webhook_allow_private_networks': False, 'webhook_dispatch_interval_s': 5,
    'webhook_dispatcher_enabled': True, 'webhook_require_https': True,
    'webhook_secret_key': '', 'webhook_timeout_s': 10,
}

PUBLIC_NAMES = {
    'ALLOWED_REGISTRIES_ENV', 'AUDIT_CHAIN_ACCEPT_UNKEYED_ENV', 'AUDIT_CHAIN_KEY_ENV',
    'AUDIT_SIGNING_KEY_ENV', 'BUILD_NETWORK_ENV', 'BUILD_NETWORK_PATTERN',
    'CGROUP_PARENT_PATTERN', 'DEFAULT_ALLOW_DEFAULT_RUNTIME_TIER',
    'DEFAULT_ALLOW_ROOT_SHARED_KERNEL', 'DEFAULT_EGRESS_ALLOWED_PORTS',
    'DEFAULT_EGRESS_DENIED_CIDRS', 'DEFAULT_EGRESS_IDLE_TIMEOUT_S',
    'DEFAULT_EGRESS_MAX_CONNECTIONS', 'DEFAULT_EGRESS_TOKEN_TTL_S', 'DEFAULT_GVISOR_DNS',
    'DEFAULT_NODE_ID', 'DEFAULT_REQUIRE_BUILD_RUNTIME', 'DEFAULT_TIER',
    'DEFAULT_USERNS_HOST_TIERS', 'DNS_SINK_ADDRESS_VAR', 'DNS_SINK_PORT', 'ENV_PREFIX',
    'EgressLimits', 'FALSE_WORDS', 'FAULT_RESIZE_COMMIT_FAIL', 'FAULT_RESIZE_CREATE_FAIL',
    'FAULT_RESTORE_EXTRACT_HOLD', 'FAULT_VOLUME_RECOVERY_CLEAR_FAIL', 'GVISOR',
    'GVISOR_DNS_SEPARATOR', 'GVISOR_RUNTIME_PREFIX', 'HeadSigner', 'KATA_RUNTIME_MARKER',
    'LIST_SEPARATOR', 'LOCAL_HOSTS', 'MAX_EGRESS_TOKEN_TTL_S', 'MAX_PORT',
    'MAX_PREVIEW_IDLE_S', 'MAX_SESSION_TTL_S', 'METRICS_TOKEN_ENV', 'METRICS_TOKEN_PATTERN',
    'MICROVM', 'MIN_AUDIT_CHAIN_KEY_BYTES', 'MIN_EGRESS_TOKEN_TTL_S',
    'MIN_SESSION_SECRET_CHARS', 'MIN_SESSION_TTL_S', 'NODE_INTERNAL_URL_PATTERN', 'OrgQuota',
    'OrgRole', 'PREVIEW_DOMAIN_PATTERN', 'PREVIEW_URL_SCHEMES', 'PROD_ENVIRONMENT',
    'PUBLIC_API_URL_PATTERN', 'REGISTRY_HOST_PATTERN', 'REGISTRY_LIST_SEPARATOR',
    'RUNC_VERSION_PATTERN', 'SIGNING_WITHOUT_CHAIN_KEY', 'Settings', 'TIER_LIST_SEPARATOR',
    'TRUE_WORDS', 'TierRuntimes', 'VALID_DRIVERS', 'VALID_ENVIRONMENTS', 'VALID_FAULTS',
    'VALID_ROLES', 'VALID_SCIM_ROLES', 'VALID_TRACE_EXPORTERS',
    'audit_chain_accept_unkeyed_from', 'audit_chain_key_from', 'audit_signer_of',
    'audit_signing_key_from', 'available_runtimes', 'brings_own_network_stack',
    'check_default_tier', 'check_tier_families', 'egress_limits_from', 'egress_secrets_from',
    'exec_transcript_org_ids_from', 'is_reserved_env_name', 'metrics_token_from',
    'parse_allowed_registries', 'parse_cidrs', 'parse_dns_sink_address',
    'parse_fault_injection', 'parse_nameservers', 'parse_ports', 'parse_tier_list',
    'parse_tier_runtimes', 'signer_from_text',
}
# fmt: on


@pytest.mark.parametrize("name", PUBLIC_NAMES)
def test_every_public_name_is_still_importable_from_config(name: str) -> None:
    assert hasattr(config, name)


@pytest.mark.parametrize("name", sorted(MOVED_CONSTANTS))
def test_a_moved_constant_is_the_same_object_in_config_and_its_module(name: str) -> None:
    assert getattr(config, name) is getattr(MOVED_CONSTANTS[name], name)


@pytest.mark.parametrize("name", sorted({**MOVED_FUNCTIONS, **MOVED_PRIVATE, **MOVED_CLASSES}))
def test_a_moved_callable_is_defined_in_its_module_and_shared_with_config(name: str) -> None:
    owners = {**MOVED_FUNCTIONS, **MOVED_PRIVATE, **MOVED_CLASSES}
    moved = getattr(owners[name], name)

    assert getattr(config, name) is moved
    assert isinstance(moved, types.FunctionType | type)
    assert moved.__module__ == owners[name].__name__


def test_the_moved_definitions_are_gone_from_config_py() -> None:
    tree = ast.parse(CONFIG_PATH.read_text(encoding="utf-8"))
    defined: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.FunctionDef | ast.ClassDef):
            defined.add(node.name)
        elif isinstance(node, ast.Assign):
            defined.update(t.id for t in node.targets if isinstance(t, ast.Name))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            defined.add(node.target.id)
    moved = set(MOVED_FUNCTIONS) | set(MOVED_PRIVATE) | set(MOVED_CLASSES) | set(MOVED_CONSTANTS)

    assert not defined & moved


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
            if node.level == 0 and parts == ["sandfort"]:
                if any(alias.name == "config" for alias in node.names):
                    return True
            if node.level > 0 and (
                parts[0] == "config" or any(alias.name == "config" for alias in node.names)
            ):
                return True
    return False


@pytest.mark.parametrize("module", sorted(NEW_MODULES))
def test_a_new_module_imports_nothing_from_sandfort_config(module: str) -> None:
    assert not _imports_config(SRC / f"{module}.py")


def test_the_import_check_sees_a_config_import() -> None:
    assert _imports_config(CONFIG_PATH.parent / "api" / "app.py")


@pytest.mark.parametrize("module", sorted(NEW_MODULES))
def test_a_new_module_stays_under_the_line_ceiling(module: str) -> None:
    lines = (SRC / f"{module}.py").read_text(encoding="utf-8").splitlines()

    assert len(lines) < NEW_MODULE_LINE_CEILING


def test_config_py_is_at_most_800_lines() -> None:
    assert len(CONFIG_PATH.read_text(encoding="utf-8").splitlines()) <= CONFIG_LINE_CEILING


def test_from_env_on_a_fixed_environment_equals_the_golden_settings() -> None:
    settings = config.Settings.from_env(GOLDEN_ENV)
    actual = dataclasses.asdict(settings)
    actual["exec_transcript_org_ids"] = sorted(actual["exec_transcript_org_ids"])

    assert actual == GOLDEN_SETTINGS


def test_the_defaults_of_a_bare_settings_are_unchanged() -> None:
    settings = config.Settings.from_env({})

    assert settings.egress_allowed_ports == (443, 80)
    assert settings.egress_token_ttl_s == 7 * 24 * 3600
    assert settings.audit_chain_accept_unkeyed is True
    assert settings.session_ttl_s == 3600
    assert settings.gvisor_dns == "1.1.1.1,8.8.8.8"
    assert settings.userns_host_tiers == ("microvm",)


# Error texts copied from the tree before the split.
ERROR_TEXTS = (
    (
        {"SANDFORT_SESSION_SECRET": "short"},
        "SANDFORT_SESSION_SECRET must be at least 32 characters",
    ),
    (
        {"SANDFORT_PUBLIC_PREVIEW_URL": "ftp://preview.localtest.me"},
        "SANDFORT_PUBLIC_PREVIEW_URL must start with http:// or https://,"
        " got 'ftp://preview.localtest.me'",
    ),
    (
        {"SANDFORT_EGRESS_ALLOWED_PORTS": "0"},
        "SANDFORT_EGRESS_ALLOWED_PORTS is invalid: not a port list: '0'",
    ),
    (
        {"SANDFORT_NODE_INTERNAL_URL": "http://h:1/x"},
        "SANDFORT_NODE_INTERNAL_URL must be http://host:port with no path, query or userinfo",
    ),
    (
        {"SANDFORT_AUDIT_CHAIN_KEY": "x"},
        "SANDFORT_AUDIT_CHAIN_KEY must be at least 32 bytes when set",
    ),
    (
        {"SANDFORT_ALLOWED_REGISTRIES": "https://ghcr.io"},
        "SANDFORT_ALLOWED_REGISTRIES entries are registry hosts such as ghcr.io or"
        " registry.example.com:5000; remove the scheme from 'https://ghcr.io'",
    ),
    (
        {"SANDFORT_ISOLATION_RUNTIMES": "gvisor=runc"},
        "SANDFORT_DEFAULT_ISOLATION: default tier 'container' is not available; available: gvisor",
    ),
    (
        {"SANDFORT_AUDIT_CHAIN_ACCEPT_UNKEYED": "maybe"},
        "SANDFORT_AUDIT_CHAIN_ACCEPT_UNKEYED must be a boolean, got 'maybe'",
    ),
    (
        {"SANDFORT_EGRESS_TOKEN_TTL_S": "5"},
        "SANDFORT_EGRESS_TOKEN_TTL_S must be an integer 60..34560000, got '5'",
    ),
    (
        {"SANDFORT_METRICS_TOKEN": "a b" * 20},
        "SANDFORT_METRICS_TOKEN must be printable ASCII without whitespace",
    ),
)


@pytest.mark.parametrize(("env", "text"), ERROR_TEXTS)
def test_an_invalid_value_raises_the_same_text(env: dict[str, str], text: str) -> None:
    with pytest.raises(ValueError) as caught:
        config.Settings.from_env(env)

    assert str(caught.value) == text


def test_the_signing_without_chain_key_text_is_unchanged() -> None:
    assert config.SIGNING_WITHOUT_CHAIN_KEY == (
        "SANDFORT_AUDIT_SIGNING_KEY is set without SANDFORT_AUDIT_CHAIN_KEY: signing needs the"
        " chain key, so audit heads would not be signed; set SANDFORT_AUDIT_CHAIN_KEY as well"
    )


def test_the_default_egress_denied_cidrs_are_unchanged() -> None:
    assert config.DEFAULT_EGRESS_DENIED_CIDRS == (
        "127.0.0.0/8",
        "::1/128",
        "169.254.0.0/16",
        "fe80::/10",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "fc00::/7",
    )


@pytest.mark.parametrize(
    "name",
    ["SANDFORT_AUDIT_CHAIN_KEY", "SANDFORT_METRICS_TOKEN", "SANDFORT_SESSION_SECRET"],
)
def test_the_thirty_two_character_minimum_of_a_secret_is_exact(name: str) -> None:
    with pytest.raises(ValueError):
        config.Settings.from_env({name: "k" * 31})

    config.Settings.from_env({name: "k" * 32})

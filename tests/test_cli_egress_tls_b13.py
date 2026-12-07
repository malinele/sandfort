"""B13 phase 1a, CLI part: ``--egress-tls-host`` on ``sandbox create`` and ``sandbox egress set``.

The flag is repeatable. Its value is ``host[;methods=GET,POST][;paths=/v1/,/v2/]`` and becomes one
``egress_tls`` rule in the request. A bad value is a usage error (exit 2) before any request. The
help texts must not claim that TLS is terminated.
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python" / "src"))
sys.path.insert(0, str(ROOT / "cli" / "src"))

import pytest  # noqa: E402
import respx  # noqa: E402
from sandfort_cli import config  # noqa: E402
from sandfort_cli.egress_tls_spec import parse_egress_tls_hosts  # noqa: E402
from sandfort_cli.main import create_app  # noqa: E402
from typer.testing import CliRunner  # noqa: E402

BASE = "http://sandfort.test"
KEY = "sf_test_key_do_not_print"
SID = "sbx_01HZZZZZZZZZZZZZZZZZZZZZZZ"
SANDBOXES_URL = "/v1/sandboxes"
SANDBOX_URL = f"{SANDBOXES_URL}/{SID}"
RUNNER = CliRunner()
EXIT_USAGE = 2
NO_TLS_FLAG = "--no-egress-tls-hosts"


def envelope(data):
    return {"success": True, "data": data, "error": None, "meta": None}


def sandbox_json(**extra):
    return {
        "id": SID,
        "name": "demo",
        "state": "started",
        "resources": {"cpu_millicores": 1000, "memory_mib": 2048, "disk_gib": 3},
        "network": {"block_all": False},
        "egress_allowlist": ["api.example.com"],
        "egress_policy_generation": 1,
        **extra,
    }


def invoke(args):
    return RUNNER.invoke(create_app(None), args)


def sent_body(route):
    return json.loads(route.calls.last.request.content)


@pytest.fixture(autouse=True)
def profile(monkeypatch, tmp_path):
    monkeypatch.setenv(config.CONFIG_DIR_ENV, str(tmp_path / "cfg"))
    monkeypatch.delenv(config.BASE_URL_ENV, raising=False)
    monkeypatch.delenv(config.API_KEY_ENV, raising=False)
    config.save_profile(BASE, KEY)


@pytest.fixture
def router():
    with respx.mock(base_url=BASE, assert_all_called=False) as mock:
        yield mock


@pytest.fixture
def create_route(router):
    return router.post(SANDBOXES_URL).respond(201, json=envelope(sandbox_json()))


@pytest.fixture
def patch_route(router):
    router.get(SANDBOX_URL).respond(200, json=envelope(sandbox_json()))
    return router.patch(SANDBOX_URL).respond(200, json=envelope(sandbox_json()))


def create_with(*tls_specs):
    args = ["sandbox", "create", "demo", "--egress", "api.example.com"]
    for spec in tls_specs:
        args += ["--egress-tls-host", spec]
    return invoke(args)


def set_with(*tls_specs, extra=()):
    args = ["sandbox", "egress", "set", SID, *extra]
    for spec in tls_specs:
        args += ["--egress-tls-host", spec]
    return invoke(args)


# --- sandbox create ----------------------------------------------------------------------


def test_create_sends_a_bare_host_as_one_rule(create_route):
    result = create_with("api.example.com")

    assert result.exit_code == 0, result.output
    assert sent_body(create_route)["egress_tls"] == [{"host": "api.example.com"}]


def test_create_sends_methods_and_paths(create_route):
    result = create_with("api.example.com;methods=GET,POST;paths=/v1/")

    assert result.exit_code == 0, result.output
    assert sent_body(create_route)["egress_tls"] == [
        {"host": "api.example.com", "methods": ["GET", "POST"], "path_prefixes": ["/v1/"]}
    ]


def test_create_sends_several_paths_and_either_key_order(create_route):
    result = create_with("api.example.com;paths=/v1/,/v2/;methods=PUT")

    assert result.exit_code == 0, result.output
    rule = sent_body(create_route)["egress_tls"][0]
    assert rule["path_prefixes"] == ["/v1/", "/v2/"]
    assert rule["methods"] == ["PUT"]


def test_create_repeated_flag_sends_two_rules(create_route):
    result = create_with("a.example.com", "b.example.com;methods=GET")

    assert result.exit_code == 0, result.output
    assert sent_body(create_route)["egress_tls"] == [
        {"host": "a.example.com"},
        {"host": "b.example.com", "methods": ["GET"]},
    ]


def test_create_without_the_flag_sends_no_egress_tls(create_route):
    result = invoke(["sandbox", "create", "demo", "--egress", "api.example.com"])

    assert result.exit_code == 0, result.output
    assert "egress_tls" not in sent_body(create_route)


# --- sandbox egress set ------------------------------------------------------------------


def test_egress_set_sends_the_rules_in_its_patch(patch_route):
    result = set_with("api.example.com;methods=GET,POST;paths=/v1/")

    assert result.exit_code == 0, result.output
    assert sent_body(patch_route) == {
        "egress_tls": [
            {"host": "api.example.com", "methods": ["GET", "POST"], "path_prefixes": ["/v1/"]}
        ]
    }


def test_egress_set_repeated_flag_sends_two_rules(patch_route):
    result = set_with("a.example.com", "b.example.com")

    assert result.exit_code == 0, result.output
    assert sent_body(patch_route)["egress_tls"] == [
        {"host": "a.example.com"},
        {"host": "b.example.com"},
    ]


def test_egress_set_allow_alone_sends_no_egress_tls(patch_route):
    result = set_with(extra=["--allow", "api.example.com"])

    assert result.exit_code == 0, result.output
    assert sent_body(patch_route) == {"egress_allowlist": ["api.example.com"]}


def test_egress_set_allow_and_rules_go_in_one_patch(router, patch_route):
    result = set_with("api.example.com;methods=GET", extra=["--allow", "api.example.com"])

    assert result.exit_code == 0, result.output
    assert patch_route.call_count == 1
    assert sent_body(patch_route) == {
        "egress_allowlist": ["api.example.com"],
        "egress_tls": [{"host": "api.example.com", "methods": ["GET"]}],
    }


def test_egress_set_deny_all_with_no_tls_hosts_clears_both_in_one_patch(router, patch_route):
    result = invoke(["sandbox", "egress", "set", SID, "--deny-all", NO_TLS_FLAG])

    assert result.exit_code == 0, result.output
    assert patch_route.call_count == 1
    assert sent_body(patch_route) == {"egress_allowlist": [], "egress_tls": []}


def test_egress_set_allow_with_no_tls_hosts_sends_an_empty_rule_list(patch_route):
    result = invoke(["sandbox", "egress", "set", SID, "--allow", "b.example.com", NO_TLS_FLAG])

    assert result.exit_code == 0, result.output
    assert sent_body(patch_route) == {"egress_allowlist": ["b.example.com"], "egress_tls": []}


def test_egress_set_no_tls_hosts_alone_clears_the_rules_only(patch_route):
    result = invoke(["sandbox", "egress", "set", SID, NO_TLS_FLAG])

    assert result.exit_code == 0, result.output
    assert sent_body(patch_route) == {"egress_tls": []}


def test_egress_set_no_tls_hosts_with_rules_is_a_usage_error(router, patch_route):
    result = set_with("api.example.com", extra=[NO_TLS_FLAG])

    assert result.exit_code == EXIT_USAGE, result.output
    assert NO_TLS_FLAG in result.output
    assert len(router.calls) == 0


def test_egress_set_deny_all_with_rules_is_a_usage_error(router, patch_route):
    result = set_with("api.example.com", extra=["--deny-all"])

    assert result.exit_code == EXIT_USAGE, result.output
    assert "--deny-all" in result.output
    assert len(router.calls) == 0


def test_egress_set_allow_and_deny_all_stay_exclusive_with_rules(router, patch_route):
    result = set_with("api.example.com", extra=["--allow", "x.example.com", "--deny-all"])

    assert result.exit_code == EXIT_USAGE, result.output
    assert len(router.calls) == 0


def test_egress_set_without_any_option_keeps_its_old_message(patch_route):
    result = invoke(["sandbox", "egress", "set", SID])

    assert result.exit_code == EXIT_USAGE
    assert "exactly one of --allow and --deny-all" in result.output
    assert patch_route.call_count == 0


# --- bad values: exit 2, no request ------------------------------------------------------

BAD_SPECS = (
    "",
    "   ",
    "https://x",
    "x/y",
    "x;foo=1",
    "x;methods=get",
    "x;methods=FOO",
    "x;methods=",
    "x;methods=GET,",
    "x;paths=",
    "x;paths=v1/",
    "x;paths=/a,",
    "x;methods=GET;methods=POST",
    "x;paths=/a;paths=/b",
    "x;",
    ";methods=GET",
    "x;methods",
    "x y",
    "u:pw@api.example.com",
    "https://u:pw@x",
    "x@y",
    "x:443",
    "x?y",
    "x#y",
    "x\x1b[31m",
    "x\u200b",
    "x\x00",
    "\u00e9.example.com",
    "x" * 254,
)


@pytest.mark.parametrize("spec", BAD_SPECS)
def test_create_bad_spec_is_a_usage_error_without_a_request(router, create_route, spec):
    result = create_with(spec)

    assert result.exit_code == EXIT_USAGE, result.output
    assert "--egress-tls-host" in result.output
    assert len(router.calls) == 0


@pytest.mark.parametrize("spec", BAD_SPECS)
def test_egress_set_bad_spec_is_a_usage_error_without_a_request(router, patch_route, spec):
    result = set_with(spec)

    assert result.exit_code == EXIT_USAGE, result.output
    assert len(router.calls) == 0


def test_userinfo_in_a_host_is_never_echoed(router, create_route):
    result = create_with("u:topsecret@api.example.com")

    assert result.exit_code == EXIT_USAGE, result.output
    assert "topsecret" not in result.output
    assert len(router.calls) == 0


def test_a_host_given_twice_is_a_usage_error_without_a_request(router, create_route):
    result = create_with("a.example.com", "a.example.com;methods=GET")

    assert result.exit_code == EXIT_USAGE, result.output
    assert len(router.calls) == 0


# --- parser unit ---------------------------------------------------------------------------


def test_parser_returns_none_for_no_flag():
    assert parse_egress_tls_hosts(None) is None
    assert parse_egress_tls_hosts([]) is None


def test_parser_builds_sdk_rules():
    rules = parse_egress_tls_hosts(["h.example.com;methods=GET;paths=/a/"])

    assert rules is not None
    assert (rules[0].host, rules[0].methods, rules[0].path_prefixes) == (
        "h.example.com",
        ("GET",),
        ("/a/",),
    )


# --- help texts --------------------------------------------------------------------------


@pytest.mark.parametrize("command", (["sandbox", "create"], ["sandbox", "egress", "set"]))
def test_help_hedges_termination(command):
    result = RUNNER.invoke(create_app(None), [*command, "--help"], terminal_width=200)
    flat = " ".join(result.output.split())

    assert result.exit_code == 0
    assert "--egress-tls-host" in flat
    assert "403" in flat
    assert "terminates TLS for" not in flat


def test_egress_set_help_names_the_clearing_flag_and_the_combined_patch():
    result = RUNNER.invoke(
        create_app(None), ["sandbox", "egress", "set", "--help"], terminal_width=200
    )
    flat = " ".join(result.output.split())

    assert result.exit_code == 0
    assert NO_TLS_FLAG in flat
    assert "one request" in flat

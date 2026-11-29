"""B54: ``sandfort sandbox brief <id>`` prints the sandbox briefing (text or ``--json``)."""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python" / "src"))
sys.path.insert(0, str(ROOT / "cli" / "src"))

import pytest  # noqa: E402
import respx  # noqa: E402
from sandfort_cli import config  # noqa: E402
from sandfort_cli.main import create_app  # noqa: E402
from sandfort_cli.output import shown  # noqa: E402
from sandfort_sdk.briefing import build_briefing  # noqa: E402
from sandfort_sdk.models import SandboxInfo  # noqa: E402
from typer.testing import CliRunner  # noqa: E402

BASE = "http://sandfort.test"
KEY = "sf_test_key_do_not_print"
SID = "sbx_01HZZZZZZZZZZZZZZZZZZZZZZZ"
SANDBOX_URL = f"/v1/sandboxes/{SID}"
RUNNER = CliRunner()
SECRET_VALUES = ("sf_live_0123456789abcdef", "proxy-pass-123", "egress.internal", "label-value-42")


def envelope(data):
    return {"success": True, "data": data, "error": None, "meta": None}


def error_envelope(code, message):
    error = {"code": code, "message": message, "details": {}, "request_id": "req_1"}
    return {"success": False, "data": None, "error": error, "meta": None}


def sandbox_json(**extra):
    return {
        "id": SID,
        "name": "demo",
        "state": "started",
        "resources": {"cpu_millicores": 1000, "memory_mib": 2048, "disk_gib": 3},
        "network": {"block_all": False},
        "isolation": "gvisor",
        "egress_allowlist": ["pypi.org"],
        "env": {
            "SANDFORT_API_KEY": "sf_live_0123456789abcdef",
            "HTTPS_PROXY": "http://sbx:proxy-pass-123@egress.internal:3128",
        },
        "labels": {"owner": "label-value-42"},
        "future_server_field": {"ignored": True},
        **extra,
    }


def invoke(args, *, as_json=False):
    return RUNNER.invoke(create_app(None), (["--json"] if as_json else []) + args)


def expected_text(**extra):
    return build_briefing(SandboxInfo.from_payload(sandbox_json(**extra)))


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


def route_get(router, **extra):
    return router.get(SANDBOX_URL).respond(200, json=envelope(sandbox_json(**extra)))


def test_brief_prints_the_builder_text(router):
    route = route_get(router)

    result = invoke(["sandbox", "brief", SID])

    assert result.exit_code == 0, result.output
    assert result.stdout == expected_text() + "\n"
    assert route.call_count == 1


def test_brief_text_names_the_tier_of_the_record(router):
    route_get(router, isolation="microvm")

    result = invoke(["sandbox", "brief", SID])

    assert 'isolation tier "microvm"' in result.stdout
    assert "Kata Containers" in result.stdout


def test_brief_json_prints_one_object_with_id_and_briefing(router):
    route_get(router)

    result = invoke(["sandbox", "brief", SID], as_json=True)

    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == {"id": SID, "briefing": expected_text()}


def test_brief_json_id_goes_through_the_output_sanitiser(router):
    odd_id = f"{SID}\x1b[31m{KEY}"
    router.get(SANDBOX_URL).respond(200, json=envelope(sandbox_json(id=odd_id)))

    result = invoke(["sandbox", "brief", SID], as_json=True)

    assert result.exit_code == 0, result.output
    assert shown(odd_id, KEY) != odd_id
    assert json.loads(result.stdout)["id"] == shown(odd_id, KEY)
    assert "\x1b" not in result.stdout
    assert KEY not in result.stdout


@pytest.mark.parametrize("as_json", [False, True])
def test_brief_output_has_no_env_label_proxy_or_token_values(router, as_json):
    route_get(router)

    result = invoke(["sandbox", "brief", SID], as_json=as_json)

    assert result.exit_code == 0, result.output
    for value in (*SECRET_VALUES, KEY):
        assert value not in result.stdout
        assert value not in result.stderr
    assert "SANDFORT_" not in result.stdout


def test_brief_resolves_a_name_before_getting_the_sandbox(router):
    router.get("/v1/sandboxes").respond(200, json=envelope([sandbox_json()]))
    route_get(router)

    result = invoke(["sandbox", "brief", "demo"])

    assert result.exit_code == 0, result.output
    assert result.stdout == expected_text() + "\n"


def test_brief_of_an_unknown_sandbox_exits_1_on_stderr(router):
    router.get(SANDBOX_URL).respond(404, json=error_envelope("NOT_FOUND", "sandbox not found"))

    result = invoke(["sandbox", "brief", SID])

    assert result.exit_code == 1
    assert "not found" in result.stderr
    assert result.stdout == ""


def test_brief_error_under_json_is_one_json_object_on_stdout(router):
    router.get(SANDBOX_URL).respond(404, json=error_envelope("NOT_FOUND", "sandbox not found"))

    result = invoke(["sandbox", "brief", SID], as_json=True)

    assert result.exit_code == 1
    assert json.loads(result.stdout)["error"]["message"] == "sandbox not found"


def test_brief_is_listed_in_the_sandbox_help():
    result = invoke(["sandbox", "--help"])

    assert result.exit_code == 0
    assert "brief" in result.stdout


def test_brief_help_says_it_changes_what_the_agent_knows_only():
    result = invoke(["sandbox", "brief", "--help"])

    assert result.exit_code == 0
    assert "does not enforce" in " ".join(result.stdout.split())

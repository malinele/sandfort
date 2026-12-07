"""B81 and B104 on the clients: ``key list --status expired`` and the ``platform_admin`` field.

Mock transport only (respx). There is no ``key get`` command and no ``GET /v1/api-keys/{id}``
route, so ``platform admin: yes`` is a line of ``key list``, printed once per platform admin
key and never for an ordinary one.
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
from sandfort_cli.main import create_app  # noqa: E402
from sandfort_sdk import ApiKeyInfo, Client  # noqa: E402
from typer.testing import CliRunner  # noqa: E402

BASE = "http://sandfort.test"
PROFILE_KEY = "sf_test_key_do_not_print"
KEYS_URL = "/v1/api-keys"
KEY_A = "key_01HZZZZZZZZZZZZZZZZZZZZZZA"
KEY_B = "key_01HZZZZZZZZZZZZZZZZZZZZZZB"
CREATED_AT = "2026-11-06T10:00:00+00:00"
PAST = "2026-11-07T10:00:00+00:00"
RUNNER = CliRunner()
PLATFORM_LINE = "platform admin: yes"


def envelope(data):
    return {"success": True, "data": data, "error": None, "meta": None}


def key_json(key_id=KEY_A, **extra):
    base = {
        "id": key_id,
        "name": "ci",
        "prefix": "sf_abcd",
        "scopes": ["sandboxes:read"],
        "sandbox_labels": None,
        "max_sandboxes": None,
        "created_at": CREATED_AT,
        "last_used_at": None,
        "expires_at": None,
        "revoked_at": None,
        "created_by": None,
    }
    return {**base, **extra}


def invoke(args, *, as_json=False):
    return RUNNER.invoke(create_app(), (["--json"] if as_json else []) + args)


@pytest.fixture(autouse=True)
def profile_env(monkeypatch, tmp_path):
    monkeypatch.setenv(config.CONFIG_DIR_ENV, str(tmp_path / "cfg"))
    monkeypatch.delenv(config.BASE_URL_ENV, raising=False)
    monkeypatch.delenv(config.API_KEY_ENV, raising=False)
    config.save_profile(BASE, PROFILE_KEY)


@pytest.fixture
def api():
    with respx.mock(base_url=BASE, assert_all_called=False) as router:
        yield router


def test_key_list_status_expired_sends_the_query_and_shows_the_expired_key(api):
    route = api.get(KEYS_URL).respond(
        200, json=envelope([key_json(KEY_A, status="expired", expires_at=PAST)])
    )

    result = invoke(["key", "list", "--status", "expired"])

    assert result.exit_code == 0, result.output
    assert route.calls.last.request.url.params["status"] == "expired"
    assert KEY_A in result.stdout and "expired" in result.stdout


def test_key_list_help_names_the_expired_choice():
    result = invoke(["key", "list", "--help"])

    assert result.exit_code == 0
    assert "expired" in result.stdout


def test_the_python_sdk_rejects_an_unknown_status_before_any_request(api):
    route = api.get(KEYS_URL).respond(200, json=envelope([]))

    with Client(base_url=BASE, api_key=PROFILE_KEY) as client:
        with pytest.raises(ValueError, match="expired"):
            client.list_api_keys(status="bogus")  # type: ignore[arg-type]
        assert client.list_api_keys(status="expired") == ()

    assert route.call_count == 1
    assert route.calls.last.request.url.params["status"] == "expired"


def test_platform_admin_is_false_when_the_field_is_absent():
    info = ApiKeyInfo.from_payload(key_json())

    assert info.platform_admin is False


@pytest.mark.parametrize("value", ["true", 1, "yes", None])
def test_platform_admin_is_false_for_a_value_that_is_not_the_boolean_true(value):
    info = ApiKeyInfo.from_payload(key_json(platform_admin=value))

    assert info.platform_admin is False


def test_platform_admin_is_read_from_the_payload():
    info = ApiKeyInfo.from_payload(key_json(platform_admin=True))

    assert info.platform_admin is True


def test_key_list_prints_the_platform_admin_line_only_for_a_platform_admin_key(api):
    rows = [key_json(KEY_A, platform_admin=True), key_json(KEY_B, platform_admin=False)]
    api.get(KEYS_URL).respond(200, json=envelope(rows))

    result = invoke(["key", "list"])

    assert result.exit_code == 0, result.output
    lines = [line for line in result.stdout.splitlines() if PLATFORM_LINE in line]
    assert len(lines) == 1 and KEY_A in lines[0] and KEY_B not in lines[0]


def test_key_list_prints_no_platform_admin_line_for_ordinary_keys(api):
    api.get(KEYS_URL).respond(200, json=envelope([key_json(KEY_A, platform_admin=False)]))

    result = invoke(["key", "list"])

    assert result.exit_code == 0
    assert PLATFORM_LINE not in result.stdout


def test_json_carries_platform_admin_and_defaults_it_to_false(api):
    api.get(KEYS_URL).respond(
        200, json=envelope([key_json(KEY_A, platform_admin=True), key_json(KEY_B)])
    )

    result = invoke(["key", "list"], as_json=True)

    rows = json.loads(result.stdout)
    assert result.exit_code == 0
    assert [row["platform_admin"] for row in rows] == [True, False]

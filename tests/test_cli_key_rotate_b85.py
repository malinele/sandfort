"""B85: ``sandfort key rotate <id>`` over the SDK ``rotate_api_key`` (mock transport, respx)."""

import json
import sys
import warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python" / "src"))
sys.path.insert(0, str(ROOT / "cli" / "src"))

import pytest  # noqa: E402
import respx  # noqa: E402
from sandfort_cli import config  # noqa: E402
from sandfort_cli.main import create_app  # noqa: E402
from typer.testing import CliRunner  # noqa: E402

BASE = "http://sandfort.test"
PROFILE_KEY = "sf_test_key_do_not_print"
SECRET = "sf_rotated_secret_shown_once"
KEYS_URL = "/v1/api-keys"
WHOAMI_URL = "/v1/auth/whoami"
CALLER = "key_admin"
OLD = "key_x"
NEW = "key_new"
CREATED_AT = "2026-11-06T10:00:00+00:00"
RUNNER = CliRunner()


def envelope(data):
    return {"success": True, "data": data, "error": None, "meta": None}


def error_envelope(code, message):
    error = {"code": code, "message": message, "details": {}, "request_id": "req_rot_1"}
    return {"success": False, "data": None, "error": error, "meta": None}


def key_json(key_id=OLD, **extra):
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
        "created_by": CALLER,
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


def routes(api, *, caller=CALLER, dependants=(), revoke_status=200):
    api.get(WHOAMI_URL).respond(
        200, json=envelope({"org_id": "org_1", "key_id": caller, "scopes": ["api_keys:admin"]})
    )
    api.get(KEYS_URL).respond(200, json=envelope([key_json(CALLER, name="admin"), key_json()]))
    create = api.post(KEYS_URL).respond(201, json=envelope(key_json(NEW) | {"key": SECRET}))
    if revoke_status == 200:
        revoked = envelope(
            key_json(revoked_at=CREATED_AT) | {"cascade": False, "dependants": list(dependants)}
        )
        revoke = api.delete(f"{KEYS_URL}/{OLD}").respond(200, json=revoked)
    else:
        body = error_envelope("INTERNAL_ERROR", "boom")
        revoke = api.delete(f"{KEYS_URL}/{OLD}").respond(revoke_status, json=body)
    return create, revoke


def test_rotate_prints_the_new_key_once_and_the_warning_on_stderr(api):
    create, revoke = routes(api)

    result = invoke(["key", "rotate", OLD])

    assert result.exit_code == 0, result.output
    assert result.stdout == f"{SECRET}\n"
    assert result.stderr.count("shown only once") == 1
    assert len(result.stderr.strip().splitlines()) == 1
    assert json.loads(create.calls.last.request.content)["name"] == "ci"
    assert revoke.call_count == 1
    assert "cascade" not in revoke.calls.last.request.url.params


def test_rotate_sends_a_new_name_and_an_expiry(api):
    create, _ = routes(api)

    result = invoke(["key", "rotate", OLD, "--name", "ci-2", "--expires-in-days", "30"])

    assert result.exit_code == 0, result.output
    body = json.loads(create.calls.last.request.content)
    assert body["name"] == "ci-2" and "expires_at" in body


def test_rotate_json_prints_the_whole_new_key_object(api):
    routes(api)

    result = invoke(["key", "rotate", OLD], as_json=True)

    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["id"] == NEW and data["key"] == SECRET


def test_self_rotation_exits_1_with_one_error_line_and_writes_nothing(api):
    create, revoke = routes(api, caller=OLD)

    result = invoke(["key", "rotate", OLD])

    assert result.exit_code == 1
    assert result.stdout == ""
    assert len(result.stderr.strip().splitlines()) == 1
    assert result.stderr.startswith("error: cannot rotate the key making the call")
    assert create.call_count == 0 and revoke.call_count == 0


def test_a_failed_revoke_still_prints_the_new_key_and_names_it_in_the_error(api):
    routes(api, revoke_status=500)

    result = invoke(["key", "rotate", OLD])

    assert result.exit_code == 1
    assert result.stdout == f"{SECRET}\n"
    assert NEW in result.stderr and "error:" in result.stderr


def test_a_failed_revoke_in_json_mode_is_one_document_with_the_new_key(api):
    routes(api, revoke_status=500)

    result = invoke(["key", "rotate", OLD], as_json=True)

    assert result.exit_code == 1
    document = json.loads(result.stdout)
    assert document["new_key"]["id"] == NEW and document["new_key"]["key"] == SECRET


def test_live_dependants_print_as_a_note_and_not_as_a_python_warning(api):
    routes(api, dependants=[key_json("key_child", name="child")])

    with warnings.catch_warnings(record=True) as seen:
        warnings.simplefilter("always")
        result = invoke(["key", "rotate", OLD])

    assert result.exit_code == 0, result.output
    assert "key_child" in result.stderr and "note:" in result.stderr
    assert not [w for w in seen if "DependantKeysWarning" in type(w.message).__name__]


def test_key_revoke_keeps_its_own_hint_without_a_second_python_warning(api):
    api.delete(f"{KEYS_URL}/{OLD}").respond(
        200,
        json=envelope(
            key_json(revoked_at=CREATED_AT)
            | {"cascade": False, "dependants": [key_json("key_child", name="child")]}
        ),
    )

    with warnings.catch_warnings(record=True) as seen:
        warnings.simplefilter("always")
        result = invoke(["key", "revoke", OLD])

    assert result.exit_code == 0, result.output
    assert result.stderr.count("key_child") == 2  # the listing line and the revoke hint
    assert not [w for w in seen if "DependantKeysWarning" in type(w.message).__name__]


def test_rotate_needs_a_key_id():
    result = invoke(["key", "rotate"])

    assert result.exit_code == 2


def test_rotate_rejects_a_bad_expiry_before_any_request(api):
    create, _ = routes(api)

    result = invoke(["key", "rotate", OLD, "--expires-in-days", "0"])

    assert result.exit_code == 2
    assert create.call_count == 0


def test_rotate_with_no_expiry_sends_no_expiry_for_a_key_that_had_one(api):
    create, _ = routes(api)
    api.get(KEYS_URL).respond(
        200,
        json=envelope(
            [key_json(CALLER, name="admin"), key_json(expires_at="2999-01-01T00:00:00Z")]
        ),
    )

    result = invoke(["key", "rotate", OLD, "--no-expiry"])

    assert result.exit_code == 0, result.output
    assert "expires_at" not in json.loads(create.calls.last.request.content)


def test_rotate_keeps_the_lifetime_of_an_expiring_key_by_default(api):
    create, _ = routes(api)
    api.get(KEYS_URL).respond(
        200,
        json=envelope(
            [key_json(CALLER, name="admin"), key_json(expires_at="2999-01-01T00:00:00Z")]
        ),
    )

    result = invoke(["key", "rotate", OLD])

    assert result.exit_code == 0, result.output
    assert "expires_at" in json.loads(create.calls.last.request.content)


def test_rotate_rejects_no_expiry_with_an_expiry_before_any_request(api):
    create, _ = routes(api)

    result = invoke(["key", "rotate", OLD, "--no-expiry", "--expires-in-days", "5"])

    assert result.exit_code == 2
    assert create.call_count == 0 and api.calls.call_count == 0


@pytest.mark.parametrize(
    ("old", "text"),
    [
        (key_json(expires_at="2026-01-01T00:00:00Z", status="expired"), "already expired"),
        (key_json(platform_admin=True), "platform-admin"),
    ],
)
def test_rotate_of_an_expired_or_platform_admin_key_exits_1_with_one_line(api, old, text):
    create, revoke = routes(api)
    api.get(KEYS_URL).respond(200, json=envelope([key_json(CALLER, name="admin"), old]))

    result = invoke(["key", "rotate", OLD])

    assert result.exit_code == 1
    assert result.stdout == ""
    assert len(result.stderr.strip().splitlines()) == 1 and text in result.stderr
    assert create.call_count == 0 and revoke.call_count == 0

"""Round 114 (B74, server phase 1): git url policy on clone, push and pull.

A userinfo password in any git url field (the clone ``url``, a push or pull ``remote`` given as a
url, ``remote_url``) answers 422 naming that field, with or without a credential, before any
driver exec. The password is never echoed in the response, the logs or the audit chain. A bare
username (``https://user@host/``) is still accepted and stripped for the audit row.

A credentialed clone, push or pull to ``http://`` on a host that is not loopback still runs in
this release, and the api logs exactly one warning naming the action and the host, never the
token. ``allow_insecure_http: true`` silences it; https and loopback http (``localhost``,
127.0.0.0/8, ``::1``) are silent, and an uncredentialed http clone is unchanged. A later release
refuses the credentialed http url unless ``allow_insecure_http`` is set.

FakeDriver argv checks with the ``test_toolbox_git`` helpers, httpx over ASGI.
"""

import logging
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

import git_redteam_support as support
from sandfort.drivers.fake import FakeDriver
from sandfort.toolbox.git_url_policy import has_userinfo_password, insecure_credential_host
from test_toolbox_git import (
    CREDENTIAL,
    FULL_ACCESS,
    REPO,
    TOKEN,
    URL,
    USERNAME,
    add_key,
    add_org,
    assert_token_absent,
    audit_events,
    create_sandbox,
    out,
    post_git,
    script,
)

app, client = support.app, support.client
PASSWORD = "hunter2-b74-secret"
SECRET_URL = f"https://{USERNAME}:{PASSWORD}@git.example.test/acme/app.git"
ROUTE_LOGGER = "sandfort.api.routes.toolbox.git"
HTTP_URL = "http://git.example.test/acme/app.git"
LOOPBACK_URLS = [
    "http://localhost:8080/acme/app.git",
    "http://127.0.0.5/acme/app.git",
    "http://[::1]:3000/acme/app.git",
]


def bound(**extra: Any) -> dict[str, Any]:
    return {"path": REPO, "credential": CREDENTIAL, "remote_url": URL, "branch": "main", **extra}


def fake(app: FastAPI) -> FakeDriver:
    driver = app.state.driver
    assert isinstance(driver, FakeDriver)
    return driver


@pytest.fixture
async def org_id(app: FastAPI) -> str:
    return await add_org(app, "acme")


@pytest.fixture
async def key(app: FastAPI, org_id: str) -> str:
    return await add_key(app, org_id, FULL_ACCESS)


def route_warnings(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [
        record
        for record in caplog.records
        if record.name == ROUTE_LOGGER and record.levelno == logging.WARNING
    ]


# --- userinfo password refused ------------------------------------------------------------

REFUSED = [
    ("clone", {"url": SECRET_URL, "path": REPO}, "url"),
    ("clone", {"url": SECRET_URL, "path": REPO, "credential": CREDENTIAL}, "url"),
    ("clone", {"url": f"ssh://git:{PASSWORD}@git.example.test/r.git", "path": REPO}, "url"),
    ("clone", {"url": f"https://:{PASSWORD}@git.example.test/r.git", "path": REPO}, "url"),
    ("push", {"path": REPO, "remote": SECRET_URL}, "remote"),
    ("pull", {"path": REPO, "remote": SECRET_URL}, "remote"),
    ("push", bound(remote=SECRET_URL), "remote"),
    ("push", bound(remote_url=SECRET_URL), "remote_url"),
    ("pull", bound(remote_url=SECRET_URL), "remote_url"),
    # Review: git and curl take 1 to 3 slashes after the scheme and still send ``user:secret``
    # as Basic auth, so ``https:///user:secret@host`` is a userinfo password too.
    ("clone", {"url": f"http:///git:{PASSWORD}@git.example.test/r.git", "path": REPO}, "url"),
    ("clone", {"url": f"https:///git:{PASSWORD}@git.example.test/r.git", "path": REPO}, "url"),
    ("push", {"path": REPO, "remote": f"https:///git:{PASSWORD}@git.example.test/r.git"}, "remote"),
    ("pull", {"path": REPO, "remote": f"http:///git:{PASSWORD}@git.example.test/r.git"}, "remote"),
]


@pytest.mark.parametrize(("action", "payload", "field"), REFUSED)
async def test_a_userinfo_password_answers_422_naming_the_field_without_echo_or_exec(
    client: httpx.AsyncClient,
    key: str,
    app: FastAPI,
    org_id: str,
    caplog: pytest.LogCaptureFixture,
    action: str,
    payload: dict[str, Any],
    field: str,
) -> None:
    caplog.set_level(logging.DEBUG)
    sandbox_id = await create_sandbox(client, key)
    handler = script(fake(app))

    response = await post_git(client, key, sandbox_id, action, payload, status=422)

    error = response.json()["error"]
    assert error["code"] == "VALIDATION_ERROR"
    assert [issue["loc"] for issue in error["details"]["errors"]] == [["body", field]]
    assert PASSWORD not in response.text and TOKEN not in response.text
    assert handler.seen == []
    assert PASSWORD not in caplog.text and TOKEN not in caplog.text
    rows = await audit_events(app, org_id)
    assert not [row for row in rows if row.action.startswith("toolbox.git.")]
    assert all(PASSWORD not in row.model_dump_json() for row in rows)


@pytest.mark.parametrize("action", ["clone", "push", "pull"])
async def test_a_bare_username_is_accepted_and_stripped_for_the_audit_row(
    client: httpx.AsyncClient, key: str, app: FastAPI, org_id: str, action: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(fake(app))
    user_url = f"https://{USERNAME}@git.example.test/acme/app.git"
    payload = (
        {"url": user_url, "path": REPO, "credential": CREDENTIAL}
        if action == "clone"
        else bound(remote_url=user_url)
    )

    await post_git(client, key, sandbox_id, action, payload)

    field = "url" if action == "clone" else "remote_url"
    events = [
        row for row in await audit_events(app, org_id) if row.action == f"toolbox.git.{action}"
    ]
    assert [event.details[field] for event in events] == [URL]
    assert_token_absent(handler.seen)


@pytest.mark.parametrize("action", ["push", "pull"])
async def test_a_bare_username_in_a_push_or_pull_remote_is_stripped_for_the_audit_row(
    client: httpx.AsyncClient, key: str, app: FastAPI, org_id: str, action: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    script(fake(app))
    user_url = f"https://{USERNAME}@git.example.test/acme/app.git"

    await post_git(client, key, sandbox_id, action, {"path": REPO, "remote": user_url})

    events = [
        row for row in await audit_events(app, org_id) if row.action == f"toolbox.git.{action}"
    ]
    assert [event.details["remote"] for event in events] == [URL]
    assert all(USERNAME not in event.details["remote"] for event in events)


# --- credentialed http: phase 1 warning ---------------------------------------------------


def credentialed(action: str, url: str, **extra: Any) -> dict[str, Any]:
    if action == "clone":
        return {"url": url, "path": REPO, "credential": CREDENTIAL, **extra}
    return bound(remote_url=url, **extra)


@pytest.mark.parametrize("action", ["clone", "push", "pull"])
async def test_credentialed_http_to_a_remote_host_runs_and_logs_one_warning(
    client: httpx.AsyncClient, key: str, app: FastAPI, caplog: pytest.LogCaptureFixture, action: str
) -> None:
    caplog.set_level(logging.DEBUG)
    sandbox_id = await create_sandbox(client, key)
    handler = script(fake(app), git={"remote": out(HTTP_URL + "\n")})

    await post_git(client, key, sandbox_id, action, credentialed(action, HTTP_URL))

    warnings = route_warnings(caplog)
    assert len(warnings) == 1
    message = warnings[0].getMessage()
    assert action in message and "git.example.test" in message
    assert "allow_insecure_http" in message
    assert TOKEN not in caplog.text
    assert_token_absent(handler.seen)


async def test_a_refused_credentialed_http_call_logs_a_request_notice_not_a_sent_claim(
    client: httpx.AsyncClient, key: str, app: FastAPI, caplog: pytest.LogCaptureFixture
) -> None:
    # The warning is logged before the toolbox validates the call, so it must not claim that
    # the credential was sent: a refused call (here an invalid branch) runs nothing.
    caplog.set_level(logging.DEBUG)
    sandbox_id = await create_sandbox(client, key)
    handler = script(fake(app), git={"remote": out(HTTP_URL + "\n")})
    payload = credentialed("push", HTTP_URL, branch="a:b")

    await post_git(client, key, sandbox_id, "push", payload, status=422)

    assert handler.seen == []
    messages = [record.getMessage() for record in route_warnings(caplog)]
    assert len(messages) == 1
    assert "request" in messages[0] and "git.example.test" in messages[0]
    assert "sends the credential" not in messages[0]
    assert TOKEN not in caplog.text


@pytest.mark.parametrize("action", ["clone", "push", "pull"])
async def test_allow_insecure_http_silences_the_warning(
    client: httpx.AsyncClient, key: str, app: FastAPI, caplog: pytest.LogCaptureFixture, action: str
) -> None:
    caplog.set_level(logging.DEBUG)
    sandbox_id = await create_sandbox(client, key)
    script(fake(app), git={"remote": out(HTTP_URL + "\n")})
    payload = credentialed(action, HTTP_URL, allow_insecure_http=True)

    await post_git(client, key, sandbox_id, action, payload)

    assert route_warnings(caplog) == []


@pytest.mark.parametrize("url", [URL, *LOOPBACK_URLS])
@pytest.mark.parametrize("action", ["clone", "push", "pull"])
async def test_https_and_loopback_http_are_silent(
    client: httpx.AsyncClient,
    key: str,
    app: FastAPI,
    caplog: pytest.LogCaptureFixture,
    action: str,
    url: str,
) -> None:
    caplog.set_level(logging.DEBUG)
    sandbox_id = await create_sandbox(client, key)
    script(fake(app), git={"remote": out(url + "\n")})

    await post_git(client, key, sandbox_id, action, credentialed(action, url))

    assert route_warnings(caplog) == []


async def test_an_uncredentialed_http_clone_is_unchanged(
    client: httpx.AsyncClient, key: str, app: FastAPI, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    sandbox_id = await create_sandbox(client, key)
    handler = script(fake(app))

    await post_git(client, key, sandbox_id, "clone", {"url": HTTP_URL, "path": REPO})

    assert route_warnings(caplog) == []
    assert [argv[-2:] for argv in handler.argvs()] == [[HTTP_URL, REPO]]


# --- the flag on the wire -----------------------------------------------------------------


@pytest.mark.parametrize("action", ["clone", "push", "pull"])
async def test_allow_insecure_http_is_a_strict_optional_bool_and_extra_fields_still_fail(
    client: httpx.AsyncClient, key: str, app: FastAPI, action: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(fake(app))

    for value in ("yes", 1, None):
        payload = credentialed(action, URL, allow_insecure_http=value)
        response = await post_git(client, key, sandbox_id, action, payload, status=422)
        issues = response.json()["error"]["details"]["errors"]
        assert [issue["loc"] for issue in issues] == [["body", "allow_insecure_http"]]
        assert [issue["type"] for issue in issues] == ["bool_type"]  # the field exists
    unknown = credentialed(action, URL, allow_insecure_https=True)
    response = await post_git(client, key, sandbox_id, action, unknown, status=422)
    assert [i["loc"] for i in response.json()["error"]["details"]["errors"]] == [
        ["body", "allow_insecure_https"]
    ]
    assert handler.seen == []


# --- mutation round: url policy rules from the requirement --------------------------------
# Requirement (decisions.md round 114, B74): a password in a url's userinfo is refused in any
# scheme, a bare user name or a ``:`` outside the userinfo is not, and the credentialed-http
# warning covers every host that is not loopback (private ranges included, they are not
# loopback), while ``localhost`` stays silent in its absolute form too.

PASSWORD_URLS = [
    f"https://us@er:{PASSWORD}@git.example.test/r.git",  # curl splits at the last "@"
    f"https://user:p@ss{PASSWORD}@git.example.test/r.git",
]
NOT_PASSWORD_URLS = [
    f"https://{USERNAME}@git.example.test:8443/acme/app.git",  # port after a bare user name
    "https://git.example.test:8443/acme/app.git",
    "https://git.example.test?ref=a:b@c",  # "@" and ":" only in the query
    "https://git.example.test#frag:a@b",  # ... or in the fragment
    "https://git.example.test/team@x:y/app.git",  # ... or in the path
    f"{USERNAME}@git.example.test:acme/app.git",  # scp-like has no password syntax
]


@pytest.mark.parametrize("url", PASSWORD_URLS)
def test_has_userinfo_password_splits_the_userinfo_at_the_last_at_sign(url: str) -> None:
    assert has_userinfo_password(url) is True


@pytest.mark.parametrize("url", NOT_PASSWORD_URLS)
def test_has_userinfo_password_ignores_colons_outside_the_userinfo(url: str) -> None:
    assert has_userinfo_password(url) is False


@pytest.mark.parametrize("url", NOT_PASSWORD_URLS[:5])
async def test_a_colon_outside_the_userinfo_is_not_refused_by_the_api(
    client: httpx.AsyncClient, key: str, app: FastAPI, url: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    script(fake(app))

    await post_git(client, key, sandbox_id, "clone", {"url": url, "path": REPO})


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost./acme/app.git",
        "http://LOCALHOST/acme/app.git",
        "http://127.0.0.1/acme/app.git",
        "http://[::1]/acme/app.git",
    ],
)
def test_loopback_forms_are_not_insecure_hosts(url: str) -> None:
    assert insecure_credential_host(url) is None


@pytest.mark.parametrize(
    ("url", "host"),
    [
        ("http://10.0.0.5/acme/app.git", "10.0.0.5"),
        ("http://192.168.1.10:8080/acme/app.git", "192.168.1.10"),
        ("http://172.16.4.2/acme/app.git", "172.16.4.2"),
        ("http://169.254.169.254/latest", "169.254.169.254"),
        ("http://203.0.113.9/acme/app.git", "203.0.113.9"),
        ("http://user@git.example.test/acme/app.git", "git.example.test"),
    ],
)
def test_a_non_loopback_http_host_is_reported_without_userinfo(url: str, host: str) -> None:
    assert insecure_credential_host(url) == host


@pytest.mark.parametrize("url", ["http:///acme/app.git", "http://", "https://git.example.test/r"])
def test_an_http_url_without_a_host_and_non_http_urls_have_no_insecure_host(url: str) -> None:
    assert insecure_credential_host(url) is None


@pytest.mark.parametrize("action", ["clone", "push", "pull"])
@pytest.mark.parametrize("url", ["http://10.0.0.5/acme/app.git", "http://192.168.1.10/a/b.git"])
async def test_credentialed_http_to_a_private_address_still_warns(
    client: httpx.AsyncClient,
    key: str,
    app: FastAPI,
    caplog: pytest.LogCaptureFixture,
    action: str,
    url: str,
) -> None:
    caplog.set_level(logging.DEBUG)
    sandbox_id = await create_sandbox(client, key)
    script(fake(app), git={"remote": out(url + "\n")})

    await post_git(client, key, sandbox_id, action, credentialed(action, url))

    assert len(route_warnings(caplog)) == 1


# --- mutation round, survivors: whitespace around a url and a missing scheme --------------


@pytest.mark.parametrize("url", ["http://localhost ", "  http://LOCALHOST. ", "http://127.0.0.1\n"])
def test_trailing_whitespace_does_not_turn_a_loopback_host_into_an_insecure_one(url: str) -> None:
    assert insecure_credential_host(url) is None


@pytest.mark.parametrize(
    ("url", "host"),
    [("http://10.0.0.5 ", "10.0.0.5"), ("  http://git.example.test\t", "git.example.test")],
)
def test_the_reported_host_has_no_surrounding_whitespace(url: str, host: str) -> None:
    assert insecure_credential_host(url) == host


@pytest.mark.parametrize(
    "url", [f"://user:{PASSWORD}@git.example.test/r.git", f"  ://user:{PASSWORD}@h/r.git"]
)
def test_a_value_without_a_scheme_is_not_a_scheme_url_and_has_no_userinfo_password(
    url: str,
) -> None:
    assert has_userinfo_password(url) is False

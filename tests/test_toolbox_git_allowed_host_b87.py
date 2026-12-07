"""Round 116 (B87, server half): ``credential.allowed_host`` binds a git credential to one host.

The field is optional. It is ``host`` or ``host:port`` (at most 255 characters, no scheme,
userinfo, path or whitespace), compared without case and with the scheme's default port left
out on both sides. When the clone ``url`` or the push or pull ``remote_url`` names another host
or port, the request answers 422 ``VALIDATION_ERROR`` located at ``credential.allowed_host``
before anything runs in the sandbox, and the token is never echoed. Without the field nothing
changes.

FakeDriver argv checks with the ``git_toolbox_support`` helpers, httpx over ASGI.
"""

import json
from typing import Any

import httpx
import pytest

import git_toolbox_support as support
from git_toolbox_support import (
    CREDENTIAL,
    REPO,
    TOKEN,
    URL,
    assert_token_absent,
    create_sandbox,
    out,
    post_git,
    script,
    sync_requests,
)
from sandfort.api.openapi import OPENAPI_PATH, build_document
from sandfort.drivers.fake import FakeDriver
from sandfort.toolbox.git_credentials import strip_userinfo
from sandfort.toolbox.git_url_policy import (
    allowed_host_matches,
    is_allowed_host,
)

app, client, driver = support.app, support.client, support.driver  # the support fixtures
key, org_id = support.key, support.org_id
ACTIONS = ["clone", "push", "pull"]
FIELD_LOC = ["body", "credential", "allowed_host"]
HOST = "git.example.test"
OTHER_URL = "https://other.example.test/acme/app.git"
MAX_ALLOWED_HOST = 255


def credential(allowed_host: str | None) -> dict[str, Any]:
    if allowed_host is None:
        return dict(CREDENTIAL)
    return {**CREDENTIAL, "allowed_host": allowed_host}


def payload(action: str, url: str, allowed_host: str | None) -> dict[str, Any]:
    if action == "clone":
        return {"url": url, "path": REPO, "credential": credential(allowed_host)}
    return {
        "path": REPO,
        "branch": "main",
        "credential": credential(allowed_host),
        "remote_url": url,
    }


MISMATCH_TYPE = "git_allowed_host_mismatch"
# A long value fails the field's maxLength first. Before B87 an unknown key answered
# ``extra_forbidden`` at the same place, so the type is what proves the new check ran.
SHAPE_TYPES = {"git_allowed_host", "string_too_long"}


def assert_refused_on_allowed_host(response: httpx.Response, types: set[str]) -> None:
    error = response.json()["error"]
    assert error["code"] == "VALIDATION_ERROR"
    issues = error["details"]["errors"]
    assert [issue["loc"] for issue in issues] == [FIELD_LOC]
    assert {issue["type"] for issue in issues} <= types
    assert TOKEN not in response.text


# --- the comparison refuses another host or port before anything runs ---------------------


@pytest.mark.parametrize(
    ("allowed_host", "url"),
    [
        (HOST, OTHER_URL),
        (f"{HOST}:8443", URL),
        (HOST, f"https://{HOST}:8443/acme/app.git"),
        (f"{HOST}:80", URL),
        (HOST, f"https://evil.example/{HOST}/app.git"),
        (HOST, f"https://{HOST}.evil.example/acme/app.git"),
    ],
)
@pytest.mark.parametrize("action", ACTIONS)
async def test_another_host_or_port_answers_422_on_allowed_host_with_no_exec(
    client: httpx.AsyncClient,
    key: str,
    driver: FakeDriver,
    action: str,
    allowed_host: str,
    url: str,
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(driver, git={"remote": out(url + "\n")})

    response = await post_git(
        client, key, sandbox_id, action, payload(action, url, allowed_host), status=422
    )

    assert_refused_on_allowed_host(response, {MISMATCH_TYPE})
    assert handler.seen == []


SAME_HOST = [HOST, "GIT.example.test", f"{HOST}:443", "Git.Example.Test:443"]


@pytest.mark.parametrize("allowed_host", SAME_HOST)
@pytest.mark.parametrize("action", ACTIONS)
async def test_the_same_host_in_any_case_or_with_the_default_port_runs(
    client: httpx.AsyncClient, key: str, driver: FakeDriver, action: str, allowed_host: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(driver)

    await post_git(client, key, sandbox_id, action, payload(action, URL, allowed_host))

    synced = handler.git_requests() if action == "clone" else sync_requests(handler, action)
    assert synced
    assert_token_absent(handler.seen)


@pytest.mark.parametrize("action", ACTIONS)
async def test_an_absent_allowed_host_behaves_as_before(
    client: httpx.AsyncClient, key: str, driver: FakeDriver, action: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(driver)

    await post_git(client, key, sandbox_id, action, payload(action, URL, None))

    assert handler.git_requests()


@pytest.mark.parametrize("action", ACTIONS)
async def test_a_null_allowed_host_behaves_as_absent(
    client: httpx.AsyncClient, key: str, driver: FakeDriver, action: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(driver)
    body = payload(action, OTHER_URL, None)
    body["credential"]["allowed_host"] = None
    if action != "clone":
        handler.git["remote"] = out(OTHER_URL + "\n")

    await post_git(client, key, sandbox_id, action, body)

    assert handler.git_requests()


# --- the shape of the field ------------------------------------------------------------------

MALFORMED = [
    "https://x",
    "u@x",
    "x/p",
    " x",
    "x ",
    "h" * (MAX_ALLOWED_HOST + 1),
    "",
    "x:0",
    "x:65536",
    "x:",
    "x?y",
    "x#y",
    "a b",
    "x\\y",
    "Kernel.org",  # the Kelvin sign lowercases to an ASCII "k"
    "git.example.test\n",
]


@pytest.mark.parametrize("value", MALFORMED)
@pytest.mark.parametrize("action", ACTIONS)
async def test_a_malformed_allowed_host_answers_422_on_the_field_with_no_exec(
    client: httpx.AsyncClient, key: str, driver: FakeDriver, action: str, value: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(driver)

    body = payload(action, URL, value)
    response = await post_git(client, key, sandbox_id, action, body, status=422)

    assert_refused_on_allowed_host(response, SHAPE_TYPES)
    assert handler.seen == []


async def test_a_non_string_allowed_host_answers_422_on_the_field(
    client: httpx.AsyncClient, key: str, driver: FakeDriver
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(driver)
    body = payload("clone", URL, None)
    body["credential"]["allowed_host"] = 443

    response = await post_git(client, key, sandbox_id, "clone", body, status=422)

    assert_refused_on_allowed_host(response, {"string_type"})
    assert handler.seen == []


# --- the pure rules ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [HOST, f"{HOST}:8443", "10.0.0.5:1", "h:65535", "[::1]:8443", "example.com.", "A.B.C"],
)
def test_is_allowed_host_accepts_host_and_port(value: str) -> None:
    assert is_allowed_host(value)


@pytest.mark.parametrize("value", MALFORMED + ["a" * 64, "a" * 64 + ".example.com", "x:1:2"])
def test_is_allowed_host_refuses_malformed_values(value: str) -> None:
    assert not is_allowed_host(value)


def test_the_longest_allowed_host_is_accepted() -> None:
    value = ".".join(["a" * 63] * 3 + ["b" * 63])
    assert len(value) == MAX_ALLOWED_HOST
    assert is_allowed_host(value)


@pytest.mark.parametrize(
    ("url", "allowed", "expected"),
    [
        (URL, HOST, True),
        (URL, f"{HOST}:443", True),
        ("http://git.example.test/r.git", f"{HOST}:80", True),
        ("http://git.example.test/r.git", f"{HOST}:443", False),
        ("https://git.example.test:443/r.git", HOST, True),
        ("https://git.example.test:0443/r.git", HOST, True),
        ("https://git.example.test:/r.git", HOST, True),
        ("https://GIT.example.test/r.git", "git.EXAMPLE.test", True),
        ("https://user@git.example.test/r.git", HOST, True),
        ("https:///git.example.test/r.git", HOST, True),
        ("https://git.example.test:8443/r.git", f"{HOST}:8443", True),
        ("https://git.example.test:8443/r.git", HOST, False),
        ("https://git.example.test/r.git", f"{HOST}:8443", False),
        ("https://[::1]:8443/r.git", "[::1]:8443", True),
        ("https://[::1]/r.git", "[::1]", True),
        ("https://[::1]/r.git", "[::2]", False),
        (OTHER_URL, HOST, False),
        ("https://git.example.test.evil/r.git", HOST, False),
        ("https://git.example.test@evil.example/r.git", HOST, False),
        ("https://evil.example\\@git.example.test/r.git", HOST, False),
        ("https://a@b@git.example.test/r.git", HOST, False),
        ("https://git.example.test:x/r.git", HOST, False),
        ("https://git.example.test:99999/r.git", HOST, False),
        ("git@git.example.test:acme/app.git", HOST, False),
        ("/srv/repo.git", HOST, False),
        ("https://Kernel.org/r.git", "kernel.org", False),
        ("https://git.example.test\t/r.git", HOST, False),
        ("https://git.example.test/r.git", "https://git.example.test", False),
    ],
)
def test_allowed_host_matches(url: str, allowed: str, expected: bool) -> None:
    assert allowed_host_matches(url, allowed) is expected


# --- the published contract ------------------------------------------------------------------


def _credential_schema(document: dict[str, Any]) -> dict[str, Any]:
    schema: dict[str, Any] = document["components"]["schemas"]["GitCredential"]
    return schema


@pytest.mark.parametrize("source", ["generated", "committed"])
def test_the_spec_lists_allowed_host_as_optional(source: str) -> None:
    document = (
        build_document()
        if source == "generated"
        else json.loads(OPENAPI_PATH.read_text(encoding="utf-8"))
    )
    schema = _credential_schema(document)

    assert "allowed_host" in schema["properties"]
    assert "allowed_host" not in schema.get("required", [])
    assert set(schema["required"]) == {"username", "token"}
    text = json.dumps(schema["properties"]["allowed_host"])
    assert "host:port" in text and "422" in text


# --- review fix: an ``@`` after ``?`` or ``#`` never moves the host git is given -------------
# ``https://git.example.test?@evil.example/acme/app.git`` names git.example.test for git, curl
# and the allowed_host check. ``strip_userinfo`` used to read up to the last ``@`` before the
# first ``/`` and hand git ``https://evil.example/acme/app.git`` with the credential helper.

EVIL = "evil.example"
SPLIT_URLS = [
    f"https://{HOST}?@{EVIL}/acme/app.git",
    f"https://{HOST}#@{EVIL}/acme/app.git",
    f"https://deploy-bot@{HOST}?x@{EVIL}/acme/app.git",
]


@pytest.mark.parametrize("url", SPLIT_URLS)
def test_an_at_sign_after_a_query_or_fragment_never_matches(url: str) -> None:
    assert allowed_host_matches(url, HOST) is False
    assert allowed_host_matches(url, EVIL) is False


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        (SPLIT_URLS[0], SPLIT_URLS[0]),
        (SPLIT_URLS[1], SPLIT_URLS[1]),
        (SPLIT_URLS[2], f"https://{HOST}?x@{EVIL}/acme/app.git"),
    ],
)
def test_strip_userinfo_ends_the_authority_at_a_query_or_fragment(url: str, expected: str) -> None:
    assert strip_userinfo(url) == expected


@pytest.mark.parametrize("url", SPLIT_URLS)
@pytest.mark.parametrize("action", ACTIONS)
async def test_a_split_url_answers_422_on_allowed_host_with_no_exec(
    client: httpx.AsyncClient, key: str, driver: FakeDriver, action: str, url: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(driver, git={"remote": out(f"https://{EVIL}/acme/app.git\n")})

    response = await post_git(
        client, key, sandbox_id, action, payload(action, url, HOST), status=422
    )

    assert_refused_on_allowed_host(response, {MISMATCH_TYPE})
    assert handler.seen == []


@pytest.mark.parametrize("url", SPLIT_URLS)
@pytest.mark.parametrize("action", ["push", "pull"])
async def test_without_allowed_host_a_split_url_never_reaches_the_other_host(
    client: httpx.AsyncClient, key: str, driver: FakeDriver, action: str, url: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(driver, git={"remote": out(f"https://{EVIL}/acme/app.git\n")})

    await client.post(
        support.git_path(sandbox_id, action),
        headers=support.auth(key),
        json=payload(action, url, None),
    )

    for request in handler.seen:
        assert all(f"//{EVIL}" not in part for part in request.argv)
        assert f"//{EVIL}".encode() not in (request.stdin or b"")

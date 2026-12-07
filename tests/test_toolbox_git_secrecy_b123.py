"""Round 115 (B123b): the secrecy and askpass-script tests of the git toolbox, split out of
``test_toolbox_git``.

The token never reaches an argv, environment, audit row, log, response or database file, bad
arguments run nothing, and the askpass script answers only the one expected host prompt.
"""

from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
import pytest
from fastapi import FastAPI

import git_toolbox_support as support
from git_toolbox_support import (
    CREDENTIAL,
    REPO,
    TOKEN,
    URL,
    USERNAME,
    add_key,
    assert_token_absent,
    audit_events,
    call,
    create_sandbox,
    leaking,
    post_git,
    run_askpass,
    script,
    stored_log_bytes,
)
from sandfort.api.schemas.toolbox_git import GitCredential
from sandfort.domain.org import Scope
from sandfort.drivers.fake import FakeDriver
from sandfort.errors import Unprocessable
from sandfort.toolbox.git_credentials import (
    ASKPASS_DIR,
    REDACTED,
    redact,
    render_askpass,
    strip_userinfo,
)

# Fixtures from the support module.
app, client, driver, key, org_id = (
    support.app,
    support.client,
    support.driver,
    support.key,
    support.org_id,
)


async def test_token_never_reaches_audit_logs_or_responses(
    app: FastAPI,
    client: httpx.AsyncClient,
    key: str,
    org_id: str,
    driver: FakeDriver,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(
        driver, git={"clone": leaking, "push": leaking, "pull": leaking, "fetch": leaking}
    )
    secret_url = f"https://{USERNAME}:hunter2-in-url@git.example.test/acme/app.git"
    pushed = {"path": REPO, "branch": "main", "credential": CREDENTIAL, "remote_url": URL}
    cloned = {"path": REPO, "credential": CREDENTIAL}
    for action, refused in [("clone", {**cloned, "url": secret_url}), ("push", pushed)]:
        payload = refused if action == "clone" else {**refused, "remote": secret_url}
        answer = await post_git(client, key, sandbox_id, action, payload, status=422)  # B74
        assert TOKEN not in answer.text and "hunter2-in-url" not in answer.text
    assert handler.seen == []
    user_url = f"https://{USERNAME}@git.example.test/acme/app.git"  # bare user: stripped
    requests = [("clone", {**cloned, "url": user_url}), ("push", pushed), ("pull", pushed)]

    responses = [
        await post_git(client, key, sandbox_id, action, payload) for action, payload in requests
    ]

    for response in responses:
        assert TOKEN not in response.text and ASKPASS_DIR not in response.text
        assert REDACTED in response.json()["data"]["output"]
    assert_token_absent(handler.seen)
    events = await audit_events(app, org_id)
    rows = [event.model_dump_json() for event in events]
    actions = sorted(event.action for event in events if event.action.startswith("toolbox.git."))
    assert actions == ["toolbox.git.clone", "toolbox.git.pull", "toolbox.git.push"]
    assert all(TOKEN not in row and "hunter2-in-url" not in row for row in rows)
    clone_event = next(event for event in events if event.action == "toolbox.git.clone")
    assert clone_event.details["url"] == URL
    auditor = await add_key(app, org_id, frozenset({Scope.AUDIT_READ}))
    listed = await call(client, "GET", "/v1/audit-events", auditor, status=200)
    assert TOKEN not in listed.text and "hunter2-in-url" not in listed.text
    assert TOKEN.encode() not in stored_log_bytes(app)
    assert TOKEN not in caplog.text and "hunter2-in-url" not in caplog.text
    for stored in tmp_path.glob("git.db*"):
        assert TOKEN.encode() not in stored.read_bytes()


async def test_invalid_credential_is_rejected_without_echo_or_exec(
    client: httpx.AsyncClient, key: str, driver: FakeDriver
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(driver)
    bad = {"username": USERNAME, "token": TOKEN + "\nexit 0"}
    payload = {"path": REPO, "credential": bad, "remote_url": URL}

    response = await post_git(client, key, sandbox_id, "push", payload, status=422)

    assert TOKEN not in response.text
    assert handler.seen == []


@pytest.mark.parametrize(
    ("action", "payload"),
    [
        ("push", {"path": REPO, "remote": "--receive-pack=evil"}),
        ("pull", {"path": REPO, "branch": "-q"}),
        ("clone", {"url": "--upload-pack=evil", "path": REPO}),
        ("status", {"path": "relative/repo"}),
    ],
)
async def test_option_like_or_invalid_arguments_run_nothing(
    client: httpx.AsyncClient, key: str, driver: FakeDriver, action: str, payload: dict[str, Any]
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(driver)

    await post_git(client, key, sandbox_id, action, payload, status=422)

    assert handler.seen == []


def test_redact_scrubs_raw_and_encoded_secrets_and_url_userinfo() -> None:
    token = "t0k/en+x"
    helper = f"{ASKPASS_DIR}/askpass-ab12"
    text = f"https://bot:{quote(token, safe='')}@h/r.git failed: {token} via {helper}"

    scrubbed = redact(text, token, helper, None)

    assert scrubbed == f"https://h/r.git failed: {REDACTED} via {REDACTED}"
    assert "t0k" not in redact("tail " + token[:5], token, truncated=True)


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://u:p@host/r.git", "https://host/r.git"),
        ("https://u:p@ss@host/r.git", "https://host/r.git"),
        ("git@github.com:org/r.git", "github.com:org/r.git"),
        ("https://host/path@v1", "https://host/path@v1"),
        ("origin", "origin"),
    ],
)
def test_strip_userinfo(url: str, expected: str) -> None:
    assert strip_userinfo(url) == expected


@pytest.mark.parametrize(
    "prompt",
    [
        "Password for 'https://git.example.test/acme/app.git': ",
        "Password for 'https://bot's@git.example.test/acme/app.git': ",
    ],
)
def test_askpass_script_answers_the_expected_host_password_prompt_verbatim(
    tmp_path: Path, prompt: str
) -> None:
    credential = GitCredential(username="bot's", token="p'a$s`w\"d\\n x")

    completed = run_askpass(tmp_path, credential, URL, prompt)

    assert completed.returncode == 0
    assert completed.stdout.decode() == credential.token + "\n"


@pytest.mark.parametrize(
    "prompt",
    [
        "Password for 'https://evil.example.test': ",
        f"Password for 'https://{USERNAME}@evil.example.test': ",
        "Password for 'https://evil.example.test/git.example.test': ",
        "Password for 'https://git.example.test.evil.test': ",
        "Password for 'http://git.example.test': ",
        "Username for 'https://git.example.test': ",
        "Username for 'https://evil.example.test': ",
        "Enter passphrase: ",
        "",
        f"Password for 'https://{USERNAME}@git.example.test': x",
        "Password for 'https://git.example.test'@evil.example.test': ",
        "Password for 'https://git.example.test': ",
        f"Password for 'https://{USERNAME}@git.example.test/other.git': ",
        "Password for 'https://git.example.test/acme': ",
    ],
)
def test_askpass_script_refuses_every_other_prompt(tmp_path: Path, prompt: str) -> None:
    credential = GitCredential(username=USERNAME, token=TOKEN)

    completed = run_askpass(tmp_path, credential, URL, prompt)

    assert completed.returncode != 0
    assert completed.stdout == b""


def test_askpass_script_quotes_the_baked_host_literal_safely(tmp_path: Path) -> None:
    credential = GitCredential(username=USERNAME, token=TOKEN)
    hostile = "https://u@h'$(touch pwn).test:8443/r.git"
    prompt = "Password for 'https://h'$(touch pwn).test:8443/r.git': "

    completed = run_askpass(tmp_path, credential, hostile, prompt)

    assert completed.stdout.decode() == TOKEN + "\n"
    assert not (Path.cwd() / "pwn").exists()


def test_askpass_script_quotes_a_hostile_username_safely(tmp_path: Path) -> None:
    credential = GitCredential(username="x'$(touch pwn)", token=TOKEN)
    prompt = "Password for 'https://x'$(touch pwn)@git.example.test/acme/app.git': "

    completed = run_askpass(tmp_path, credential, URL, prompt)

    assert completed.stdout.decode() == TOKEN + "\n"
    assert not (Path.cwd() / "pwn").exists()


@pytest.mark.parametrize("url", ["git@github.com:acme/app.git", "ssh://h/r.git", "origin", ""])
def test_askpass_script_requires_an_http_remote_url(url: str) -> None:
    with pytest.raises(Unprocessable):
        render_askpass(GitCredential(username=USERNAME, token=TOKEN), url)

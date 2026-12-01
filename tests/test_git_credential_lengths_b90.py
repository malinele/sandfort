"""Round 114 (B90): length caps on the git credential.

``credential.username`` takes at most 256 characters and ``credential.token`` at most 8192, on
clone, push and pull. A longer value answers 422 ``VALIDATION_ERROR`` located at the field,
the response echoes neither value, and no driver exec runs. Values at the cap are accepted.
The branch refspec half of B90 needs no change: a credential requires ``remote_url``, and
``check_ref_name`` already refuses refspec branches there (``tests/test_toolbox_git_refs_r112.py``).

FakeDriver, httpx over ASGI, the ``test_toolbox_git`` helpers.
"""

from typing import Any

import httpx
import pytest
from fastapi import FastAPI

import git_redteam_support as support
from sandfort.drivers.fake import FakeDriver
from test_toolbox_git import REPO, URL, assert_token_absent, create_sandbox, post_git, script

app, client, key = support.app, support.client, support.key
MAX_USERNAME = 256
MAX_TOKEN = 8192
ACTIONS = ["clone", "push", "pull"]
OVERLONG = [
    ("u" * (MAX_USERNAME + 1), "tok-b90-short", "username"),
    ("deploy-bot", "t" * (MAX_TOKEN + 1), "token"),
    ("deploy-bot", "k" * 100 * 1024, "token"),
]


def fake(app: FastAPI) -> FakeDriver:
    driver = app.state.driver
    assert isinstance(driver, FakeDriver)
    return driver


def payload(action: str, username: str, token: str) -> dict[str, Any]:
    credential = {"username": username, "token": token}
    if action == "clone":
        return {"url": URL, "path": REPO, "credential": credential}
    return {"path": REPO, "branch": "main", "credential": credential, "remote_url": URL}


@pytest.mark.parametrize("action", ACTIONS)
@pytest.mark.parametrize(("username", "token", "field"), OVERLONG)
async def test_an_overlong_credential_field_answers_422_without_echo_or_exec(
    client: httpx.AsyncClient,
    key: str,
    app: FastAPI,
    action: str,
    username: str,
    token: str,
    field: str,
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(fake(app))
    body = payload(action, username, token)

    response = await post_git(client, key, sandbox_id, action, body, status=422)

    error = response.json()["error"]
    assert error["code"] == "VALIDATION_ERROR"
    assert [issue["loc"] for issue in error["details"]["errors"]] == [["body", "credential", field]]
    assert username not in response.text and token not in response.text
    assert handler.seen == []


@pytest.mark.parametrize("action", ACTIONS)
async def test_values_at_the_cap_are_accepted(
    client: httpx.AsyncClient, key: str, app: FastAPI, action: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(fake(app))
    token = "t" * MAX_TOKEN

    response = await post_git(
        client, key, sandbox_id, action, payload(action, "u" * MAX_USERNAME, token)
    )

    assert token not in response.text
    assert handler.seen
    for request in handler.seen:
        assert all(token not in part for part in request.argv)
    assert_token_absent(handler.seen)

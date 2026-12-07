"""Round 115 (B133): userinfo written after extra slashes is stripped from audit rows and output.

``strip_userinfo`` and ``redact`` knew ``scheme://user@host`` only. git and curl also take
``https:/user@host`` and ``https:///user@host`` (any number of slashes after the scheme colon, the
same reach as ``git_url_policy``), so a token written as a bare user reached the audit row and the
surfaced git output. The slash run is kept as written and only the userinfo is dropped.

Pure units plus one HTTP-level pull with a FakeDriver and the ``test_toolbox_git`` helpers.
"""

import httpx
import pytest
from fastapi import FastAPI

import git_redteam_support as support
from sandfort.toolbox.git_credentials import redact, strip_userinfo
from test_toolbox_git import (
    FULL_ACCESS,
    REPO,
    add_key,
    add_org,
    audit_events,
    create_sandbox,
    post_git,
    script,
)

app, client = support.app, support.client
TOKEN_USER = "ghp_b133_token_as_user"


@pytest.fixture
async def org_id(app: FastAPI) -> str:
    return await add_org(app, "acme")


@pytest.fixture
async def key(app: FastAPI, org_id: str) -> str:
    return await add_key(app, org_id, FULL_ACCESS)


@pytest.mark.parametrize("scheme", ["http", "https"])
@pytest.mark.parametrize("slashes", ["/", "//", "///", "////"])
@pytest.mark.parametrize("userinfo", ["bot", "bot:pw", TOKEN_USER])
def test_strip_userinfo_drops_userinfo_after_one_to_four_slashes(
    scheme: str, slashes: str, userinfo: str
) -> None:
    assert strip_userinfo(f"{scheme}:{slashes}{userinfo}@host/r.git") == (
        f"{scheme}:{slashes}host/r.git"
    )


@pytest.mark.parametrize("scheme", ["http", "https"])
@pytest.mark.parametrize("slashes", ["/", "//", "///", "////"])
@pytest.mark.parametrize("userinfo", ["bot", "bot:pw", TOKEN_USER])
def test_redact_drops_userinfo_after_one_to_four_slashes(
    scheme: str, slashes: str, userinfo: str
) -> None:
    text = f"fatal: unable to access '{scheme}:{slashes}{userinfo}@h/r.git/': 403"

    assert redact(text) == f"fatal: unable to access '{scheme}:{slashes}h/r.git/': 403"


@pytest.mark.parametrize("scheme", ["HTTPS", "Https", "HTTP"])
def test_the_scheme_case_does_not_matter_for_the_single_slash_form(scheme: str) -> None:
    assert strip_userinfo(f"{scheme}:/tok@h/r.git") == f"{scheme}:/h/r.git"
    assert strip_userinfo(f"{scheme}:///tok@h/r.git") == f"{scheme}:///h/r.git"
    assert redact(f"unable to access '{scheme}:/tok@h/r.git/'") == (
        f"unable to access '{scheme}:/h/r.git/'"
    )


@pytest.mark.parametrize("lead", [" ", "  ", "\u00a0"])
@pytest.mark.parametrize("slashes", ["//", "///"])
def test_leading_whitespace_does_not_keep_the_userinfo(lead: str, slashes: str) -> None:
    # git url fields accept a leading space (only control characters are refused), and the
    # password check strips it, so a token written as the user reached the audit row (B133)
    assert strip_userinfo(f"{lead}https:{slashes}{TOKEN_USER}@h/r.git") == (
        f"{lead}https:{slashes}h/r.git"
    )
    assert strip_userinfo(f"{lead}git@github.com:org/r.git").strip() == "github.com:org/r.git"


def test_the_three_slash_url_from_the_review_is_stripped_to_the_decided_form() -> None:
    assert strip_userinfo("https:///tok@host/r.git") == "https:///host/r.git"
    assert redact("see https:///tok@host/r.git here") == "see https:///host/r.git here"


def test_a_scheme_other_than_http_keeps_working_with_extra_slashes() -> None:
    assert strip_userinfo("ssh:///git@host/r.git") == "ssh:///host/r.git"
    assert strip_userinfo("ssh://git@host/r.git") == "ssh://host/r.git"


@pytest.mark.parametrize(
    "url",
    [
        "https://host/path@v1",
        "https://host/a@b",
        "https:///host/a@b",
        "https:/host/a@b",
        "http:/x",
        "host:/path@v1",
        "origin",
        "/srv/repos/a@b.git",
        "/srv/https:/a@b.git",
    ],
)
def test_strip_userinfo_leaves_paths_with_at_signs_alone(url: str) -> None:
    assert strip_userinfo(url) == url


def test_scp_like_urls_are_unchanged_by_the_new_guard() -> None:
    assert strip_userinfo("git@github.com:org/r.git") == "github.com:org/r.git"
    assert strip_userinfo("git@host:/abs/r.git") == "host:/abs/r.git"


@pytest.mark.parametrize(
    "text",
    [
        "see http:/x and a@b",
        "see https:///x and a@b",
        "https://host/path@v1 failed",
        "https://host/a@b failed",
        "clone git@github.com:org/r.git failed",
        "mailto me at a@b about https:/ docs",
    ],
)
def test_redact_does_not_over_match_a_sentence_with_a_later_at_sign(text: str) -> None:
    assert redact(text) == text


def test_redact_still_scrubs_the_secret_values_next_to_a_slash_run_url() -> None:
    scrubbed = redact("https:///bot:s3cret@h/r.git said s3cret", "s3cret")

    assert scrubbed == f"https:///h/r.git said {'[redacted]'}"


@pytest.mark.parametrize("slashes", ["/", "///"])
async def test_a_pull_with_userinfo_after_extra_slashes_writes_an_audit_row_without_it(
    client: httpx.AsyncClient, key: str, app: FastAPI, org_id: str, slashes: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    handler = script(app.state.driver)
    remote = f"https:{slashes}{TOKEN_USER}@git.example.test/acme/app.git"

    await post_git(client, key, sandbox_id, "pull", {"path": REPO, "remote": remote})

    events = [row for row in await audit_events(app, org_id) if row.action == "toolbox.git.pull"]
    assert [event.details["remote"] for event in events] == [
        f"https:{slashes}git.example.test/acme/app.git"
    ]
    assert TOKEN_USER not in str([event.details for event in events])
    assert handler.seen


@pytest.mark.parametrize("field", ["remote", "remote_url"])
async def test_a_pull_with_a_leading_space_url_writes_an_audit_row_without_the_user(
    client: httpx.AsyncClient, key: str, app: FastAPI, org_id: str, field: str
) -> None:
    sandbox_id = await create_sandbox(client, key)
    script(app.state.driver)
    url = f" https://{TOKEN_USER}@git.example.test/acme/app.git"
    payload = {"path": REPO, field: url}
    if field == "remote_url":
        payload["branch"] = "main"

    await post_git(client, key, sandbox_id, "pull", payload)

    events = [row for row in await audit_events(app, org_id) if row.action == "toolbox.git.pull"]
    assert events
    assert TOKEN_USER not in str([event.details for event in events])

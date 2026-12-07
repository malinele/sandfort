"""B74 (SDK) and B87 (SDK): the insecure git url warning and ``GitCredential.allowed_host``.

Sync and async facades run against a respx mock. The server side of both is elsewhere.
"""

import inspect
import json
import sys
import time
import warnings
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk" / "python" / "src"))

import httpx  # noqa: E402
import pytest  # noqa: E402
import respx  # noqa: E402
import sandfort_sdk  # noqa: E402
from sandfort_sdk import AsyncClient, Client, GitCredential, InsecureGitUrlWarning  # noqa: E402

BASE = "http://sandfort.test"
KEY = "sf_test_key"
SID = "sbx_01HZZZZZZZZZZZZZZZZZZZZZZZ"
TOOLBOX = f"/v1/sandboxes/{SID}/toolbox"
TOKEN = "ghp_SUPERSECRETTOKEN"
INSECURE_URL = "http://git.example/r.git"
SANDBOX = {
    "id": SID,
    "name": "demo",
    "state": "started",
    "resources": {"cpu_millicores": 1000, "memory_mib": 512, "disk_gib": 3},
    "network": {"block_all": False},
}
RESULT = {"path": "/w/r", "output": "done"}


def envelope(data: object) -> dict[str, object]:
    return {"success": True, "data": data, "error": None, "meta": None}


async def call(fn, *args, **kwargs):  # type: ignore[no-untyped-def]
    result = fn(*args, **kwargs)
    return await result if inspect.isawaitable(result) else result


@pytest.fixture
def api():  # type: ignore[no-untyped-def]
    with respx.mock(base_url=BASE, assert_all_called=False) as router:
        router.get(f"/v1/sandboxes/{SID}").respond(200, json=envelope(SANDBOX))
        for action in ("clone", "push", "pull"):
            router.post(f"{TOOLBOX}/git/{action}").respond(200, json=envelope(RESULT))
        yield router


@pytest.fixture(params=["sync", "async"])
async def git(request, api):  # type: ignore[no-untyped-def]
    make = Client if request.param == "sync" else AsyncClient
    client = make(BASE, KEY, allow_insecure_http=True)
    sandbox = await call(client.get, SID)
    yield sandbox.git
    await call(client.close if request.param == "sync" else client.aclose)


def last_body(api: respx.MockRouter, action: str) -> dict[str, object]:
    requests = [c.request for c in api.calls if c.request.url.path == f"{TOOLBOX}/git/{action}"]
    assert requests, f"no {action} request was sent"
    return json.loads(requests[-1].content)


def sent_count(api: respx.MockRouter) -> int:
    return sum(1 for c in api.calls if "/git/" in c.request.url.path)


async def run(git, action: str, url: str, **extra):  # type: ignore[no-untyped-def]
    """Call clone, push or pull with ``url`` in the place that action reads it."""
    if action == "clone":
        return await call(git.clone, url, "/w/r", **extra)
    return await call(getattr(git, action), "/w/r", remote_url=url, branch="main", **extra)


def insecure(records: list[warnings.WarningMessage]) -> list[warnings.WarningMessage]:
    return [r for r in records if issubclass(r.category, InsecureGitUrlWarning)]


ACTIONS = ["clone", "push", "pull"]
CRED = GitCredential("bot", TOKEN)


# --- B74: the warning ----------------------------------------------------------------------


def test_warning_is_a_user_warning_and_exported():
    assert issubclass(InsecureGitUrlWarning, UserWarning)
    assert "InsecureGitUrlWarning" in sandfort_sdk.__all__


@pytest.mark.parametrize("action", ACTIONS)
async def test_http_url_with_credential_warns_once_and_still_sends(api, git, action):
    with warnings.catch_warnings(record=True) as records:
        warnings.simplefilter("always")
        await run(git, action, INSECURE_URL, credential=CRED)

    found = insecure(records)
    assert len(found) == 1
    text = str(found[0].message)
    assert "git.example" in text
    assert "allow_insecure_http=True" in text
    assert TOKEN not in text
    assert found[0].filename == __file__
    body = last_body(api, action)
    assert "allow_insecure_http" not in body
    assert body["credential"] == {"username": "bot", "token": TOKEN}


@pytest.mark.parametrize("action", ACTIONS)
async def test_allow_insecure_http_sends_the_key_and_does_not_warn(api, git, action):
    with warnings.catch_warnings(record=True) as records:
        warnings.simplefilter("always")
        await run(git, action, INSECURE_URL, credential=CRED, allow_insecure_http=True)

    assert insecure(records) == []
    assert last_body(api, action)["allow_insecure_http"] is True


@pytest.mark.parametrize("action", ACTIONS)
async def test_allow_insecure_http_false_sends_no_key(api, git, action):
    with warnings.catch_warnings(record=True) as records:
        warnings.simplefilter("always")
        await run(git, action, INSECURE_URL, credential=CRED, allow_insecure_http=False)

    assert len(insecure(records)) == 1
    assert "allow_insecure_http" not in last_body(api, action)


@pytest.mark.parametrize(
    "url",
    [
        "https://git.example/r.git",
        "http://127.0.0.1/r.git",
        "http://localhost:3000/r.git",
        "http://[::1]/r.git",
    ],
)
@pytest.mark.parametrize("action", ACTIONS)
async def test_https_and_loopback_do_not_warn(api, git, action, url):
    with warnings.catch_warnings(record=True) as records:
        warnings.simplefilter("always")
        await run(git, action, url, credential=CRED)

    assert insecure(records) == []
    assert sent_count(api) == 1


@pytest.mark.parametrize("action", ACTIONS)
async def test_no_credential_means_no_warning(api, git, action):
    with warnings.catch_warnings(record=True) as records:
        warnings.simplefilter("always")
        await run(git, action, INSECURE_URL)

    assert insecure(records) == []
    assert "credential" not in last_body(api, action)


async def test_warning_does_not_name_userinfo(api, git):
    with warnings.catch_warnings(record=True) as records:
        warnings.simplefilter("always")
        await run(git, "clone", "http://user@git.example/r.git", credential=CRED)

    (found,) = insecure(records)
    assert "user@" not in str(found.message)


# --- B87: allowed_host ---------------------------------------------------------------------


def test_allowed_host_is_lowercased_and_sent_in_the_payload():
    credential = GitCredential("bot", TOKEN, allowed_host="Git.Example.com:443")
    assert credential.allowed_host == "git.example.com:443"
    assert credential.to_payload() == {
        "username": "bot",
        "token": TOKEN,
        "allowed_host": "git.example.com:443",
    }
    assert TOKEN not in repr(credential)


def test_no_allowed_host_means_no_key_in_the_payload():
    assert GitCredential("bot", TOKEN).to_payload() == {"username": "bot", "token": TOKEN}
    assert GitCredential("bot", TOKEN).allowed_host is None


@pytest.mark.parametrize(
    "value", ["git.example.com", "git.example.com:8443", "10.0.0.5:1", "h:65535"]
)
def test_allowed_host_accepts_host_and_port(value):
    assert GitCredential("bot", TOKEN, allowed_host=value).allowed_host == value


@pytest.mark.parametrize(
    "value",
    ["user@host", "https://host", "host/x", "host:0", "host:65536", "host:", "", " host", "ho st"],
)
def test_allowed_host_refuses_malformed_values(value):
    with pytest.raises(ValueError, match="allowed_host"):
        GitCredential("bot", TOKEN, allowed_host=value)


MATCH_BUDGET_S = 0.2
MAX_HOST_CHARS = 255


@pytest.mark.parametrize(
    "value",
    [
        "a" * 40 + ".example.com/org",
        "gitlab.engineering.internal.example.com/acme",
        "a" * 5000 + "/",
        "ab-" * 300 + "/",
        "a" * 64 + "!",
        "h" * 256,
        "a." * 128 + "a",
        "a" * 64 + ".example.com",
        "a" * 64,
    ],
)
def test_a_malformed_allowed_host_is_refused_quickly(value):
    started = time.perf_counter()
    with pytest.raises(ValueError, match="allowed_host"):
        GitCredential("bot", TOKEN, allowed_host=value)
    assert time.perf_counter() - started < MATCH_BUDGET_S


@pytest.mark.parametrize(
    "value", ["example.com.", "[::1]:8443", "a" * 63 + ".example.com", "a.b.c"]
)
def test_allowed_host_still_accepts_valid_shapes(value):
    assert GitCredential("bot", TOKEN, allowed_host=value).allowed_host == value


def test_allowed_host_at_the_length_limit_is_accepted():
    value = ".".join(["a" * 63] * 4)
    assert len(value) == MAX_HOST_CHARS
    assert GitCredential("bot", TOKEN, allowed_host=value).allowed_host == value


@pytest.mark.parametrize("flag", ["false", "0", 1, "", None])
async def test_a_non_bool_allow_insecure_http_is_refused_and_sends_nothing(api, git, flag):
    with pytest.raises(TypeError, match="allow_insecure_http"):
        await run(
            git,
            "push",
            INSECURE_URL,
            credential=GitCredential("b", TOKEN),
            allow_insecure_http=flag,
        )
    assert sent_count(api) == 0


@pytest.mark.parametrize("action", ACTIONS)
async def test_allowed_host_travels_in_the_credential_body(api, git, action):
    credential = GitCredential("bot", TOKEN, allowed_host="Git.Example.com")
    await run(git, action, "https://git.example.com/r.git", credential=credential)

    assert last_body(api, action)["credential"] == {
        "username": "bot",
        "token": TOKEN,
        "allowed_host": "git.example.com",
    }


async def test_a_bad_allowed_host_sends_no_request(api, git):
    with pytest.raises(ValueError, match="allowed_host"):
        await run(git, "push", "https://h/r.git", credential=GitCredential("b", TOKEN, "user@h"))
    assert sent_count(api) == 0


def test_the_flag_is_keyword_only_on_every_call():
    for cls in (sandfort_sdk.Git, sandfort_sdk.AsyncGit):
        for name in ACTIONS:
            parameter = inspect.signature(getattr(cls, name)).parameters["allow_insecure_http"]
            assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
            assert parameter.default is False


def test_httpx_is_the_transport_under_test():
    assert httpx.__version__

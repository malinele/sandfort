"""B78 clients: ``rotate_secret`` in the Python SDK (sync and async), the CLI command, receivers.

``client.webhooks.rotate_secret(id, expires_in_s=...)`` posts to ``/v1/webhooks/{id}/rotate-secret``
and returns ``RotatedSecret``: the endpoint with its new ``secret`` (kept out of every repr) and
``previous_secret_expires_at``. ``sandfort webhook rotate-secret`` prints the secret only with
``--json --show-secret`` and refuses to rotate unless that is given or ``--discard-secret`` is.
A delivery signed during the window (two ``v1`` entries, made by the server's own
``signing.sign_headers``) verifies with ``verify_signature`` for either secret.
The SDK transport is an ``httpx.MockTransport`` and the CLI uses a stub client.
"""

import json
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python" / "src"))
sys.path.insert(0, str(ROOT / "cli" / "src"))

import httpx  # noqa: E402
import pytest  # noqa: E402
from sandfort_cli import config, webhook_rotate_cmd  # noqa: E402
from sandfort_cli.main import create_app  # noqa: E402
from sandfort_sdk import (  # noqa: E402
    AsyncWebhooks,
    InvalidResponseError,
    WebhookEndpoint,
    Webhooks,
    WebhookVerificationError,
    verify_signature,
)
from sandfort_sdk._transport import AsyncTransport, SyncTransport, client_kwargs  # noqa: E402
from sandfort_sdk.exceptions import error_for  # noqa: E402
from sandfort_sdk.webhooks import RotatedSecret  # noqa: E402
from typer.testing import CliRunner  # noqa: E402

from sandfort.webhooks import signing  # noqa: E402

BASE = "http://sandfort.test"
KEY = "sf_test_key_do_not_print"
TIMEOUT_S = 30.0
SECRET = "whsec_QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU="
EXPIRES = "2026-12-03T12:00:00+00:00"
WHEN = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
PATH = "/v1/webhooks/whk_1/rotate-secret"
Handler = Callable[[httpx.Request], httpx.Response]
RUNNER = CliRunner()


def endpoint(**extra: Any) -> dict[str, Any]:
    return {
        "id": "whk_1",
        "url": "https://hooks.example.com/in",
        "enabled": True,
        "event_types": ["sandbox.*"],
        "failure_count": 0,
        "created_at": "2026-11-01T12:00:00+00:00",
        **extra,
    }


ROTATED = endpoint(secret=SECRET, previous_secret_expires_at=EXPIRES)


class Recorder:
    def __init__(self, data: Any, status: int = 200) -> None:
        self.requests: list[httpx.Request] = []
        self._body = {"success": True, "data": data, "error": None, "meta": None}
        self._status = status

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return httpx.Response(self._status, json=self._body)


def hooks(handler: Handler) -> Webhooks:
    transport = SyncTransport(BASE, KEY, TIMEOUT_S, max_retries=0)
    transport._http.close()
    transport._http = httpx.Client(
        transport=httpx.MockTransport(handler), **client_kwargs(BASE, KEY, TIMEOUT_S)
    )
    return Webhooks(transport)


def ahooks(handler: Handler) -> AsyncWebhooks:
    transport = AsyncTransport(BASE, KEY, TIMEOUT_S, max_retries=0)
    transport._http = httpx.AsyncClient(
        transport=httpx.MockTransport(handler), **client_kwargs(BASE, KEY, TIMEOUT_S)
    )
    return AsyncWebhooks(transport)


def sent(recorder: Recorder) -> tuple[str, str, Any]:
    (request,) = recorder.requests
    return request.method, request.url.path, json.loads(request.content or b"null")


# --- Python SDK ---------------------------------------------------------------------------


def test_rotate_secret_posts_an_empty_body_and_returns_the_secret_and_window() -> None:
    recorder = Recorder(ROTATED)

    rotated = hooks(recorder).rotate_secret("whk_1")

    assert sent(recorder) == ("POST", PATH, {})
    assert isinstance(rotated, RotatedSecret)
    assert rotated.secret == SECRET and rotated.endpoint.secret == SECRET
    assert rotated.endpoint.id == "whk_1"
    assert rotated.previous_secret_expires_at == datetime(2026, 12, 3, 12, tzinfo=UTC)
    assert SECRET not in repr(rotated) and SECRET not in str(rotated)


@pytest.mark.parametrize("seconds", [0, 3600, 604800])
def test_rotate_secret_sends_expires_in_s(seconds: int) -> None:
    recorder = Recorder(endpoint(secret=SECRET, previous_secret_expires_at=None))

    rotated = hooks(recorder).rotate_secret("whk_1", expires_in_s=seconds)

    assert sent(recorder) == ("POST", PATH, {"expires_in_s": seconds})
    assert rotated.previous_secret_expires_at is None


@pytest.mark.parametrize("bad", [-1, 604801, True, 1.5, "60"])
def test_a_bad_expires_in_s_is_refused_before_any_request(bad: Any) -> None:
    recorder = Recorder(ROTATED)

    with pytest.raises(ValueError, match="expires_in_s"):
        hooks(recorder).rotate_secret("whk_1", expires_in_s=bad)
    assert recorder.requests == []


def test_an_answer_without_a_secret_is_invalid_and_names_rotate() -> None:
    with pytest.raises(InvalidResponseError, match="rotate"):
        hooks(Recorder(endpoint(previous_secret_expires_at=EXPIRES))).rotate_secret("whk_1")


def test_a_bad_window_end_is_invalid_and_does_not_repeat_the_secret() -> None:
    data = endpoint(secret=SECRET, previous_secret_expires_at="soon")

    with pytest.raises(InvalidResponseError) as caught:
        hooks(Recorder(data)).rotate_secret("whk_1")
    assert SECRET not in str(caught.value) + repr(caught.value)


def test_the_endpoint_id_is_one_encoded_path_segment() -> None:
    recorder = Recorder(ROTATED)

    hooks(recorder).rotate_secret("a b")
    with pytest.raises(ValueError):
        hooks(recorder).rotate_secret("a/b")

    assert [r.url.raw_path for r in recorder.requests] == [b"/v1/webhooks/a%20b/rotate-secret"]


async def test_async_rotate_secret_matches_sync() -> None:
    recorder = Recorder(ROTATED)

    rotated = await ahooks(recorder).rotate_secret("whk_1", expires_in_s=60)

    assert sent(recorder) == ("POST", PATH, {"expires_in_s": 60})
    assert rotated.secret == SECRET
    assert rotated.previous_secret_expires_at == datetime(2026, 12, 3, 12, tzinfo=UTC)
    with pytest.raises(ValueError):
        await ahooks(recorder).rotate_secret("whk_1", expires_in_s=-5)
    assert len(recorder.requests) == 1


# --- receivers ----------------------------------------------------------------------------


def test_verify_signature_accepts_a_window_delivery_with_either_secret() -> None:
    old, new, stranger = (signing.generate_secret() for _ in range(3))
    body = b'{"id":"evt_1","type":"sandbox.started"}'
    headers = signing.sign_headers(new, "evt_1", 1764676800, body, previous_secret=old)

    assert len(headers["webhook-signature"].split(" ")) == 2
    for secret in (new, old):
        assert verify_signature(secret, headers, body, now=1764676800) is None
    with pytest.raises(WebhookVerificationError):
        verify_signature(stranger, headers, body, now=1764676800)
    with pytest.raises(WebhookVerificationError):
        verify_signature(old, headers, body + b" ", now=1764676800)


# --- CLI ----------------------------------------------------------------------------------


class FakeWebhooks:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.error: Exception | None = None
        found = WebhookEndpoint(id="whk_1", url="https://h.example/in", created_at=WHEN)
        self.answer = RotatedSecret(
            endpoint=WebhookEndpoint(**{**_fields(found), "secret": SECRET}),
            previous_secret_expires_at=datetime(2026, 12, 3, 12, tzinfo=UTC),
        )

    def rotate_secret(self, endpoint_id: str, **kwargs: Any) -> RotatedSecret:
        self.calls.append((endpoint_id, kwargs))
        if self.error is not None:
            raise self.error
        return self.answer


def _fields(found: WebhookEndpoint) -> dict[str, Any]:
    names = ("id", "url", "enabled", "event_types", "failure_count", "created_at")
    return {name: getattr(found, name) for name in names}


class FakeClient:
    def __init__(self, fake: FakeWebhooks) -> None:
        self.webhooks = fake

    def __enter__(self) -> "FakeClient":
        return self

    def __exit__(self, *exc: object) -> bool:
        return False


@pytest.fixture
def cli_hooks(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> FakeWebhooks:
    monkeypatch.setenv(config.CONFIG_DIR_ENV, str(tmp_path / "cfg"))
    monkeypatch.delenv(config.BASE_URL_ENV, raising=False)
    monkeypatch.delenv(config.API_KEY_ENV, raising=False)
    config.save_profile(BASE, KEY)
    fake = FakeWebhooks()
    monkeypatch.setattr(webhook_rotate_cmd, "open_client", lambda: FakeClient(fake))
    return fake


def invoke(args: list[str], *, as_json: bool = False) -> Any:
    return RUNNER.invoke(create_app(), (["--json"] if as_json else []) + ["webhook", *args])


@pytest.mark.parametrize("as_json", [False, True], ids=["text", "json"])
def test_cli_refuses_a_rotation_whose_secret_would_be_thrown_away(
    cli_hooks: FakeWebhooks, as_json: bool
) -> None:
    result = invoke(["rotate-secret", "whk_1"], as_json=as_json)

    assert result.exit_code == 1, result.output
    assert cli_hooks.calls == []
    assert SECRET not in result.output
    text = result.stdout if as_json else result.stderr
    assert "was not sent" in text
    assert "--show-secret" in text and "--discard-secret" in text
    assert "--json" in text


def test_cli_discard_secret_rotates_without_printing_the_secret(cli_hooks: FakeWebhooks) -> None:
    result = invoke(["rotate-secret", "whk_1", "--expires-in-s", "600", "--discard-secret"])

    assert result.exit_code == 0, result.output
    assert cli_hooks.calls == [("whk_1", {"expires_in_s": 600})]
    assert SECRET not in result.output
    assert "whk_1" in result.stdout and "2026-12-03" in result.stdout
    assert "discarded" in result.stderr
    assert "second rotation" in result.stderr and "at once" in result.stderr
    assert "pass --show-secret" not in result.stderr


def test_cli_discard_secret_with_json_leaves_the_secret_out(cli_hooks: FakeWebhooks) -> None:
    result = invoke(["rotate-secret", "whk_1", "--discard-secret"], as_json=True)

    assert result.exit_code == 0, result.output
    assert "secret" not in json.loads(result.stdout)
    assert len(cli_hooks.calls) == 1
    assert SECRET not in result.output


def test_cli_show_secret_together_with_discard_secret_is_refused(cli_hooks: FakeWebhooks) -> None:
    args = ["rotate-secret", "whk_1", "--show-secret", "--discard-secret"]

    result = invoke(args, as_json=True)

    assert result.exit_code == 2, result.output
    assert cli_hooks.calls == []


def test_cli_json_with_show_secret_prints_it_exactly(cli_hooks: FakeWebhooks) -> None:
    args = ["rotate-secret", "whk_1", "--expires-in-s", "600", "--show-secret"]

    result = invoke(args, as_json=True)

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["secret"] == SECRET
    assert payload["previous_secret_expires_at"] == "2026-12-03T12:00:00+00:00"
    assert payload["id"] == "whk_1"
    assert cli_hooks.calls == [("whk_1", {"expires_in_s": 600})]


@pytest.mark.parametrize(
    "args",
    [
        ["rotate-secret", "whk_1", "--show-secret"],
        ["rotate-secret", "whk_1", "--expires-in-s", "-1"],
        ["rotate-secret", "whk_1", "--expires-in-s", "604801"],
        ["rotate-secret", "whk_1", "--expires-in-s", "1h"],
        ["rotate-secret", " "],
    ],
    ids=["show-secret-without-json", "negative", "over-a-week", "not-a-number", "blank-id"],
)
def test_cli_usage_errors_send_nothing(cli_hooks: FakeWebhooks, args: list[str]) -> None:
    result = invoke(args)

    assert result.exit_code == 2, result.output
    assert cli_hooks.calls == []


def test_cli_not_found_names_the_id_hint(cli_hooks: FakeWebhooks) -> None:
    cli_hooks.error = error_for("NOT_FOUND", "webhook endpoint not found", status_code=404)

    result = invoke(["rotate-secret", "whk_9", "--discard-secret"])

    assert result.exit_code == 1
    assert "whk_ prefix" in result.stderr


def test_rotated_secret_is_exported_from_the_package_root() -> None:
    import sandfort_sdk

    assert "RotatedSecret" in sandfort_sdk.__all__
    assert getattr(sandfort_sdk, "RotatedSecret", None) is RotatedSecret

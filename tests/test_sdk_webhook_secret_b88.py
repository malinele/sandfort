"""B88: only the answer of ``create`` carries the signing secret, and the SDK enforces it.

The server sends ``secret`` on create alone (``EndpointWithSecretResponse``). A get, list or
update answer that carries one is a malformed answer, and a create answer without one is too.
No error message repeats the secret. The transport is an ``httpx.MockTransport``.
"""

import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

SDK_SRC = Path(__file__).resolve().parents[1] / "sdk" / "python" / "src"
sys.path.insert(0, str(SDK_SRC))

import httpx  # noqa: E402
import pytest  # noqa: E402
from sandfort_sdk import (  # noqa: E402
    AsyncWebhooks,
    InvalidResponseError,
    WebhookEndpoint,
    Webhooks,
)
from sandfort_sdk._transport import AsyncTransport, SyncTransport, client_kwargs  # noqa: E402

BASE = "http://sandfort.test"
KEY = "sf_test_key"
TIMEOUT_S = 30.0
SECRET = "whsec_b88_leaked_secret_value"
Handler = Callable[[httpx.Request], httpx.Response]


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


def answer(data: Any, status: int = 200) -> Handler:
    body = {"success": True, "data": data, "error": None, "meta": None}
    return lambda request: httpx.Response(status, json=body)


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


def refused(caught: pytest.ExceptionInfo[InvalidResponseError]) -> None:
    shown = str(caught.value) + repr(caught.value)
    assert SECRET not in shown and SECRET.removeprefix("whsec_") not in shown


def test_create_with_a_secret_returns_the_endpoint_and_its_secret() -> None:
    c = hooks(answer(endpoint(secret=SECRET), 201))
    created = c.create("https://hooks.example.com/in", ["sandbox.*"])
    assert created.secret == SECRET and SECRET not in repr(created)


def test_create_without_a_secret_is_an_invalid_response() -> None:
    c = hooks(answer(endpoint(), 201))
    with pytest.raises(InvalidResponseError):
        c.create("https://hooks.example.com/in", ["sandbox.*"])


def test_get_with_a_secret_is_an_invalid_response_without_the_secret() -> None:
    c = hooks(answer(endpoint(secret=SECRET)))
    with pytest.raises(InvalidResponseError) as caught:
        c.get("whk_1")
    refused(caught)


def test_list_with_a_secret_is_an_invalid_response_without_the_secret() -> None:
    c = hooks(answer([endpoint(), endpoint(id="whk_2", secret=SECRET)]))
    with pytest.raises(InvalidResponseError) as caught:
        c.list()
    refused(caught)


def test_update_with_a_secret_is_an_invalid_response_without_the_secret() -> None:
    c = hooks(answer(endpoint(secret=SECRET)))
    with pytest.raises(InvalidResponseError) as caught:
        c.update("whk_1", enabled=False)
    refused(caught)


def test_delete_with_a_secret_is_an_invalid_response_without_the_secret() -> None:
    c = hooks(answer(endpoint(secret=SECRET)))
    with pytest.raises(InvalidResponseError) as caught:
        c.delete("whk_1")
    refused(caught)


def test_get_list_and_update_without_a_secret_still_parse() -> None:
    c = hooks(answer(endpoint()))
    assert c.get("whk_1").secret is None
    assert c.update("whk_1", enabled=True).secret is None
    c = hooks(answer([endpoint()]))
    assert c.list()[0].secret is None


def test_a_null_secret_on_a_non_create_answer_is_accepted() -> None:
    assert WebhookEndpoint.from_payload(endpoint(secret=None)).secret is None


def test_the_parsers_are_split_by_name() -> None:
    created = WebhookEndpoint.from_created_payload(endpoint(secret=SECRET))
    assert created.secret == SECRET
    with pytest.raises(InvalidResponseError):
        WebhookEndpoint.from_created_payload(endpoint())
    with pytest.raises(InvalidResponseError) as caught:
        WebhookEndpoint.from_payload(endpoint(secret=SECRET))
    refused(caught)


async def test_the_async_client_enforces_the_same_split() -> None:
    created = await ahooks(answer(endpoint(secret=SECRET), 201)).create(
        "https://hooks.example.com/in", ["*"]
    )
    assert created.secret == SECRET
    with pytest.raises(InvalidResponseError):
        await ahooks(answer(endpoint(), 201)).create("https://hooks.example.com/in", ["*"])
    with pytest.raises(InvalidResponseError) as caught:
        await ahooks(answer(endpoint(secret=SECRET))).get("whk_1")
    refused(caught)
    with pytest.raises(InvalidResponseError) as listed:
        await ahooks(answer([endpoint(secret=SECRET)])).list()
    refused(listed)

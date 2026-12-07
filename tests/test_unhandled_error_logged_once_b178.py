"""Round 118 (B178): an unexpected error is logged once, for every request path.

Before, an exception no handler maps was logged twice in the api app: once when the security
headers middleware built the 500 answer (``error_response`` describes the exception and logs it)
and again when ``ServerErrorMiddleware`` ran the generic ``Exception`` handler, which describes
it again. The middleware now marks the request when it logged, and the handler skips its line
for a marked request.

The two other shapes must keep their one line: an error after a streamed answer started (the
middleware sends nothing there, so only the handler logs) and an app without the generic
handler, such as the worker app (only the middleware logs).
"""

import logging
from collections.abc import AsyncIterator

import httpx
import pytest
from fastapi import FastAPI
from starlette.responses import StreamingResponse

from sandfort.api.app import create_worker_app
from sandfort.api.errors import register_exception_handlers
from sandfort.api.security_headers import SecurityHeadersMiddleware
from sandfort.config import Settings

UNHANDLED = "unhandled error"


async def boom_route() -> None:
    raise RuntimeError("driver bug")


async def broken_stream_route() -> StreamingResponse:
    async def chunks() -> AsyncIterator[bytes]:
        yield b"first"
        raise RuntimeError("stream bug")

    return StreamingResponse(chunks(), media_type="text/plain")


def api_like_app() -> FastAPI:
    """The api app's error path: the generic handler outside the security headers middleware."""
    app = FastAPI()
    register_exception_handlers(app)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_api_route("/boom", boom_route)
    app.add_api_route("/stream", broken_stream_route)
    return app


async def unhandled_lines(app: FastAPI, path: str, caplog: pytest.LogCaptureFixture) -> int:
    caplog.clear()
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        try:
            await client.get(path)
        except httpx.HTTPError:
            pass  # a stream cut after its first chunk ends the exchange early
    return sum(record.getMessage() == UNHANDLED for record in caplog.records)


async def test_an_unexpected_error_before_the_answer_is_logged_once(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.ERROR)

    assert await unhandled_lines(api_like_app(), "/boom", caplog) == 1, caplog.text


async def test_the_500_answer_is_unchanged() -> None:
    transport = httpx.ASGITransport(app=api_like_app(), raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/boom")

    assert response.status_code == 500
    assert response.json()["error"]["code"] == "INTERNAL"
    assert "driver bug" not in response.text


async def test_an_error_after_a_streamed_answer_started_is_logged_once(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.ERROR)

    assert await unhandled_lines(api_like_app(), "/stream", caplog) == 1, caplog.text


async def test_the_worker_app_without_the_generic_handler_still_logs_once(
    caplog: pytest.LogCaptureFixture,
) -> None:
    settings = Settings(driver="fake", database_url="sqlite+aiosqlite://", api_key_pepper="pepper")
    app = create_worker_app(settings)
    app.add_api_route("/boom", boom_route)
    caplog.set_level(logging.ERROR)

    assert await unhandled_lines(app, "/boom", caplog) == 1, caplog.text


async def test_each_request_is_judged_on_its_own(caplog: pytest.LogCaptureFixture) -> None:
    app = api_like_app()
    caplog.set_level(logging.ERROR)

    first = await unhandled_lines(app, "/boom", caplog)
    second = await unhandled_lines(app, "/boom", caplog)

    assert (first, second) == (1, 1), caplog.text

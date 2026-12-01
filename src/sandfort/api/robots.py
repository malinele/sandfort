"""``GET /robots.txt`` (and ``HEAD``): the api asks every crawler to stay out.

The answer is a fixed ``text/plain`` body, needs no key, takes no rate-limit token and writes
no audit row (a read). It is out of the OpenAPI spec. The matching ``X-Robots-Tag: noindex``
header on every api answer is set by ``SecurityHeadersMiddleware``.
"""

from fastapi import FastAPI
from starlette.responses import PlainTextResponse

ROBOTS_PATH = "/robots.txt"
ROBOTS_BODY = "User-agent: *\nDisallow: /\n"


async def robots_txt() -> PlainTextResponse:
    return PlainTextResponse(ROBOTS_BODY)


def install_robots(app: FastAPI) -> None:
    app.add_api_route(
        ROBOTS_PATH,
        robots_txt,
        methods=["GET", "HEAD"],
        include_in_schema=False,
        response_class=PlainTextResponse,
    )

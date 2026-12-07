"""``GET /console``: a minimal read-only web console, one self-contained html page.

The page itself needs no authentication because it carries no data. The operator types an api
key into a field; the key lives only in page memory (a script variable) and is sent as a bearer
header to the existing json api. The security posture mirrors the web terminal page: a
nonce-based content security policy, ``no-store`` and no referrer. Every value reaches the dom
through ``textContent``, never through html concatenation. The page text lives in
``console_assets.py`` and ``console_audit.py``.

The route takes no key, so the per-key limiter never sees it. A token bucket per connection peer
address (never a forwarded header, an IPv6 peer counted as its /64) bounds it, with the same
limiter class as the sign-on exchange and the same switch (``SANDFORT_RATE_LIMIT_ENABLED``).
Behind a remote proxy that the server does not trust for forwarded headers the peer is the
proxy, so every browser behind it shares one bucket and one anonymous client can empty it for
all of them (``SANDFORT_FORWARDED_ALLOW_IPS`` names the proxy so the peer is the real client).
"""

import secrets

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse

from sandfort.api.console_assets import NONCE_TOKEN, PAGE
from sandfort.api.deps import SETTINGS_ATTR
from sandfort.api.middleware.rate_limit import (
    UNKNOWN_PEER,
    RateLimiter,
    TokenBucketRateLimiter,
)
from sandfort.api.peer_key import peer_bucket_key
from sandfort.clock import SystemClock
from sandfort.config import Settings
from sandfort.errors import RateLimited

router = APIRouter(tags=["console"])

CONSOLE_PATH = "/console"
NONCE_BYTES = 16
CONSOLE_BURST = 30  # back-to-back page loads one peer address may make
CONSOLE_REFILL_PER_S = 2  # sustained page loads per second per peer address
CONSOLE_LIMITED_MESSAGE = "too many console page requests from this address"
CONSOLE_LIMITER_ATTR = "console_rate_limiter"

# The committed openapi/sandfort.v1.json is regenerated owner-side; a page is not an API
# operation, so this route stays out of the export.
_IN_SCHEMA = False


def _page_headers(nonce: str) -> dict[str, str]:
    policy = "; ".join(
        (
            "default-src 'none'",
            f"script-src 'nonce-{nonce}'",
            f"style-src 'nonce-{nonce}'",
            "connect-src 'self'",
            "base-uri 'none'",
            "form-action 'none'",
            "frame-ancestors 'none'",
        )
    )
    return {
        "content-security-policy": policy,
        "cache-control": "no-store",
        "referrer-policy": "no-referrer",
        "x-content-type-options": "nosniff",
    }


async def _limit_peer(request: Request) -> None:
    """One token from the peer address bucket, 429 with ``Retry-After`` when it is empty."""
    settings = getattr(request.app.state, SETTINGS_ATTR, None)
    if isinstance(settings, Settings) and not settings.rate_limit_enabled:
        return
    limiter: RateLimiter | None = getattr(request.app.state, CONSOLE_LIMITER_ATTR, None)
    if limiter is None:  # no await between the read and the write, so one limiter per app
        limiter = TokenBucketRateLimiter(
            SystemClock(), refill_per_s=CONSOLE_REFILL_PER_S, burst=CONSOLE_BURST
        )
        setattr(request.app.state, CONSOLE_LIMITER_ATTR, limiter)
    decision = await limiter.acquire(
        peer_bucket_key(request.client.host) if request.client else UNKNOWN_PEER
    )
    if not decision.allowed:
        raise RateLimited(
            CONSOLE_LIMITED_MESSAGE,
            retry_after_s=decision.retry_after_s,
            details={"retry_after_s": decision.retry_after_s},
        )


@router.get(CONSOLE_PATH, include_in_schema=_IN_SCHEMA, response_class=HTMLResponse)
async def console_page(request: Request) -> HTMLResponse:
    """The console page; a fresh nonce per response, no data, no key, one bucket per address."""
    await _limit_peer(request)
    nonce = secrets.token_urlsafe(NONCE_BYTES)
    return HTMLResponse(PAGE.replace(NONCE_TOKEN, nonce), headers=_page_headers(nonce))

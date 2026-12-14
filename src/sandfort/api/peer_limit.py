"""A token bucket per connection peer address for routes that take no key (B152, B268).

The per-key limiter never sees a route without a key, so ``GET /console`` and ``/readyz`` take
one token from a bucket keyed on the connection peer address (never a forwarded header, an IPv6
peer counted as its /64, see ``peer_bucket_key``). Each route keeps its own limiter on app
state under its own attribute, made on the first request, and all of them follow the same
switch as the per-key limiter (``SANDFORT_RATE_LIMIT_ENABLED``). An app without settings on its
state keeps the limit on.

Behind a remote proxy that the server does not trust for forwarded headers the peer is the
proxy, so every client behind it shares one bucket (``SANDFORT_FORWARDED_ALLOW_IPS`` names the
proxy so the peer is the real client).
"""

from fastapi import Request

from sandfort.api.deps import SETTINGS_ATTR
from sandfort.api.middleware.rate_limit import UNKNOWN_PEER, RateLimiter, TokenBucketRateLimiter
from sandfort.api.peer_key import peer_bucket_key
from sandfort.clock import SystemClock
from sandfort.config import Settings
from sandfort.errors import RateLimited


async def limit_peer(
    request: Request, *, attr: str, burst: int, refill_per_s: int, message: str
) -> None:
    """One token from the peer address bucket, ``RateLimited`` (429, ``Retry-After``) when empty."""
    state = request.app.state
    settings = getattr(state, SETTINGS_ATTR, None)
    if isinstance(settings, Settings) and not settings.rate_limit_enabled:
        return
    limiter: RateLimiter | None = getattr(state, attr, None)
    if limiter is None:  # no await between the read and the write, so one limiter per app
        limiter = TokenBucketRateLimiter(SystemClock(), refill_per_s=refill_per_s, burst=burst)
        setattr(state, attr, limiter)
    decision = await limiter.acquire(
        peer_bucket_key(request.client.host) if request.client else UNKNOWN_PEER
    )
    if not decision.allowed:
        raise RateLimited(
            message,
            retry_after_s=decision.retry_after_s,
            details={"retry_after_s": decision.retry_after_s},
        )

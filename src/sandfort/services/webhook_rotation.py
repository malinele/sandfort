"""Webhook signing secret rotation with an overlap window (B78).

``rotate_endpoint_secret`` makes a new ``whsec_`` secret, seals it with the configured box and
swaps it in, keeping the replaced secret (sealed too, so a legacy plaintext secret is sealed on
the way) as the previous secret until ``now + expires_in_s``. The dispatcher signs every
delivery with both while that window is open. ``expires_in_s`` 0 keeps no previous secret.

A rotation inside an open window replaces the window: the secret in use becomes the previous
one and the older previous secret is dropped, so at most two secrets ever sign. The swap is a
compare-and-swap on the secret the caller read, so a concurrent rotation or reseal makes this
one fail with 409 ``concurrent_update`` instead of returning a secret that never signs.

The plaintext secret lives only in the returned ``Rotation``. ``audit_details`` holds the
window and nothing derived from a secret.

``ExpiredSecretSweep`` clears the previous secret of every endpoint whose window has ended, in
every org (B184). The gc runs it on every pass. The webhook dispatcher runs it through
``run_if_due``, at most once per ``SECRET_SWEEP_INTERVAL_S``, so a retired secret is cleared
while either worker runs, also with ``SANDFORT_GC_ENABLED`` false. A failed sweep is logged with
its exception class name and counted, never raised.
"""

import logging
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Any

from sandfort.clock import Clock
from sandfort.db.repositories.ports import UnitOfWorkPort, WebhookEndpointRecord
from sandfort.db.repositories.webhooks import endpoint_health, secret_rotations
from sandfort.errors import CONCURRENT_UPDATE, Conflict
from sandfort.webhooks.secret_box import SecretBox
from sandfort.webhooks.signing import generate_secret

logger = logging.getLogger(__name__)

SECRET_ROTATED = "webhook.secret_rotated"
SECRET_SWEEP_INTERVAL_S = 300.0  # the dispatcher's sweep cadence, the default gc interval
CHANGED_MEANWHILE = "the webhook secret changed while it was being rotated; retry the rotation"


@dataclass(frozen=True, slots=True)
class Rotation:
    endpoint: WebhookEndpointRecord  # as stored after the swap (sealed secret)
    secret: str  # the new plaintext secret, for the one answer that returns it
    previous_secret_expires_at: datetime | None
    replaced_window: bool  # a window was still open and the older previous secret was dropped

    def __repr__(self) -> str:
        return f"Rotation(endpoint_id={self.endpoint.id!r}, secret=<hidden>)"


def window_end(now: datetime, expires_in_s: int) -> datetime | None:
    """When the replaced secret stops signing; ``None`` for no window."""
    return None if expires_in_s <= 0 else now + timedelta(seconds=expires_in_s)


async def rotate_endpoint_secret(
    uow: UnitOfWorkPort,
    box: SecretBox,
    endpoint: WebhookEndpointRecord,
    *,
    expires_in_s: int,
    now: datetime,
) -> Rotation:
    """Swap a new secret into ``endpoint`` inside the caller's unit of work (no commit)."""
    store = secret_rotations(uow)
    replaced = await store.previous_secret(endpoint.org_id, endpoint.id, now) is not None
    plaintext = generate_secret()
    sealed = box.encrypt(plaintext)
    ends = window_end(now, expires_in_s)
    swapped = await store.rotate_secret(
        endpoint.org_id,
        endpoint.id,
        expected_secret=endpoint.secret,
        secret=sealed,
        previous_secret=None if ends is None else box.reseal(endpoint.secret),
        previous_secret_expires_at=ends,
    )
    if not swapped:
        raise Conflict(CHANGED_MEANWHILE, reason=CONCURRENT_UPDATE)
    return Rotation(replace(endpoint, secret=sealed), plaintext, ends, replaced)


def audit_details(rotation: Rotation, expires_in_s: int) -> dict[str, Any]:
    """The ``webhook.secret_rotated`` details: the window only, never a secret."""
    ends = rotation.previous_secret_expires_at
    return {
        "expires_in_s": expires_in_s,
        "previous_secret_expires_at": None if ends is None else ends.isoformat(),
        "replaced_window": rotation.replaced_window,
    }


class ExpiredSecretSweep:
    """Clears ended rotation windows in every org; the current secret is never touched (B184)."""

    def __init__(
        self,
        uow_factory: Callable[[], UnitOfWorkPort],
        clock: Clock,
        *,
        every_s: float = SECRET_SWEEP_INTERVAL_S,
    ) -> None:
        self._uow_factory = uow_factory
        self._clock = clock
        self._every = timedelta(seconds=every_s)
        self._last: datetime | None = None

    async def run(self) -> tuple[int, int]:
        """One sweep now: (endpoints cleared, errors)."""
        now = self._clock.now()
        self._last = now
        try:
            async with self._uow_factory() as uow:
                cleared = await endpoint_health(uow).clear_expired_previous_secrets(now)
                await uow.commit()
        except Exception as exc:
            logger.warning("webhook previous secret sweep failed: %s", type(exc).__name__)
            return 0, 1
        if cleared:
            logger.info("cleared %d expired webhook previous secrets", cleared)
        return cleared, 0

    async def run_if_due(self) -> None:
        """Sweep unless the last sweep of this instance was less than ``every_s`` ago."""
        if self._last is None or self._clock.now() - self._last >= self._every:
            await self.run()

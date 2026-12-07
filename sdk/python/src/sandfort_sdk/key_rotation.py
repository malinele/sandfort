"""Rotation helpers of the API key clients (B85): the checks, the warning and the errors.

``ApiKeys.rotate`` and ``AsyncApiKeys.rotate`` in :mod:`sandfort_sdk.api_keys` use them. The key
types appear in annotations only, so this module does not import :mod:`sandfort_sdk.api_keys`
(which re-exports ``DependantKeysWarning`` and ``KeyRotationError`` under their old names).
"""

import warnings
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from sandfort_sdk._requests import segment
from sandfort_sdk.exceptions import ApiError, InvalidResponseError, SandfortSDKError
from sandfort_sdk.models import _as_dict

if TYPE_CHECKING:
    from sandfort_sdk.api_keys import ApiKeyInfo, CreatedApiKey, RevokedApiKey


class DependantKeysWarning(UserWarning):
    """A revoke without cascade left live keys that the revoked key minted.

    ``dependants`` are the ids of those keys.
    """

    dependants: tuple[str, ...] = ()


class KeyRotationError(SandfortSDKError):
    """The replacement key was created, but the rotation did not finish cleanly.

    Either revoking the old key failed or its outcome is unknown, or a warning that was turned
    into an error (``-W error``) interrupted the call after the old key was revoked.
    ``new_key`` is the replacement (its plaintext ``key`` is still readable and the message
    never carries it): store it, then check ``old_key_id`` and revoke it again when it still
    works. ``__cause__`` is the failure.
    """

    def __init__(self, message: str, *, new_key: "CreatedApiKey", old_key_id: str) -> None:
        super().__init__(message)
        self.new_key = new_key
        self.new_key_id = new_key.id
        self.old_key_id = old_key_id


def warn_dependants(revoked: "RevokedApiKey", stacklevel: int) -> None:
    """Warn when a revoke without cascade left live keys that the revoked key minted."""
    if revoked.cascade or not revoked.dependants:
        return
    ids = tuple(key.id for key in revoked.dependants)
    warning = DependantKeysWarning(
        f"api key {revoked.id} was revoked, but {len(ids)} live key(s) it minted still work: "
        f"{', '.join(ids)}. Revoke them too, or revoke with cascade=True."
    )
    warning.dependants = ids
    warnings.warn(warning, stacklevel=stacklevel)


def rotation_start(old_id: str, expires_in: timedelta | None, no_expiry: bool) -> None:
    """Refuse bad local input before any request: a bad id or a bad ``expires_in``."""
    segment(old_id)
    if expires_in is None:
        return
    if no_expiry:
        raise ValueError("'expires_in' and 'no_expiry' cannot be used together")
    if expires_in <= timedelta(0):
        raise ValueError("'expires_in' must be a positive timedelta")
    try:
        datetime.now(UTC) + expires_in
    except OverflowError:
        raise ValueError("'expires_in' is too large") from None


def refuse_own_key(whoami: Any, old_id: str) -> None:
    """Raise ``ValueError`` when ``GET /v1/auth/whoami`` says the caller's key is ``old_id``."""
    caller = _as_dict(whoami, "whoami").get("key_id")
    if not isinstance(caller, str) or not caller:
        raise InvalidResponseError("whoami returned no key_id")
    if caller == old_id:
        raise ValueError(
            f"cannot rotate the key making the call ({old_id}): rotate it with another admin key"
        )


def check_rotatable(old: "ApiKeyInfo", now: datetime) -> None:
    """Refuse a key that is revoked, expired or a platform admin, before any write."""
    if old.revoked_at is not None:
        raise ValueError(f"api key {old.id} is already revoked")
    if old.status == "expired" or (old.expires_at is not None and old.expires_at <= now):
        raise ValueError(f"api key {old.id} is already expired: mint a new key with create")
    if old.platform_admin:
        raise ValueError(
            f"api key {old.id} is a platform-admin key and the API cannot mint one: rotate it on "
            f"the host with create-key --platform-admin and revoke-key"
        )


def new_expiry(
    old: "ApiKeyInfo", now: datetime, expires_in: timedelta | None, no_expiry: bool
) -> datetime | None:
    """The replacement's expiry: ``expires_in`` from now, none when asked, else the old lifetime."""
    if expires_in is not None:
        return now + expires_in
    if no_expiry or old.expires_at is None:
        return None
    return now + (old.expires_at - old.created_at)


def revoke_failed(
    created: "CreatedApiKey", old_id: str, cause: SandfortSDKError
) -> KeyRotationError:
    detail = cause.message if isinstance(cause, ApiError) else str(cause)
    message = (
        f"the new key {created.id} was created, but revoking {old_id} failed ({detail}): "
        f"the old key still works, so revoke {old_id} again"
    )
    return KeyRotationError(message, new_key=created, old_key_id=old_id)


def revoke_unknown(created: "CreatedApiKey", old_id: str, cause: Exception) -> KeyRotationError:
    message = (
        f"the new key {created.id} was created, but revoking {old_id} ended with an unexpected "
        f"{type(cause).__name__}: the old key may still work, so check {old_id} and revoke it "
        f"again if it does"
    )
    return KeyRotationError(message, new_key=created, old_key_id=old_id)


def keep_new_key(exc: BaseException, created: "CreatedApiKey", old_id: str) -> None:
    """Hand the new key to a cancellation or interrupt that cuts the revoke short.

    The exception keeps its type (so ``asyncio`` cancellation still works) and gains
    ``new_key``, ``new_key_id`` and ``old_key_id`` attributes plus a note that names both ids
    and never the secret.
    """
    exc.new_key = created  # type: ignore[attr-defined]
    exc.new_key_id = created.id  # type: ignore[attr-defined]
    exc.old_key_id = old_id  # type: ignore[attr-defined]
    exc.add_note(
        f"sandfort: the new key {created.id} was created, but the revoke of {old_id} was cut "
        f"short and its outcome is unknown: check {old_id} and revoke it again if it still works"
    )


def warn_after_rotation(revoked: "RevokedApiKey", created: "CreatedApiKey", old_id: str) -> None:
    """Warn about live dependants once the rotation is safe; ``-W error`` cannot lose the key."""
    try:
        warn_dependants(revoked, stacklevel=5)  # user <- client <- rotate <- here <- warn
    except Warning as exc:
        message = (
            f"the new key {created.id} was created and {old_id} was revoked, but a warning "
            f"raised as an error interrupted the call ({exc}): store the new key"
        )
        raise KeyRotationError(message, new_key=created, old_key_id=old_id) from exc

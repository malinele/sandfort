"""Refuse a build whose base image declares ONBUILD triggers (B280).

The registry allowlist (B278) checks only the build spec's ``base_image`` string. An image on an
allowed registry can still carry ``ONBUILD`` triggers in its config, and the builder runs them
right after ``FROM``: ``ONBUILD COPY --from=10.0.0.5:5000/x /a /b`` makes the daemon pull from any
host and port, which reopens the blind SSRF oracle B278 closed. Builds never run such triggers.

``ensure_base_without_triggers`` makes the base image present with the freshness the build had
before: the build call never asked for a pull (docker-py ``pull=False``), so the daemon pulled the
base only when it was missing. The guard does the same, inspects the local image and raises
``BaseImageHasTriggers`` when ``Config.OnBuild`` is non-empty. Otherwise it returns the inspected
image ID, and the caller rewrites the Dockerfile's first ``FROM`` to that ID.

The ID, not the name, is what binds the build to the checked image. A name can move between the
check and the moment the daemon resolves ``FROM``: snapshot register pulls a reference whether or
not it is present, so a tenant can retag it at will. ``pull=False`` does not close that gap,
since docker-py's ``pull=False`` only omits the "always pull" request: the daemon still pulls a
name that is missing when ``FROM`` resolves. An ID cannot be retagged, and a removed ID fails the
build instead of being fetched. An ID that is not a ``sha256:`` digest fails closed.

Errors stay raw translated ``DriverError``s (the pull's daemon text out of band), so the build
handle classifies them exactly like a base-image failure in the build call. Inspect runs through
``run_blocking`` (control lane) and the pull through ``run_bulk`` (bulk lane), as elsewhere in
the docker driver, so no blocking docker-py call runs on the event loop.

The check never skips: a client without ``api.inspect_image`` fails the build (fail closed).
"""

import logging
import re
from collections.abc import Mapping
from typing import Any

from sandfort.drivers.docker.client import run_blocking, translate_errors
from sandfort.drivers.docker.lanes import run_bulk
from sandfort.drivers.errors import DriverError, DriverNotFound

logger = logging.getLogger(__name__)

ONBUILD_SENTENCE = "the base image declares ONBUILD triggers, which builds do not run"
NO_CONTENT_ID_SENTENCE = "the base image has no content ID to pin the build to"
# The Dockerfile's "no base image" name: nothing to inspect, so nothing can carry a trigger.
NO_BASE_IMAGE = "scratch"
# An image ID the build can be pinned to: a sha256 content digest in the OCI digest form (a real
# daemon returns 64 hex digits). Nothing else reaches the Dockerfile, so a malformed value (a
# space, a newline, a second instruction) can never add to the ``FROM`` line.
_IMAGE_ID = re.compile(r"sha256:[A-Za-z0-9=_-]+")


class BaseImageHasTriggers(DriverError):
    """The base image's config declares ONBUILD triggers; the build must not be opened."""


def has_onbuild_triggers(attrs: Mapping[str, Any]) -> bool:
    """Whether inspect ``attrs`` declare ONBUILD triggers; any non-empty value counts."""
    config = attrs.get("Config") or {}
    if not isinstance(config, Mapping):
        return bool(config)
    return bool(config.get("OnBuild"))


async def _inspect(client: Any, base: str) -> Mapping[str, Any]:
    with translate_errors(base, "image.inspect"):
        attrs: Mapping[str, Any] = await run_blocking(client.api.inspect_image, base)
    return attrs


async def _present_attrs(client: Any, base: str) -> Mapping[str, Any]:
    """The inspect attrs of ``base``, pulled first only when it is not in the local store."""
    try:
        return await _inspect(client, base)
    except DriverNotFound:
        pass
    with translate_errors(base, "image.pull"):
        await run_bulk(client.images.pull, base)
    return await _inspect(client, base)


def _content_id(attrs: Mapping[str, Any], base: str) -> str:
    """The inspected image ID; anything but a ``sha256:`` digest fails closed."""
    image_id = attrs.get("Id")
    if not isinstance(image_id, str) or _IMAGE_ID.fullmatch(image_id) is None:
        logger.debug("inspect of %s returned an unusable image ID: %r", base, image_id)
        raise DriverError(NO_CONTENT_ID_SENTENCE, ref=base)
    return image_id


async def ensure_base_without_triggers(client: Any, base: str) -> str | None:
    """Make ``base`` present (pull only when missing), refuse it when it has ONBUILD triggers,
    and return the checked image ID to pin the build's ``FROM`` to.

    ``None`` means there is nothing to pin (``scratch``).
    Raises ``BaseImageHasTriggers`` (fixed sentence, triggers in the debug log only), a
    ``DriverError`` when the ID is unusable, or the raw translated ``DriverError`` of a failed
    inspect or pull.
    """
    if base == NO_BASE_IMAGE:
        return None
    attrs = await _present_attrs(client, base)
    if has_onbuild_triggers(attrs):
        config = attrs.get("Config") or {}
        triggers = config.get("OnBuild") if isinstance(config, Mapping) else config
        logger.info("refused a build from %s: the image declares ONBUILD triggers", base)
        logger.debug("ONBUILD triggers of %s: %r", base, triggers)
        raise BaseImageHasTriggers(ONBUILD_SENTENCE, ref=base)
    return _content_id(attrs, base)

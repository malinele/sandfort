"""The helper leak check of the volume transfer tests, scoped to the test's own volume (B287).

``list_helpers`` of the driver tests used to list every helper container on the daemon. Another
run on the same daemon (a parallel full run, or a process killed between create and remove)
leaves helpers that mount other volumes, and those failed tests that had nothing to do with them.
The daemon-side label filter (``HELPER_FILTERS``) selects the candidates and a candidate counts as
left behind when it mounts the volume under test. The driver's name and label identity check
(``_is_helper``) is left out on purpose: a leaked helper-labelled container on the test's volume
must show however it is named, which is stricter than the sweep that removes orphans. A helper of
the driver that fails to remove its own container still shows, because it mounts the test's volume.
"""

from typing import Any

from sandfort.drivers.docker.volume_helper import HELPER_FILTERS, _mounts_volume


def helpers_mounting(entries: Any, volume_name: str) -> list[Any]:
    """The entries of a helper-label container listing that mount ``volume_name``."""
    return [found for found in entries or [] if _mounts_volume(found, volume_name)]


def helpers_left(client: Any, volume_name: str) -> list[Any]:
    """The helper containers on the daemon that still mount ``volume_name``."""
    return helpers_mounting(client.api.containers(all=True, filters=HELPER_FILTERS), volume_name)


def remove_helpers_mounting(client: Any, volume_name: str) -> None:
    """Force-remove the helpers that still mount ``volume_name``, so a volume fixture can remove
    the volume after a test whose helper leaked instead of leaving both behind."""
    for found in helpers_left(client, volume_name):
        client.api.remove_container(found["Id"], force=True)

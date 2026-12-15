# ruff: noqa: F401, F811
"""B287: the helper leak check of the volume transfer tests looks at the test's own volume.

A helper another run left on the same daemon (a parallel full run, a killed process) mounts a
different volume. It must not fail a test that checks its own volume, and a helper that does
mount the test's volume must still show.
"""

import contextlib
import time
import uuid
from typing import Any

import pytest
from tests.docker_volume_scope_support import (
    helpers_left,
    helpers_mounting,
    remove_helpers_mounting,
)
from tests.test_docker_volumes import client, image

from sandfort.drivers.docker.volume_helper import (
    HELPER_LABEL,
    HELPER_LABEL_VALUE,
    HELPER_NAME_PREFIX,
    HELPER_STARTED_LABEL,
)

HELPER = {"Names": [f"/{HELPER_NAME_PREFIX}aa"], "Id": "h1"}


def entry(*mounts: Any) -> dict[str, Any]:
    return {**HELPER, "Mounts": list(mounts)}


@pytest.mark.docker
def test_a_foreign_helper_is_not_a_leak_of_this_volume(client: Any, image: str) -> None:
    own = f"sf-vol-b287-own-{uuid.uuid4().hex[:10]}"
    foreign = f"sf-vol-b287-foreign-{uuid.uuid4().hex[:10]}"
    client.volumes.create(name=foreign)
    planted = None
    try:
        planted = client.containers.create(
            image,
            ["/bin/true"],
            name=f"{HELPER_NAME_PREFIX}{uuid.uuid4().hex}",
            volumes={foreign: {"bind": "/volume-data", "mode": "ro,nocopy"}},
            network_mode="none",
            labels={
                HELPER_LABEL: HELPER_LABEL_VALUE,
                HELPER_STARTED_LABEL: str(int(time.time())),
            },
        )

        assert helpers_left(client, own) == []
        assert [found["Id"] for found in helpers_left(client, foreign)] == [planted.id]
    finally:
        if planted is not None:
            with contextlib.suppress(Exception):
                planted.remove(force=True)
        with contextlib.suppress(Exception):
            client.api.remove_volume(foreign, force=True)


def test_only_helpers_that_mount_the_volume_are_kept() -> None:
    mine = entry({"Name": "vol-a", "Type": "volume"})
    other = entry({"Name": "vol-b", "Type": "volume"})

    assert helpers_mounting([mine, other], "vol-a") == [mine]
    assert helpers_mounting([mine, other], "vol-c") == []


def test_a_helper_labelled_container_that_mounts_the_volume_is_a_leak_however_it_is_named() -> None:
    """The daemon-side label filter selects the candidates, so a name or label that
    ``_is_helper`` would reject must not hide a leak on the test's own volume."""
    mount = {"Name": "vol-a", "Type": "volume"}
    renamed = {"Names": ["/other-name"], "Id": "h2", "Mounts": [mount]}
    with_sandbox_id = {**entry(mount), "Labels": {"sandfort.sandbox_id": "sbx_1"}}

    assert helpers_mounting([renamed, with_sandbox_id], "vol-a") == [renamed, with_sandbox_id]
    assert helpers_mounting([renamed, with_sandbox_id], "vol-b") == []


def test_a_malformed_mounts_entry_matches_nothing() -> None:
    no_name = entry({"Type": "bind", "Source": "/tmp"})
    not_a_dict = entry("vol-a", None)
    not_a_list = {**HELPER, "Mounts": "vol-a"}
    missing = dict(HELPER)

    assert helpers_mounting([no_name, not_a_dict, not_a_list, missing, None, "x"], "vol-a") == []


def test_an_empty_or_missing_listing_is_no_leak() -> None:
    assert helpers_mounting([], "vol-a") == []
    assert helpers_mounting(None, "vol-a") == []


@pytest.mark.docker
def test_teardown_removes_a_helper_of_the_volume_so_the_volume_can_go(
    client: Any, image: str
) -> None:
    name = f"sf-vol-b287-teardown-{uuid.uuid4().hex[:10]}"
    client.volumes.create(name=name)
    planted = None
    try:
        planted = client.containers.create(
            image,
            ["/bin/true"],
            name=f"{HELPER_NAME_PREFIX}{uuid.uuid4().hex}",
            volumes={name: {"bind": "/volume-data", "mode": "ro,nocopy"}},
            network_mode="none",
            labels={
                HELPER_LABEL: HELPER_LABEL_VALUE,
                HELPER_STARTED_LABEL: str(int(time.time())),
            },
        )
        assert [found["Id"] for found in helpers_left(client, name)] == [planted.id]

        remove_helpers_mounting(client, name)

        assert helpers_left(client, name) == []
        client.api.remove_volume(name)
        planted = None
    finally:
        if planted is not None:
            with contextlib.suppress(Exception):
                planted.remove(force=True)
        with contextlib.suppress(Exception):
            client.api.remove_volume(name, force=True)

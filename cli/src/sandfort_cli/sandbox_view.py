"""The sandbox view shared by the sandbox commands: the mounted volumes plus the image mounts."""

from sandfort_sdk import (
    SandboxInfo,
)

from sandfort_cli.mounts import (
    VOLUMES_FIELD,
    mount_lines,
)
from sandfort_cli.mounts import render_sandbox as render_mounted_sandbox
from sandfort_cli.output import (
    LABELS_FIELD,
    AppState,
    clean_strings,
    print_fields,
    print_json,
    sandbox_fields,
    sandbox_payload,
    shown,
)
from sandfort_cli.sanitise import (
    caller_key,
)

IMAGE_MOUNTS_FIELD = "image mounts"
IMAGE_MOUNTS_KEY = "image_mounts"


def image_mounts_of(info: SandboxInfo) -> list[str]:
    """The paths the sandbox's image mounts (empty when the server reports none)."""
    return [str(path) for path in info.image_mounts]


def render_sandbox(state: AppState, info: SandboxInfo) -> None:
    """The sandbox view: the mounted-volumes view plus the image mounts (a text row when there
    are any; always a list in json)."""
    mounts = image_mounts_of(info)
    key = caller_key()
    if state.json_output:
        payload = {**sandbox_payload(info), IMAGE_MOUNTS_KEY: clean_strings(mounts, key)}
        print_json(payload)
        return
    if not mounts:
        render_mounted_sandbox(state, info)
        return
    fields = sandbox_fields(info)
    if info.volumes:
        fields[VOLUMES_FIELD] = mount_lines(info.volumes)
    fields[IMAGE_MOUNTS_FIELD] = ", ".join(shown(path, key) for path in mounts)
    print_fields("sandbox", fields, folded=(LABELS_FIELD, VOLUMES_FIELD, IMAGE_MOUNTS_FIELD))

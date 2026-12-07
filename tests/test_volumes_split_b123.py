"""B123: services/volumes.py is split into volume_mounts.py and volume_conflicts.py.

The split moves code only. Every moved public name stays importable from
``sandfort.services.volumes`` and is the very same object as in its new module, and the new
modules never import ``volumes`` back, so the import graph stays acyclic.
"""

import ast
import importlib
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from sandfort.services import volumes

SERVICES = Path(volumes.__file__).parent
MAX_LINES = 400

MOUNT_NAMES = (
    "PROVIDER_PREFIX",
    "RESERVED_LABEL_PREFIX",
    "MOUNTS_LABEL",
    "MOUNT_REQUESTS_LABEL",
    "RESTORE_UNRECOVERED",
    "MAX_MOUNTS",
    "MAX_MOUNT_PATH_LENGTH",
    "FORBIDDEN_MOUNT_ROOTS",
    "MountRequest",
    "VolumeMount",
    "provider_volume_name",
    "is_reserved_label",
    "user_labels",
    "encode_mounts",
    "decode_mounts",
    "encode_mount_requests",
    "take_mount_requests",
    "validate_mount_requests",
    "mount_scopes",
    "refuse_label_scoped_mounts",
    "resolve_mounts",
    "unrecovered_restore_conflict",
)
CONFLICT_NAMES = (
    "MOUNT_SCAN_PAGE",
    "mounting_sandboxes",
    "in_use_conflict",
)
PRIVATE_NAMES = {
    "volume_mounts": ("_mode_entry", "_mount_path_problem"),
    "volume_conflicts": ("_list_matching", "_list_filters", "_is_live"),
}
KEPT_IN_VOLUMES = (
    "TARGET_TYPE",
    "RESTORE_ACTION",
    "ORG_ID_LABEL",
    "VOLUME_ID_LABEL",
    "VolumeService",
)


def _module(name: str):  # type: ignore[no-untyped-def]
    return importlib.import_module(f"sandfort.services.{name}")


@pytest.mark.parametrize(
    ("module_name", "names"),
    [("volume_mounts", MOUNT_NAMES), ("volume_conflicts", CONFLICT_NAMES)],
)
def test_moved_names_are_the_same_objects_as_in_volumes(
    module_name: str, names: tuple[str, ...]
) -> None:
    module = _module(module_name)
    for name in names:
        assert hasattr(volumes, name), f"volumes no longer exports {name}"
        assert getattr(volumes, name) is getattr(module, name), name
        assert name in vars(module), f"{name} is not defined in {module_name}"


@pytest.mark.parametrize("module_name", ["volume_mounts", "volume_conflicts"])
def test_moved_functions_are_defined_in_the_new_modules(module_name: str) -> None:
    module = _module(module_name)
    names = MOUNT_NAMES if module_name == "volume_mounts" else CONFLICT_NAMES
    for name in names + PRIVATE_NAMES[module_name]:
        obj = getattr(module, name)
        defined_in = getattr(obj, "__module__", None)
        if callable(obj):
            assert defined_in == module.__name__, name


def test_list_helpers_live_in_volume_conflicts() -> None:
    conflicts = _module("volume_conflicts")
    for name in PRIVATE_NAMES["volume_conflicts"]:
        assert callable(getattr(conflicts, name))
        assert name not in vars(volumes) or getattr(volumes, name) is getattr(conflicts, name)


def test_names_the_service_owns_stay_in_volumes() -> None:
    for name in KEPT_IN_VOLUMES:
        assert name in vars(volumes)
    assert volumes.VolumeService.__module__ == "sandfort.services.volumes"


@pytest.mark.parametrize("module_name", ["volume_mounts", "volume_conflicts"])
def test_new_modules_never_import_volumes(module_name: str) -> None:
    tree = ast.parse((SERVICES / f"{module_name}.py").read_text())
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            imported.add(base)
            imported.update(f"{base}.{alias.name}" for alias in node.names)
    assert "sandfort.services.volumes" not in imported
    assert not any(name.startswith("sandfort.services.volumes.") for name in imported)


def test_volume_conflicts_depends_on_volume_mounts_only_one_way() -> None:
    tree = ast.parse((SERVICES / "volume_mounts.py").read_text())
    modules = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    assert "sandfort.services.volume_conflicts" not in modules


@pytest.mark.parametrize("name", ["volumes", "volume_mounts", "volume_conflicts"])
def test_files_stay_under_the_size_limit(name: str) -> None:
    lines = len((SERVICES / f"{name}.py").read_text().splitlines())
    assert lines < MAX_LINES, f"{name}.py has {lines} lines"


# -- behaviour pins on the moved logic (kill the mutants the older tests let survive) ------------


def _mount_request(index: int) -> volumes.MountRequest:
    return volumes.MountRequest(volume_id=f"vol_{index}", mount_path=f"/data/{index}")


def test_sixteen_mounts_are_allowed_and_seventeen_are_refused() -> None:
    from sandfort.errors import Unprocessable

    volumes.validate_mount_requests([_mount_request(i) for i in range(volumes.MAX_MOUNTS)])
    with pytest.raises(Unprocessable):
        volumes.validate_mount_requests([_mount_request(i) for i in range(volumes.MAX_MOUNTS + 1)])


def _sandbox(sandbox_id: str, *, state: object, deleted: object, mounted: str | None) -> Any:
    labels = volumes.encode_mounts(
        [volumes.VolumeMount(mounted, volumes.provider_volume_name(mounted), "/data")]
        if mounted
        else []
    )
    return SimpleNamespace(id=sandbox_id, state=state, deleted_at=deleted, labels=labels)


def test_a_sandbox_is_live_only_when_neither_destroyed_nor_deleted() -> None:
    from datetime import UTC, datetime

    from sandfort.domain.sandbox import SandboxState

    conflicts = _module("volume_conflicts")
    now = datetime.now(UTC)
    assert conflicts._is_live(_sandbox("a", state=SandboxState.STARTED, deleted=None, mounted=None))
    assert not conflicts._is_live(
        _sandbox("b", state=SandboxState.DESTROYED, deleted=None, mounted=None)
    )
    assert not conflicts._is_live(
        _sandbox("c", state=SandboxState.STARTED, deleted=now, mounted=None)
    )
    assert not conflicts._is_live(
        _sandbox("d", state=SandboxState.DESTROYED, deleted=now, mounted=None)
    )


class _PagedSandboxes:
    """A sandbox repository whose ``list`` pages the way the real one does."""

    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    async def list(self, org_id: str, *, cursor: str | None = None, limit: int = 50) -> list[Any]:
        ids = [row.id for row in self._rows]
        start = 0 if cursor is None else ids.index(cursor) + 1
        return self._rows[start : start + limit]


async def test_mounting_sandboxes_reads_every_page_and_skips_dead_ones() -> None:
    from sandfort.domain.sandbox import SandboxState

    conflicts = _module("volume_conflicts")
    page = conflicts.MOUNT_SCAN_PAGE
    rows = [
        _sandbox(f"sbx_{i:04d}", state=SandboxState.STARTED, deleted=None, mounted=None)
        for i in range(page)
    ]
    rows.append(_sandbox("sbx_9998", state=SandboxState.STARTED, deleted=None, mounted="vol_x"))
    rows.append(_sandbox("sbx_9999", state=SandboxState.DESTROYED, deleted=None, mounted="vol_x"))
    uow = SimpleNamespace(sandboxes=_PagedSandboxes(rows))

    users = await conflicts.mounting_sandboxes(uow, "org_1", "vol_x")  # type: ignore[arg-type]

    assert [sandbox.id for sandbox in users] == ["sbx_9998"]


def test_mount_record_errors_keep_logging_as_the_volumes_logger() -> None:
    """``logger`` is a field of every JSON log line, so the split must not rename it."""
    mounts = _module("volume_mounts")
    assert mounts.logger.name == "sandfort.services.volumes"
    assert volumes.logger.name == "sandfort.services.volumes"


def test_unreadable_mount_record_is_logged_under_the_volumes_logger(
    caplog: pytest.LogCaptureFixture,
) -> None:
    mounts = _module("volume_mounts")
    with caplog.at_level("ERROR"):
        mounts.decode_mounts({mounts.MOUNTS_LABEL: "not json"})
    records = [r for r in caplog.records if "unreadable volume mount record" in r.getMessage()]
    assert records
    assert {r.name for r in records} == {"sandfort.services.volumes"}

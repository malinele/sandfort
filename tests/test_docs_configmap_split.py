"""The docs site is two ConfigMaps; the deploy script builds both and patches the Deployment.

Every test that sources the deploy script runs with a stub `kubectl` first on PATH, which fails
and leaves a marker on any call, and with KUBECONFIG set to an empty file, because the developer
environment points at the beta cluster.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from redeploy_sandbox_support import STUB_EXIT, sandboxed_env

ROOT = Path(__file__).resolve().parent.parent
DEPLOY_SCRIPT = ROOT / "deploy" / "redeploy-beta.sh"

needs_private_ops = pytest.mark.skipif(
    not DEPLOY_SCRIPT.is_file(),
    reason="private ops script not present in public tree",
)
PATCH_SCRIPT = ROOT / "scripts" / "docs_volume_patch.py"
BUILD_SCRIPT = ROOT / "scripts" / "build_docs_site.py"
PAGES = "sandfort-docs"
SPEC = "sandfort-docs-spec"
# Second ConfigMap: the spec, the guide (round 63) and security.html (round 120, B203 room).
SPEC_KEYS = {"openapi.json", "guide.html", "security.html"}
SPEC_SIDECAR = "openapi.json.sha256"  # built, never published
MARGIN_BYTES = 900_000  # per ConfigMap, under the 1 MiB limit
PAGES_ROOM_FLOOR = 140_000
# Early warning for the second ConfigMap: security.html can grow by about 40,000 built bytes.
SPEC_ROOM_FLOOR = 60_000
CREATE = re.compile(r"create configmap (\S+)((?: --from-file=\S+)+)")

sys.path.insert(0, str(ROOT / "scripts"))
import docs_volume_patch as dvp  # type: ignore[import-not-found]  # noqa: E402

needs_bash = pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")


def _deployment(volume: dict[str, Any]) -> dict[str, Any]:
    other = {"name": "tmp", "emptyDir": {}}
    return {"spec": {"template": {"spec": {"volumes": [other, volume]}}}}


def _apply(deployment: dict[str, Any], patch: list[dict[str, Any]]) -> dict[str, Any]:
    """Apply the three-operation subset of RFC 6902 that the patch uses."""
    result: dict[str, Any] = json.loads(json.dumps(deployment))
    for op in patch:
        *parents, last = op["path"].strip("/").split("/")
        node: Any = result
        for part in parents:
            node = node[int(part)] if isinstance(node, list) else node[part]
        if last == "-":
            node.append(op["value"])
        elif isinstance(node, list):
            node[int(last)] = op["value"]
        else:
            node[last] = op["value"]
    return result


def _volume_sources(deployment: dict[str, Any]) -> list[str]:
    volume = deployment["spec"]["template"]["spec"]["volumes"][1]
    return [s["configMap"]["name"] for s in volume["projected"]["sources"]]


def test_plain_configmap_volume_becomes_a_projected_volume_with_both() -> None:
    plain = {"name": "site", "configMap": {"name": PAGES, "defaultMode": 420}}
    deployment = _deployment(plain)
    patch = dvp.build_patch(deployment)
    assert patch == [
        {
            "op": "replace",
            "path": "/spec/template/spec/volumes/1",
            "value": {
                "name": "site",
                "projected": {
                    "sources": [{"configMap": {"name": PAGES}}, {"configMap": {"name": SPEC}}],
                    "defaultMode": 420,
                },
            },
        }
    ]
    assert _volume_sources(_apply(deployment, patch)) == [PAGES, SPEC]


def test_patch_is_idempotent() -> None:
    deployment = _deployment({"name": "site", "configMap": {"name": PAGES}})
    patched = _apply(deployment, dvp.build_patch(deployment))
    assert dvp.build_patch(patched) == []


def test_projected_volume_with_only_the_pages_gets_the_spec_added() -> None:
    volume = {"name": "site", "projected": {"sources": [{"configMap": {"name": PAGES}}]}}
    deployment = _deployment(volume)
    patch = dvp.build_patch(deployment)
    assert _volume_sources(_apply(deployment, patch)) == [PAGES, SPEC]


def test_deployment_without_the_pages_volume_is_refused() -> None:
    with pytest.raises(dvp.PatchError):
        dvp.build_patch(_deployment({"name": "site", "configMap": {"name": "other"}}))


def test_command_line_reads_the_deployment_from_stdin() -> None:
    deployment = _deployment({"name": "site", "configMap": {"name": PAGES}})
    result = subprocess.run(
        [sys.executable, str(PATCH_SCRIPT)],
        input=json.dumps(deployment),
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)[0]["op"] == "replace"
    bad = subprocess.run(
        [sys.executable, str(PATCH_SCRIPT)],
        input="not json",
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad.returncode == 1 and "docs_volume_patch" in bad.stderr


@needs_private_ops
@needs_bash
def test_docs_dry_run_builds_both_configmaps_and_patches_the_volume(tmp_path: Path) -> None:
    out = _docs_dry_run_output(DEPLOY_SCRIPT, tmp_path)
    assert f"create configmap {SPEC} --from-file=openapi.json=" in out
    assert f"create configmap {PAGES} --from-file=index.html=" in out
    pages_line = next(
        line for line in out.splitlines() if f"get configmap {PAGES} >" in line
    )
    assert "openapi.json" not in pages_line  # the spec lives only in its own ConfigMap
    assert "patch deploy/sandfort-docs" in out
    assert out.index(f"create configmap {SPEC}") < out.index("patch deploy/sandfort-docs")
    assert "rollout restart deploy/sandfort-docs" in out
    assert "https://docs.sandfort.dev/index.html" in out
    assert "https://docs.sandfort.dev/openapi.json" in out


def _docs_dry_run_output(script: Path, root: Path) -> str:
    """Dry run of deploy_docs with the stub kubectl; no kubectl call may happen."""
    result = subprocess.run(
        [
            "bash",
            "-c",
            'source "$1"; DRY_RUN=1; BACKUP_DIR=/nonexistent; deploy_docs',
            "_",
            str(script),
        ],
        capture_output=True,
        text=True,
        check=False,
        env=sandboxed_env(root),
    )
    assert result.returncode == 0, result.stderr
    assert not (root / "kubectl-called").exists(), "a dry run called kubectl"
    return result.stdout


def _docs_build_line(script: Path, root: Path) -> str:
    """The build command that a dry run of deploy_docs prints."""
    out = _docs_dry_run_output(script, root)
    return next(line for line in out.splitlines() if "build_docs_site.py" in line)


@needs_private_ops
@needs_bash
def test_docs_deploy_builds_outside_the_tracked_tree(tmp_path: Path) -> None:
    # A build into site/docs rewrote the tracked release.html, so the next target's
    # clean-tree preflight refused to run (beta.85, 2026-11-26).
    out = _docs_dry_run_output(DEPLOY_SCRIPT, tmp_path)
    build = next(line for line in out.splitlines() if "build_docs_site.py" in line)
    match = re.search(r"--out '([^']+)'", build)
    assert match is not None, build
    built = match.group(1)
    assert "site/docs" not in built
    # Every published file and every live check reads the directory the build wrote.
    assert f"--from-file=index.html={built}/index.html" in out
    assert f"--from-file=openapi.json={built}/openapi.json" in out
    assert f"would wait for https://docs.sandfort.dev/llms.txt to serve {built}/llms.txt" in out
    assert "site/docs/" not in out


@needs_private_ops
@needs_bash
def test_docs_deploy_runs_without_a_virtualenv(tmp_path: Path) -> None:
    # The builder needs only the standard library; a fresh public clone has no .venv.
    (tmp_path / "deploy").mkdir()
    script = tmp_path / "deploy" / DEPLOY_SCRIPT.name
    shutil.copy(DEPLOY_SCRIPT, script)
    build = _docs_build_line(script, tmp_path)
    assert ".venv/bin/python" not in build
    assert "python3" in build


@needs_private_ops
def test_script_header_documents_the_split() -> None:
    header = DEPLOY_SCRIPT.read_text(encoding="utf-8").split("set -euo pipefail", 1)[0]
    for fragment in (PAGES, SPEC, "projected", "docs_volume_patch.py"):
        assert fragment in header, fragment


def test_operations_guide_documents_the_split() -> None:
    text = (ROOT / "docs" / "operations.md").read_text(encoding="utf-8")
    assert SPEC in text and "projected volume" in text
    flat = " ".join(text.split())
    sentence = flat[flat.index(f"`{SPEC}` holds") :].split(". ", 1)[0]
    for key in sorted(SPEC_KEYS):
        assert f"`{key}`" in sentence, (key, sentence)
    assert f"`{SPEC}` holds `openapi.json`." not in flat  # the split before round 63


@needs_private_ops
@needs_bash
def test_stub_kubectl_is_the_one_the_script_reaches(tmp_path: Path) -> None:
    result = subprocess.run(
        ["bash", "-c", 'source "$1"; kubectl get pods', "_", str(DEPLOY_SCRIPT)],
        capture_output=True,
        text=True,
        check=False,
        env=sandboxed_env(tmp_path),
    )
    assert result.returncode == STUB_EXIT, result.stderr
    assert (tmp_path / "kubectl-called").read_text(encoding="utf-8").strip() == "get pods"


@pytest.fixture(scope="module")
def dry_run(tmp_path_factory: pytest.TempPathFactory) -> str:
    if not DEPLOY_SCRIPT.is_file() or shutil.which("bash") is None:
        pytest.skip("private ops script or bash not present")
    return _docs_dry_run_output(DEPLOY_SCRIPT, tmp_path_factory.mktemp("docs-dry-run"))


@pytest.fixture(scope="module")
def built(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("docs-site")
    result = subprocess.run(
        [sys.executable, str(BUILD_SCRIPT), "--out", str(out)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return out


def _written_keys(out: str) -> dict[str, list[str]]:
    """Keys of each ConfigMap as the dry run would create it, in the order written."""
    keys: dict[str, list[str]] = {}
    for line in out.splitlines():
        match = CREATE.search(line)
        if match is None or match.group(1) not in (PAGES, SPEC):
            continue
        pairs = [kv.split("=", 1) for kv in match.group(2).split(" --from-file=")[1:]]
        assert all(Path(path).name == key for key, path in pairs), pairs
        keys[match.group(1)] = [key for key, _ in pairs]
    return keys


def _sizes(out: str, built: Path) -> dict[str, int]:
    return {
        name: sum((built / key).stat().st_size for key in keys)
        for name, keys in _written_keys(out).items()
    }


def test_second_configmap_is_written_before_the_pages_one(dry_run: str) -> None:
    # Kubernetes merges the sources of a projected volume in order and a later source overwrites
    # an earlier one (pkg/volume/projected/projected.go collectData, read on master 2026-12-07).
    # The live volume lists the pages ConfigMap, then the second one, with no items. Written
    # second first, a moved page is in both between the two writes and the second ConfigMap (the
    # later source, new content) wins. Written pages first, the page would be in neither.
    assert list(_written_keys(dry_run)) == [SPEC, PAGES]
    assert dry_run.index(f"create configmap {SPEC} ") < dry_run.index(f"create configmap {PAGES} ")


def test_docs_live_check_names_the_moved_page(dry_run: str) -> None:
    wanted = re.compile(
        r"would wait for https://docs\.sandfort\.dev/security\.html to serve \S+/security\.html$",
        re.M,
    )
    assert wanted.search(dry_run), "deploy_docs has no wait_live line for security.html"


def test_split_text_does_not_claim_a_shared_key_is_rejected() -> None:
    # A shared key is merged, the later source wins; nothing rejects it.
    texts = [(ROOT / "docs" / "operations.md").read_text(encoding="utf-8")]
    if DEPLOY_SCRIPT.is_file():
        texts.append(DEPLOY_SCRIPT.read_text(encoding="utf-8"))
    for text in texts:
        flat = " ".join(text.split()).lower()
        assert "kubelet rejects" not in flat
        assert "projected volume rejects" not in flat


def test_security_page_moved_to_the_second_configmap(dry_run: str) -> None:
    keys = _written_keys(dry_run)
    assert set(keys[SPEC]) == SPEC_KEYS
    assert "security.html" not in keys[PAGES]


def test_every_built_file_is_in_exactly_one_configmap(dry_run: str, built: Path) -> None:
    keys = _written_keys(dry_run)
    every = [*keys[PAGES], *keys[SPEC]]
    assert len(every) == len(set(every)), sorted(k for k in every if every.count(k) > 1)
    built_names = {p.name for p in built.iterdir() if p.is_file()} - {SPEC_SIDECAR}
    assert set(every) == built_names


def test_each_configmap_is_under_the_margin(dry_run: str, built: Path) -> None:
    for name, size in _sizes(dry_run, built).items():
        assert 0 < size < MARGIN_BYTES, f"{name} is {size} bytes, margin {MARGIN_BYTES}"


def test_pages_configmap_keeps_its_room_floor(dry_run: str, built: Path) -> None:
    room = MARGIN_BYTES - _sizes(dry_run, built)[PAGES]
    assert room >= PAGES_ROOM_FLOOR, f"only {room} bytes of room left in {PAGES}"


def test_second_configmap_keeps_its_room_floor(dry_run: str, built: Path) -> None:
    room = MARGIN_BYTES - _sizes(dry_run, built)[SPEC]
    assert room >= SPEC_ROOM_FLOOR, f"only {room} bytes of room left in {SPEC}"

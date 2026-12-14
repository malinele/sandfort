"""B280 against a real local daemon: a base image with ONBUILD triggers is never built from.

A trigger image is built locally from ``alpine:3.20`` (``ONBUILD RUN touch /pwned``) under a
``docker.io``-style name, so it passes a registry allowlist of ``docker.io``. The real
``build.start_build`` path must refuse a build from it before the daemon runs the trigger, and no
image may exist under the target tag afterwards. A control build from plain ``alpine:3.20``
succeeds. ``alpine:3.20`` is not pulled here: the test skips when it is not already present.
The builds run with ``network_mode="none"`` (no step needs a network), so the result does not
depend on the host's default bridge, and an unguarded trigger would still run and tag the image.
"""

import io
import uuid
from collections.abc import Iterator
from typing import Any

import pytest

from sandfort.drivers.docker import build, lanes
from sandfort.drivers.docker.client import make_client
from sandfort.drivers.errors import DriverError

pytestmark = pytest.mark.docker

docker = pytest.importorskip("docker")

ALPINE = "alpine:3.20"
REFUSAL = "image build failed: the base image declares ONBUILD triggers, which builds do not run"
BUILD_TIMEOUT_S = 120
BUILD_NETWORK = "none"


@pytest.fixture(autouse=True)
def default_lanes() -> Iterator[None]:
    """Fresh lanes: an earlier test may have closed the shared ones with its driver."""
    lanes.configure_thread_limit()
    yield
    lanes.configure_thread_limit()


@pytest.fixture(scope="module")
def client() -> Any:
    try:
        api_client = make_client()
        api_client.ping()
    except Exception as exc:
        pytest.skip(f"no reachable Docker daemon: {exc}")
    try:
        api_client.images.get(ALPINE)
    except docker.errors.ImageNotFound:
        pytest.skip(f"{ALPINE} is not present locally (pull it first)")
    return api_client


def _remove(client: Any, ref: str) -> None:
    try:
        client.images.remove(ref, force=True)
    except docker.errors.ImageNotFound:
        pass


@pytest.fixture
def trigger_image(client: Any) -> Iterator[str]:
    """A local ``docker.io``-style image whose config carries an ONBUILD trigger."""
    ref = f"docker.io/sandfort-test/onbuild-b280:{uuid.uuid4().hex[:12]}"
    dockerfile = f"FROM {ALPINE}\nONBUILD RUN touch /pwned\n".encode()
    client.images.build(
        fileobj=io.BytesIO(dockerfile), tag=ref, rm=True, forcerm=True, network_mode=BUILD_NETWORK
    )
    assert client.api.inspect_image(ref)["Config"]["OnBuild"] == ["RUN touch /pwned"]
    try:
        yield ref
    finally:
        _remove(client, ref)


@pytest.fixture
def target_tag(client: Any) -> Iterator[str]:
    tag = f"sandfort-test-b280-target:{uuid.uuid4().hex[:12]}"
    try:
        yield tag
    finally:
        _remove(client, tag)


async def _build(client: Any, base: str, tag: str) -> str:
    context = {"Dockerfile": f"FROM {base}\nRUN true\n".encode()}
    handle = await build.start_build(
        client,
        context,
        tag,
        cpu_millicores=1000,
        memory_mib=256,
        timeout_s=BUILD_TIMEOUT_S,
        network_mode=BUILD_NETWORK,
    )
    return await handle.result()


async def test_a_base_with_onbuild_triggers_is_refused_and_nothing_is_tagged(
    client: Any, trigger_image: str, target_tag: str
) -> None:
    with pytest.raises(DriverError) as caught:
        await _build(client, trigger_image, target_tag)
    assert str(caught.value) == REFUSAL
    with pytest.raises(docker.errors.ImageNotFound):
        client.images.get(target_tag)


async def test_a_plain_alpine_base_still_builds(client: Any, target_tag: str) -> None:
    digest = await _build(client, ALPINE, target_tag)
    assert digest.startswith("sha256:")
    assert client.api.inspect_image(target_tag)["Id"] == digest


@pytest.fixture
def clean_name(client: Any) -> Iterator[str]:
    """A ``docker.io``-style name that points at plain ``alpine:3.20`` (no ONBUILD)."""
    repository = "docker.io/sandfort-test/race-b280"
    tag = uuid.uuid4().hex[:12]
    assert client.images.get(ALPINE).tag(repository, tag)
    ref = f"{repository}:{tag}"
    try:
        yield ref
    finally:
        _remove(client, ref)


def _after_the_guard(monkeypatch: pytest.MonkeyPatch, act: Any) -> list[str | None]:
    """Run ``act`` right after the real guard returns, before the build opens; record its
    results so the test can see the guard ran and passed."""
    real_guard = build.ensure_base_without_triggers
    passed: list[str | None] = []

    async def guard_then_act(api_client: Any, base: str) -> str | None:
        checked = await real_guard(api_client, base)
        passed.append(checked)
        act()
        return checked

    monkeypatch.setattr(build, "ensure_base_without_triggers", guard_then_act)
    return passed


def _assert_no_trigger_ran(client: Any, tag: str) -> None:
    client.containers.run(
        tag, ["test", "!", "-e", "/pwned"], remove=True, network_mode=BUILD_NETWORK
    )


async def test_a_retag_to_a_trigger_image_after_the_check_does_not_run_the_trigger(
    client: Any,
    trigger_image: str,
    clean_name: str,
    target_tag: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """What a concurrent snapshot-register pull does: move the checked name to another image
    between the guard's inspect and the daemon resolving ``FROM``."""
    repository, tag = clean_name.rsplit(":", 1)
    trigger = client.images.get(trigger_image)
    passed = _after_the_guard(monkeypatch, lambda: trigger.tag(repository, tag))
    digest = await _build(client, clean_name, target_tag)
    assert client.api.inspect_image(clean_name)["Id"] == trigger.id  # the retag happened
    assert client.api.inspect_image(target_tag)["Id"] == digest
    _assert_no_trigger_ran(client, target_tag)
    assert passed == [client.images.get(ALPINE).id]


async def test_a_name_removed_after_the_check_is_not_pulled_again(
    client: Any, clean_name: str, target_tag: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With the name gone when ``FROM`` resolves, the daemon must not fetch a replacement: the
    build uses the checked image ID, which is still in the store under ``alpine:3.20``."""
    passed = _after_the_guard(monkeypatch, lambda: client.images.remove(clean_name))
    digest = await _build(client, clean_name, target_tag)
    assert passed == [client.images.get(ALPINE).id]
    with pytest.raises(docker.errors.ImageNotFound):
        client.images.get(clean_name)
    assert client.api.inspect_image(target_tag)["Id"] == digest

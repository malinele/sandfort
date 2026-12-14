"""B280: a build never runs the ONBUILD triggers of its base image.

The registry allowlist (B278) checks only the build spec's ``base_image`` string. A tenant could
push an image whose config carries ``ONBUILD COPY --from=10.0.0.5:5000/x /a /b`` to an allowed
registry and build from it: the classic builder runs the trigger right after ``FROM`` and pulls
the ``--from`` image from any host, which reopens the blind SSRF oracle.

``build.start_build`` therefore makes the base image present first (inspect, and pull only when
it is missing, the same freshness as the daemon's own pull-if-missing), refuses the build with a
fixed sentence when ``Config.OnBuild`` is non-empty, and opens the build ``FROM`` the inspected
image ID (not the name), so a retag or removal of the name after the check cannot change what
is built and the daemon has no name to pull.
These tests drive a fake docker-py client (no daemon needed).
"""

import tarfile
import threading
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from docker import errors

from sandfort.drivers.docker import build, build_base_guard, lanes
from sandfort.drivers.errors import DriverAccessDenied, DriverError, DriverNotFound
from test_docker_driver_unit import daemon_error

TAG = "sf-snap:b280"
BASE = "registry.example/team/base:1"
IMAGE_ID = "sha256:" + "b" * 64
TRIGGERS = ["COPY --from=10.0.0.5:5000/x /a /b", "RUN wget http://169.254.169.254/"]
REFUSAL = "image build failed: the base image declares ONBUILD triggers, which builds do not run"
ACCOUNT_ID = "123456789012"
ECR_DENIAL = (
    f"Head https://{ACCOUNT_ID}.dkr.ecr.eu-west-1.amazonaws.com/v2/team/base/manifests/1: "
    f"denied: User: arn:aws:sts::{ACCOUNT_ID}:assumed-role/sandfort-host/i-0abc is not "
    "authorized to perform: ecr:BatchGetImage"
)
PULL_DENIAL_404 = (
    "pull access denied for registry.example/team/base, repository does not exist or may "
    "require 'docker login': denied: requested access to the resource is denied"
)
INTERNAL_FAILURE = f"failed to register layer on host build-7.corp.internal for {ACCOUNT_ID}"
NOT_FOUND_SENTENCE = f"image build failed: no such image or snapshot: {BASE}"
REFUSED_SENTENCE = (
    f"image build failed: the registry refused to pull {BASE}; check the image name and "
    "the registry access"
)
DAEMON_SENTENCE = "image build failed: the Docker daemon could not complete the build"


@pytest.fixture(autouse=True)
def default_lanes() -> Iterator[None]:
    """Fresh lanes: an earlier test may have closed the shared ones with its driver."""
    lanes.configure_thread_limit()
    yield
    lanes.configure_thread_limit()


def image_attrs(on_build: Any) -> dict[str, Any]:
    return {"Id": IMAGE_ID, "Config": {"Cmd": ["/bin/sh"], "OnBuild": on_build}}


class FakeDocker:
    """A docker-py client double: ``api.inspect_image``, ``api.build`` and ``images.pull``.

    ``local`` maps the references present in the local store to their inspect attrs; a pull
    moves ``registry[ref]`` into ``local`` (or raises ``pull_error``). Every call is recorded in
    ``calls`` with the thread it ran on.
    """

    def __init__(
        self,
        *,
        local: dict[str, dict[str, Any]] | None = None,
        registry: dict[str, dict[str, Any]] | None = None,
        pull_error: Exception | None = None,
        inspect_error: Exception | None = None,
    ) -> None:
        self.local = dict(local or {})
        self.registry = dict(registry or {})
        self.pull_error = pull_error
        self.inspect_error = inspect_error
        self.calls: list[str] = []
        self.threads: list[threading.Thread] = []
        self.build_kwargs: dict[str, Any] | None = None
        self.api = self
        self.images = self

    def _record(self, name: str) -> None:
        self.calls.append(name)
        self.threads.append(threading.current_thread())

    def inspect_image(self, ref: str) -> dict[str, Any]:
        self._record(f"inspect:{ref}")
        if ref == TAG:
            return {"Id": IMAGE_ID}
        if self.inspect_error is not None:
            raise self.inspect_error
        if ref not in self.local:
            raise daemon_error(errors.ImageNotFound, 404, f"No such image: {ref}")
        return self.local[ref]

    def pull(self, ref: str) -> object:
        self._record(f"pull:{ref}")
        if self.pull_error is not None:
            raise self.pull_error
        self.local[ref] = self.registry[ref]
        return object()

    def build(self, **kwargs: Any) -> Iterator[Any]:
        self._record("build")
        self.build_kwargs = kwargs
        return iter([{"stream": f"Step 1/2 : FROM {BASE}\n"}, {"stream": "Successfully built\n"}])


async def run_build(fake: FakeDocker, base: str = BASE) -> tuple[list[str], Any]:
    """Start a build from ``base``; return the log lines and the digest or the raised error."""
    context = {"Dockerfile": f"FROM {base}\nRUN true\n".encode()}
    handle = await build.start_build(
        fake, context, TAG, cpu_millicores=1000, memory_mib=256, timeout_s=30
    )
    try:
        outcome: Any = await handle.result()
    except DriverError as exc:
        outcome = exc
    return [line async for line in handle.logs()], outcome


async def test_triggers_on_a_local_base_refuse_the_build_before_it_opens() -> None:
    fake = FakeDocker(local={BASE: image_attrs(TRIGGERS)})
    lines, outcome = await run_build(fake)
    assert type(outcome) is DriverError
    assert str(outcome) == REFUSAL
    assert outcome.ref == TAG
    assert lines == [REFUSAL]
    assert "build" not in fake.calls
    assert not any(call.startswith("pull:") for call in fake.calls)
    for text in (*lines, str(outcome)):
        assert "10.0.0.5" not in text
        assert "169.254" not in text


async def test_triggers_on_a_pulled_base_refuse_the_build_before_it_opens() -> None:
    fake = FakeDocker(registry={BASE: image_attrs(["RUN id"])})
    lines, outcome = await run_build(fake)
    assert str(outcome) == REFUSAL
    assert lines == [REFUSAL]
    assert fake.calls == [f"inspect:{BASE}", f"pull:{BASE}", f"inspect:{BASE}"]


async def test_a_clean_local_base_builds_with_pull_disabled_and_no_pull() -> None:
    fake = FakeDocker(local={BASE: image_attrs(None)})
    lines, outcome = await run_build(fake)
    assert outcome == IMAGE_ID
    assert lines == [f"Step 1/2 : FROM {BASE}", "Successfully built"]
    assert fake.calls == [f"inspect:{BASE}", "build", f"inspect:{TAG}"]
    assert fake.build_kwargs is not None
    assert fake.build_kwargs["pull"] is False


async def test_a_missing_base_is_pulled_once_then_built_without_a_second_pull() -> None:
    fake = FakeDocker(registry={BASE: image_attrs([])})
    _, outcome = await run_build(fake)
    assert outcome == IMAGE_ID
    assert fake.calls == [
        f"inspect:{BASE}",
        f"pull:{BASE}",
        f"inspect:{BASE}",
        "build",
        f"inspect:{TAG}",
    ]
    assert fake.build_kwargs is not None
    assert fake.build_kwargs["pull"] is False


async def test_docker_calls_of_the_guard_run_off_the_event_loop_thread() -> None:
    fake = FakeDocker(registry={BASE: image_attrs(None)})
    await run_build(fake)
    loop_thread = threading.current_thread()
    assert fake.threads
    assert all(thread is not loop_thread for thread in fake.threads)


PULL_FAILURES = [
    pytest.param(errors.NotFound, 404, PULL_DENIAL_404, DriverNotFound, NOT_FOUND_SENTENCE,
                 id="404-pull-denial"),
    pytest.param(errors.APIError, 500, ECR_DENIAL, DriverAccessDenied, REFUSED_SENTENCE,
                 id="ecr-denial"),
    pytest.param(errors.APIError, 500, INTERNAL_FAILURE, DriverError, DAEMON_SENTENCE,
                 id="unclassified"),
]  # fmt: skip


@pytest.mark.parametrize(("cls", "status", "text", "kind", "sentence"), PULL_FAILURES)
async def test_a_failed_base_pull_keeps_the_classified_build_error(
    cls: type[Exception], status: int, text: str, kind: type[DriverError], sentence: str
) -> None:
    fake = FakeDocker(pull_error=daemon_error(cls, status, text))
    lines, outcome = await run_build(fake)
    assert type(outcome) is kind
    assert str(outcome) == sentence
    assert outcome.ref == TAG
    assert lines == [sentence]
    assert "build" not in fake.calls
    for text_seen in (*lines, str(outcome)):
        assert ACCOUNT_ID not in text_seen
        assert "arn:" not in text_seen
        assert "corp.internal" not in text_seen


async def test_an_inspect_error_on_the_base_ends_the_build_with_the_fixed_sentence() -> None:
    fake = FakeDocker(inspect_error=daemon_error(errors.APIError, 500, INTERNAL_FAILURE))
    lines, outcome = await run_build(fake)
    assert type(outcome) is DriverError
    assert str(outcome) == DAEMON_SENTENCE
    assert lines == [DAEMON_SENTENCE]
    assert fake.calls == [f"inspect:{BASE}"]
    assert "corp.internal" not in str(outcome)


async def test_a_base_that_stays_missing_after_the_pull_is_not_found() -> None:
    fake = FakeDocker(registry={BASE: image_attrs(None)})

    def pull_nothing(ref: str) -> object:
        fake.calls.append(f"pull:{ref}")
        return object()

    fake.pull = pull_nothing  # type: ignore[method-assign]
    _, outcome = await run_build(fake)
    assert type(outcome) is DriverNotFound
    assert str(outcome) == NOT_FOUND_SENTENCE
    assert "build" not in fake.calls


async def test_a_scratch_base_needs_no_inspect() -> None:
    fake = FakeDocker()
    _, outcome = await run_build(fake, base="scratch")
    assert outcome == IMAGE_ID
    assert fake.calls == ["build", f"inspect:{TAG}"]


@pytest.mark.parametrize(
    ("attrs", "expected"),
    [
        ({"Id": IMAGE_ID}, False),
        ({"Id": IMAGE_ID, "Config": None}, False),
        (image_attrs(None), False),
        (image_attrs([]), False),
        (image_attrs(["RUN id"]), True),
        (image_attrs("RUN id"), True),  # a malformed non-empty value fails closed
    ],
)
def test_has_onbuild_triggers_reads_config_onbuild(attrs: dict[str, Any], expected: bool) -> None:
    assert build_base_guard.has_onbuild_triggers(attrs) is expected


# -- the build is pinned to the image the guard checked (B280 review) --------------------------

BASE_ID = "sha256:" + "c" * 64
SWAPPED_ID = "sha256:" + "d" * 64


def sent_dockerfile(fake: FakeDocker) -> str:
    """The Dockerfile inside the tar the fake build call received."""
    assert fake.build_kwargs is not None
    with tarfile.open(fileobj=fake.build_kwargs["fileobj"]) as archive:
        member = archive.extractfile("Dockerfile")
        assert member is not None
        return member.read().decode()


def clean_base(image_id: str = BASE_ID) -> dict[str, Any]:
    return {"Id": image_id, "Config": {"Cmd": ["/bin/sh"], "OnBuild": None}}


async def test_the_build_names_the_checked_image_id_not_the_reference() -> None:
    fake = FakeDocker(local={BASE: clean_base()})
    _, outcome = await run_build(fake)
    assert outcome == IMAGE_ID
    assert sent_dockerfile(fake) == f"FROM {BASE_ID}\nRUN true\n"


async def test_a_retag_after_the_check_does_not_change_what_is_built() -> None:
    """A concurrent snapshot-register pull moves BASE to a trigger image after the guard's
    inspect; the build still opens FROM the checked ID, so the swapped image is never used."""
    fake = FakeDocker(local={BASE: clean_base()})
    real_inspect = fake.inspect_image

    def inspect_then_retag(ref: str) -> dict[str, Any]:
        attrs = real_inspect(ref)
        if ref == BASE:
            fake.local[BASE] = {"Id": SWAPPED_ID, "Config": {"OnBuild": TRIGGERS}}
        return attrs

    fake.inspect_image = inspect_then_retag  # type: ignore[method-assign]
    _, outcome = await run_build(fake)
    assert outcome == IMAGE_ID
    dockerfile = sent_dockerfile(fake)
    assert dockerfile.splitlines()[0] == f"FROM {BASE_ID}"
    assert BASE not in dockerfile
    assert SWAPPED_ID not in dockerfile


@pytest.mark.parametrize(
    "bad_id",
    [
        None,
        "",
        "not-a-digest",
        "sha512:" + "c" * 128,
        f"sha256:{'c' * 64}\nONBUILD COPY --from=10.0.0.5:5000/x /a /b",
        f"sha256:{'c' * 64} AS x",
    ],
)
async def test_a_base_without_a_content_id_is_refused_before_the_build_opens(
    bad_id: str | None,
) -> None:
    fake = FakeDocker(local={BASE: {"Id": bad_id, "Config": {"OnBuild": None}}})
    lines, outcome = await run_build(fake)
    assert type(outcome) is DriverError
    assert str(outcome) == DAEMON_SENTENCE
    assert lines == [DAEMON_SENTENCE]
    assert "build" not in fake.calls


async def test_the_guard_returns_the_inspected_id() -> None:
    fake = FakeDocker(local={BASE: clean_base()})
    assert await build_base_guard.ensure_base_without_triggers(fake, BASE) == BASE_ID
    assert await build_base_guard.ensure_base_without_triggers(fake, "scratch") is None


@pytest.mark.parametrize(
    ("dockerfile", "expected"),
    [
        (f"FROM {BASE}\nRUN true\n", f"FROM {BASE_ID}\nRUN true\n"),
        (
            f"# a comment\nfrom --platform=linux/amd64 {BASE} AS base\nFROM {BASE}\n",
            f"# a comment\nfrom --platform=linux/amd64 {BASE_ID} AS base\nFROM {BASE}\n",
        ),
    ],
)
def test_pin_base_image_rewrites_only_the_first_from_image(dockerfile: str, expected: str) -> None:
    context = {"Dockerfile": dockerfile.encode(), "ctx-0000": b"FROM other\n"}
    pinned = build.pin_base_image(context, BASE_ID)
    assert pinned["Dockerfile"] == expected.encode()
    assert pinned["ctx-0000"] == b"FROM other\n"
    assert context["Dockerfile"] == dockerfile.encode()  # the input is not mutated


async def test_a_client_that_cannot_inspect_never_reaches_the_build() -> None:
    """Fail closed (integrator, round 126): no ``inspect_image`` means no build, never a skip."""
    opened: list[str] = []

    def record_build(**_: Any) -> Iterator[Any]:
        opened.append("build")
        return iter([])

    client = SimpleNamespace(api=SimpleNamespace(build=record_build))
    context = {"Dockerfile": f"FROM {BASE}\nRUN true\n".encode()}
    handle = await build.start_build(
        client, context, TAG, cpu_millicores=1000, memory_mib=256, timeout_s=30
    )
    with pytest.raises(AttributeError):
        await handle.result()
    assert opened == []

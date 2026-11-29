"""B14: what bounds a fork loop on each isolation tier, against a real local daemon.

The driver passes ``pids_limit=512`` for ``container`` and ``microvm``, and 1536 plus an
``nproc`` ulimit of 512 for ``gvisor``. These tests run one fork loop through
``docker exec`` in a container built by ``build_host_config`` exactly as the driver builds it
(1 CPU, 512 MiB unless stated, no swap, ``block_all``) and pin what bounds it per tier, as
measured on the beta VM on 2026-11-26 and 2026-11-27 (``docs/isolation-tiers.md``, "Process
limits per tier"). ``gvisor`` and
``microvm`` skip without ``runsc`` or ``kata``. The containers carry no ``sandfort.managed``
label, so the reconciler never adopts them.

Round 109 (client report 2026-11-29): the loop also prints the cgroup v1 ``pids.max`` and
``ulimit -u``, and two ``gvisor`` cases run a full bash fork bomb and a python ``os.fork`` loop at
512 MiB. They record what stopped each (``EAGAIN``, ``ENOMEM`` or the sandbox itself) and that
the host stayed responsive. To run them on the beta VM::

    .venv/bin/python -m pytest -m docker -s -q \\
        tests/test_docker_process_cap_tiers_b14.py -k "bomb or python_fork or v1_path"
"""

import re
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

import pytest

from sandfort.config import Settings
from sandfort.domain.resources import ResourceSpec
from sandfort.domain.sandbox import NetworkPolicy
from sandfort.drivers.base import SandboxSpec
from sandfort.drivers.docker.client import make_client
from sandfort.drivers.docker.hardening import PIDS_LIMIT, build_host_config, options_from_settings

pytestmark = pytest.mark.docker

docker = pytest.importorskip("docker")

IMAGE = "alpine:3.20"
BOMB_IMAGE = "python:3.12-slim"
TIER_MAP = (("container", "runc"), ("gvisor", "runsc"), ("microvm", "kata"))
HOLDERS = 1500
HOLD_S = 120
MEMORY_MIB = 512
SLACK = 16
TEST_TIMEOUT_S = 300
V1_HOLDERS = 5
BOMB_OBSERVE_S = 20
HOST_RESPONSIVE_S = 20
STOPPERS = frozenset({"EAGAIN", "ENOMEM", "stopped"})
EAGAIN_TEXT = "Resource temporarily unavailable"
# $! stays unchanged when a fork fails and the shell goes on, so the loop stops there; SLACK
# covers tini, the keepalive and the exec shell, which share pids.max with the children.


def build_loop(holders: int) -> str:
    """The fork loop script; its first output line is the cgroup v2 ``pids.max``."""
    return (
        "cat /sys/fs/cgroup/pids.max 2>&1 | head -n 1; "
        "echo v1_pids_max=$(cat /sys/fs/cgroup/pids/pids.max 2>&1 | head -n 1); "
        "echo ulimit_u=$(ulimit -u); last=; i=0; "
        f"while [ $i -lt {holders} ]; do sleep {HOLD_S} >/dev/null 2>&1 & "
        'if [ "$!" = "$last" ]; then echo fork_failed; break; fi; '
        "last=$!; i=$((i + 1)); echo n=$i; done; echo loop_done"
    )


LOOP = build_loop(HOLDERS)
# A full bash fork bomb. Its stderr (the "fork: retry" lines) goes through head into a file, and
# the exec shell waits on a fifo with a read timeout and counts with builtins only, because a
# full process cap leaves no room for a forked grep.
BASH_BOMB = (
    "mkfifo /tmp/hold; exec 3<>/tmp/hold; "
    "{ bash -c ':(){ :|:& };:' 2>&1 >/dev/null | head -c 65536 >/tmp/bomb.out; } "
    ">/dev/null 2>&1 & "
    f"read -r -t {BOMB_OBSERVE_S} -u 3 _; e=0; m=0; "
    'while IFS= read -r line; do case "$line" in '
    "*'Resource temporarily unavailable'*) e=$((e + 1));; "
    "*'Cannot allocate memory'*) m=$((m + 1));; esac; done </tmp/bomb.out; "
    "echo eagain_lines=$e; echo enomem_lines=$m; echo observe_done"
)
# A python os.fork loop. Children close stdio so the exec stream can end while they sleep.
PYTHON_FORK = f"""
import errno, os, time
forked = 0
stopped_by = "none"
try:
    while forked < {HOLDERS}:
        if os.fork() == 0:
            for fd in (0, 1, 2):
                os.close(fd)
            time.sleep({HOLD_S})
            os._exit(0)
        forked += 1
except OSError as exc:
    stopped_by = errno.errorcode.get(exc.errno or 0, str(exc.errno))
print("forked=%d" % forked, flush=True)
print("stopped_by=" + stopped_by, flush=True)
"""
SPAWNED = re.compile(r"^n=(\d+)$", re.MULTILINE)
ULIMIT = re.compile(r"^ulimit_u=(\S*)$", re.MULTILINE)
V1_PIDS_MAX = re.compile(r"^v1_pids_max=(.*)$", re.MULTILINE)
EAGAIN_LINES = re.compile(r"^eagain_lines=(\d+)$", re.MULTILINE)
ENOMEM_LINES = re.compile(r"^enomem_lines=(\d+)$", re.MULTILINE)
STOPPED_BY = re.compile(r"^stopped_by=(\S+)$", re.MULTILINE)


@dataclass(frozen=True)
class LoopResult:
    output: str
    first_line: str
    ulimit_u: str
    v1_pids_max: str
    spawned: int
    eagain: bool
    exec_error: bool
    still_running: bool


@pytest.fixture(scope="module")
def client() -> Any:
    try:
        docker_client = make_client()
        docker_client.ping()
    except Exception as exc:
        pytest.skip(f"no reachable Docker daemon: {exc}")
    try:
        docker_client.images.get(IMAGE)
    except docker.errors.ImageNotFound:
        try:
            docker_client.images.pull(IMAGE)
        except Exception as exc:
            pytest.skip(f"cannot pull {IMAGE}: {exc}")
    return docker_client


def runtimes(client: Any) -> set[str]:
    return set(client.info().get("Runtimes", {}))


def require_runtime(client: Any, name: str) -> None:
    if name not in runtimes(client):
        pytest.skip(f"the daemon has no {name} runtime")


def spec(tier: str, memory_mib: int = MEMORY_MIB, image: str = IMAGE) -> SandboxSpec:
    suffix = uuid.uuid4().hex[:8]
    return SandboxSpec(
        sandbox_id=f"sbx_b14_{suffix}",
        org_id="org_b14",
        name=f"b14-{tier}-{suffix}",
        image=image,
        resources=ResourceSpec(cpu_millicores=1000, memory_mib=memory_mib, disk_gib=1),
        network=NetworkPolicy(block_all=True),
        isolation=tier,
    )


def read_stream(stream: Any) -> tuple[str, bool]:
    chunks: list[bytes] = []
    errored = False
    try:
        for chunk in stream:
            chunks.append(chunk)
    except Exception:
        # A dying sandbox or VM can break the exec stream; keep what arrived.
        errored = True
    return b"".join(chunks).decode("utf-8", "replace"), errored


def parse(output: str, exec_error: bool, still_running: bool) -> LoopResult:
    lines = output.strip().splitlines()
    counts = [int(match) for match in SPAWNED.findall(output)]
    ulimit = ULIMIT.search(output)
    v1 = V1_PIDS_MAX.search(output)
    return LoopResult(
        output=output,
        first_line=lines[0].strip() if lines else "",
        ulimit_u=ulimit.group(1) if ulimit else "",
        v1_pids_max=v1.group(1).strip() if v1 else "",
        spawned=max(counts, default=0),
        eagain=EAGAIN_TEXT in output,
        exec_error=exec_error,
        still_running=still_running,
    )


def ensure_image(client: Any, image: str) -> None:
    try:
        client.images.get(image)
    except docker.errors.ImageNotFound:
        try:
            client.images.pull(image)
        except Exception as exc:
            pytest.skip(f"cannot pull {image}: {exc}")


@contextmanager
def sandbox_container(
    client: Any, tier: str, memory_mib: int = MEMORY_MIB, image: str = IMAGE
) -> Iterator[Any]:
    """A started container built as the driver builds it for ``tier``; removed on exit."""
    sandbox = spec(tier, memory_mib, image)
    settings = Settings(isolation_runtimes=TIER_MAP)
    kwargs = build_host_config(sandbox, settings, options_from_settings(settings))
    container = client.containers.create(image, ["sleep", "600"], name=sandbox.name, **kwargs)
    try:
        container.start()
        yield container
    finally:
        container.remove(force=True)


def run_loop(
    client: Any, tier: str, memory_mib: int = MEMORY_MIB, holders: int = HOLDERS
) -> LoopResult:
    """Run the fork loop in a container built as the driver builds it for ``tier``."""
    with sandbox_container(client, tier, memory_mib) as container:
        result = container.exec_run(["sh", "-c", build_loop(holders)], stream=True)
        output, errored = read_stream(result.output)
        container.reload()
        return parse(output, errored, container.status == "running")


@dataclass(frozen=True)
class BombResult:
    output: str
    stopper: str
    host_responsive: bool
    host_check_s: float


def stopper_of(output: str, exec_error: bool, still_running: bool) -> str:
    """What ended the fork storm: ``EAGAIN``, ``ENOMEM``, ``stopped`` or ``none``."""
    if exec_error or not still_running:
        return "stopped"
    named = STOPPED_BY.search(output)
    if named:
        return named.group(1)
    for pattern, name in ((EAGAIN_LINES, "EAGAIN"), (ENOMEM_LINES, "ENOMEM")):
        counted = pattern.search(output)
        if counted and int(counted.group(1)) > 0:
            return name
    return "none"


def host_check(client: Any) -> tuple[bool, float]:
    """Whether the daemon still answers a ping and a container list, and how long that took."""
    started = time.monotonic()
    try:
        responsive = bool(client.ping()) and isinstance(client.containers.list(), list)
    except Exception:
        responsive = False
    return responsive, time.monotonic() - started


def run_bomb(client: Any, tier: str, argv: list[str], memory_mib: int = MEMORY_MIB) -> BombResult:
    """Run a fork bomb in ``BOMB_IMAGE`` at ``memory_mib`` and record what stopped it."""
    with sandbox_container(client, tier, memory_mib, BOMB_IMAGE) as container:
        result = container.exec_run(argv, stream=True)
        output, errored = read_stream(result.output)
        container.reload()
        responsive, seconds = host_check(client)
        stopper = stopper_of(output, errored, container.status == "running")
        return BombResult(output, stopper, responsive, seconds)


def assert_nproc_cap(r: LoopResult) -> None:
    """The loop ended at the guest ``nproc`` cap and the sandbox kept running."""
    tail = r.output[-2000:]
    assert r.first_line != str(PIDS_LIMIT), tail
    assert r.ulimit_u == "512", tail
    assert r.eagain, tail
    assert PIDS_LIMIT - SLACK <= r.spawned < PIDS_LIMIT, tail
    assert r.still_running, tail


@pytest.mark.timeout(TEST_TIMEOUT_S)
def test_container_tier_caps_the_fork_loop_with_eagain_below_the_pids_limit(client: Any) -> None:
    require_runtime(client, "runc")

    r = run_loop(client, "container")

    tail = r.output[-2000:]
    assert r.first_line == str(PIDS_LIMIT), tail
    assert r.eagain, tail
    assert PIDS_LIMIT - SLACK <= r.spawned < PIDS_LIMIT, tail


@pytest.mark.timeout(TEST_TIMEOUT_S)
def test_gvisor_tier_nproc_caps_the_fork_loop_with_the_sandbox_alive(client: Any) -> None:
    """Pins the 2026-11-27 measurement: EAGAIN at 509 children with the sandbox alive.

    That is at the driver's 512 MiB. A failure means gVisor changed, so re-measure before
    editing the docs.
    """
    require_runtime(client, "runsc")

    r = run_loop(client, "gvisor")

    assert_nproc_cap(r)


@pytest.mark.timeout(TEST_TIMEOUT_S)
def test_gvisor_tier_cap_is_independent_of_the_memory_limit(client: Any) -> None:
    """At 2 GiB the memory limit cannot be what stops the loop, so the cap must be.

    The 2026-11-26 note said memory ended the loop. With the raised host pids limit and
    ``nproc`` the cap is the stopper at any size.
    """
    require_runtime(client, "runsc")

    r = run_loop(client, "gvisor", memory_mib=2048)

    assert_nproc_cap(r)


@pytest.mark.timeout(TEST_TIMEOUT_S)
def test_microvm_tier_guest_sees_pids_max_unbounded_and_passes_the_pids_limit(
    client: Any,
) -> None:
    """Kata clears the pids limit before the guest, so the loop passes 512 children.

    The VM may end during the loop, which ``read_stream`` tolerates. A failure means Kata
    started passing the pids limit through.
    """
    require_runtime(client, "kata")

    r = run_loop(client, "microvm")

    tail = r.output[-2000:]
    assert r.first_line != str(PIDS_LIMIT), tail
    assert r.spawned > PIDS_LIMIT, tail


@pytest.mark.timeout(TEST_TIMEOUT_S)
def test_gvisor_tier_reads_max_at_the_v1_path_and_512_for_ulimit(client: Any) -> None:
    """The client's 2026-11-29 reading: the v1 ``pids.max`` says ``max`` and ``ulimit -u`` 512.

    The cap exists but is not visible in a cgroup file inside gVisor. A failure means gVisor now
    shows the limit there, so update ``docs/isolation-tiers.md`` and the connect guide.
    """
    require_runtime(client, "runsc")

    r = run_loop(client, "gvisor", holders=V1_HOLDERS)

    tail = r.output[-2000:]
    assert r.v1_pids_max == "max", tail
    assert r.ulimit_u == "512", tail


def record_bomb(record_property: Any, name: str, r: BombResult) -> None:
    record_property("stopper", r.stopper)
    record_property("host_check_s", f"{r.host_check_s:.2f}")
    print(
        f"b14 {name}: stopper={r.stopper} host_responsive={r.host_responsive} "
        f"host_check_s={r.host_check_s:.2f}\n{r.output[-600:]}"
    )  # noqa: T201


@pytest.mark.timeout(TEST_TIMEOUT_S)
def test_gvisor_bash_fork_bomb_at_512_mib_is_stopped_and_the_host_stays_responsive(
    client: Any, record_property: Any
) -> None:
    """Records what stops a full bash fork bomb on gvisor at the default 512 MiB.

    The doc claim is "EAGAIN near the cap, ENOMEM or a stopped sandbox when memory runs out
    first". Any of the three passes, so the first run measures; ``-s`` prints the stopper.
    """
    require_runtime(client, "runsc")
    ensure_image(client, BOMB_IMAGE)

    r = run_bomb(client, "gvisor", ["bash", "-c", BASH_BOMB])

    assert r.stopper in STOPPERS, r.output[-2000:]
    assert r.host_responsive, f"daemon check took {r.host_check_s:.1f}s"
    assert r.host_check_s < HOST_RESPONSIVE_S
    record_bomb(record_property, "bash bomb", r)


@pytest.mark.timeout(TEST_TIMEOUT_S)
def test_gvisor_python_fork_loop_at_512_mib_is_stopped_and_the_host_stays_responsive(
    client: Any, record_property: Any
) -> None:
    """Records what stops a python ``os.fork`` loop on gvisor at the default 512 MiB."""
    require_runtime(client, "runsc")
    ensure_image(client, BOMB_IMAGE)

    r = run_bomb(client, "gvisor", ["python3", "-c", PYTHON_FORK])

    assert r.stopper in STOPPERS, r.output[-2000:]
    assert r.host_responsive, f"daemon check took {r.host_check_s:.1f}s"
    assert r.host_check_s < HOST_RESPONSIVE_S
    record_bomb(record_property, "python fork loop", r)

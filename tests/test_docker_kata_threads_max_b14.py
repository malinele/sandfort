"""B14 98c: does a Kata guest apply ``sysctl.kernel.threads-max`` from the kernel command line.

``deploy/kata-guest-limits.sh`` writes ``sysctl.kernel.threads-max=N`` into the ``kernel_params``
line of the Kata ``configuration.toml``. These docker-marked cases measure whether a microvm
guest then refuses fork with ``EAGAIN``. They skip without a ``kata`` runtime, which is every
host except the beta VM, and they reuse the helpers of ``test_docker_process_cap_tiers_b14``.

Set ``SANDFORT_KATA_THREADS_MAX`` to the value the script was applied with (the script default is
4096) to declare that the script is applied on the host. With the variable set, a guest that
reads another value is a failure, not a skip: the kernel parameter was not applied by the guest.
With the variable unset, a guest that does not read the default value skips, since nobody said
the script was applied.

A pass of the 2 GiB case says nothing about a default-size sandbox, so a second case runs the
same loop at the 512 MiB default (where the unbounded loop took the whole VM down on 2026-11-26)
and only records what stopped it. No text may claim a guest process cap on ``microvm`` from the
2 GiB case alone.
"""

import os
from typing import Any

import pytest

import test_docker_process_cap_tiers_b14 as base

MEMORY_MIB, LoopResult = base.MEMORY_MIB, base.LoopResult
build_loop, parse, read_stream = base.build_loop, base.parse, base.read_stream
require_runtime, sandbox_container = base.require_runtime, base.sandbox_container
client = base.client  # the module-scoped fixture, found by name

pytestmark = pytest.mark.docker

THREADS_MAX_ENV = "SANDFORT_KATA_THREADS_MAX"
SCRIPT_DEFAULT_THREADS_MAX = 4096
KATA_CAP_MEMORY_MIB = 2048
KATA_CAP_EXTRA = 200
TEST_TIMEOUT_S = 300


def declared_threads_max() -> int | None:
    """The value the operator says the script was applied with, or None when not declared."""
    raw = os.environ.get(THREADS_MAX_ENV, "").strip()
    return int(raw) if raw else None


def expected_threads_max() -> int:
    return declared_threads_max() or SCRIPT_DEFAULT_THREADS_MAX


def require_applied_guest_cap(container: Any) -> int:
    """The expected cap. Skips when not declared and not seen, fails when declared and not seen."""
    cap = expected_threads_max()
    guest = container.exec_run(["cat", "/proc/sys/kernel/threads-max"]).output
    read = guest.decode("utf-8", "replace").strip()
    if read == str(cap):
        return cap
    if declared_threads_max() is None:
        pytest.skip(f"guest threads-max is {read}, not {cap}: the script is not declared applied")
    pytest.fail(
        f"kernel_params entry not applied by the guest (read {read}, expected {cap} "
        f"from {THREADS_MAX_ENV})"
    )


def run_loop(container: Any, cap: int) -> LoopResult:
    loop = build_loop(cap + KATA_CAP_EXTRA)
    output, errored = read_stream(container.exec_run(["sh", "-c", loop], stream=True).output)
    container.reload()
    return parse(output, errored, container.status == "running")


def outcome(r: LoopResult) -> str:
    stopper = "EAGAIN" if r.eagain else "no EAGAIN"
    vm = "VM running" if r.still_running else "VM stopped"
    return f"{stopper}, {vm}, spawned={r.spawned}"


@pytest.mark.timeout(TEST_TIMEOUT_S)
def test_microvm_tier_kata_threads_max_stops_the_fork_loop_with_eagain_and_the_vm_survives(
    client: Any,
) -> None:
    """T5 (B14 98c): with ``deploy/kata-guest-limits.sh`` applied the guest cap bounds the loop.

    The loop runs past the cap at 2 GiB so memory is not what ends it. The lower bound on
    ``spawned`` is a guess (the guest has threads of its own): re-measure before changing the
    docs. A pass covers 2 GiB only.
    """
    require_runtime(client, "kata")

    with sandbox_container(client, "microvm", KATA_CAP_MEMORY_MIB) as container:
        cap = require_applied_guest_cap(container)
        r = run_loop(container, cap)

    tail = r.output[-2000:]
    assert r.eagain, tail
    assert r.still_running, tail
    assert not r.exec_error, tail
    assert cap // 2 <= r.spawned < cap, tail


@pytest.mark.timeout(TEST_TIMEOUT_S)
def test_microvm_tier_kata_threads_max_at_the_default_512_mib_records_the_outcome(
    client: Any,
) -> None:
    """T5b (B14 98c): the same loop at the 512 MiB default, recording what ended it.

    Survival is not asserted, because the default-size VM may still die of memory before the
    cap. Something has to stop the loop: ``EAGAIN``, or the VM or the exec stream ending. Run
    with ``-s`` to see the recorded outcome.
    """
    require_runtime(client, "kata")

    with sandbox_container(client, "microvm", MEMORY_MIB) as container:
        cap = require_applied_guest_cap(container)
        r = run_loop(container, cap)

    print(f"kata threads-max {cap} at {MEMORY_MIB} MiB: {outcome(r)}")
    assert r.eagain or not r.still_running or r.exec_error, r.output[-2000:]

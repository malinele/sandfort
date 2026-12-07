"""The logic of the docker-marked Kata cases of ``test_docker_kata_threads_max_b14`` (B14 98c).

Those cases skip on every host without a kata runtime, so their own logic is checked here
against a fake daemon. Nothing here needs Docker.
"""

from __future__ import annotations

import importlib
from types import SimpleNamespace
from typing import Any

import pytest

T5_NAME = "test_microvm_tier_kata_threads_max_stops_the_fork_loop_with_eagain_and_the_vm_survives"
T5B_NAME = "test_microvm_tier_kata_threads_max_at_the_default_512_mib_records_the_outcome"
ENV = "SANDFORT_KATA_THREADS_MAX"
EAGAIN_LINE = "sh: can't fork: Resource temporarily unavailable\n"


class FakeContainer:
    def __init__(self, guest: str, loop_output: str, status: str) -> None:
        self.guest, self.loop_output, self.status = guest, loop_output, status
        self.removed = False

    def start(self) -> None: ...

    def reload(self) -> None: ...

    def remove(self, force: bool = False) -> None:
        self.removed = force

    def exec_run(self, argv: list[str], stream: bool = False) -> Any:
        if argv[0] == "cat":
            return SimpleNamespace(output=self.guest.encode())
        return SimpleNamespace(output=iter([self.loop_output.encode()]))


class FakeDaemon:
    def __init__(self, runtimes: tuple[str, ...], container: FakeContainer) -> None:
        self.runtimes, self.container = runtimes, container
        self.containers = SimpleNamespace(create=lambda *a, **kw: container)

    def info(self) -> dict[str, Any]:
        return {"Runtimes": {name: {} for name in self.runtimes}}


def counted(n: int, tail: str) -> str:
    return "".join(f"n={i}\n" for i in range(1, n + 1)) + tail


STOPPED_AT_CAP = counted(4050, EAGAIN_LINE + "fork_failed\nloop_done\n")


@pytest.fixture
def case() -> Any:
    pytest.importorskip("docker")
    return importlib.import_module("test_docker_kata_threads_max_b14")


@pytest.fixture(autouse=True)
def undeclared(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(ENV, raising=False)


def daemon_with(
    guest: str = "4096",
    out: str = STOPPED_AT_CAP,
    status: str = "running",
    runtimes: tuple[str, ...] = ("kata",),
) -> FakeDaemon:
    return FakeDaemon(runtimes, FakeContainer(guest, out, status))


def run(case: Any, name: str, daemon: FakeDaemon) -> None:
    getattr(case, name)(daemon)


def run_expecting_failure(case: Any, name: str, daemon: FakeDaemon) -> str:
    """The message of ``pytest.fail``. A skip is turned into an assertion error here."""
    try:
        run(case, name, daemon)
    except pytest.fail.Exception as exc:
        return str(exc)
    except pytest.skip.Exception as exc:
        raise AssertionError(f"skipped, a failure was expected: {exc}") from exc
    raise AssertionError("neither failed nor skipped")


def test_t5_lives_in_its_own_module_not_in_the_cap_tiers_file(case: Any) -> None:
    other = importlib.import_module("test_docker_process_cap_tiers_b14")

    assert hasattr(case, T5_NAME)
    assert not hasattr(other, T5_NAME)
    assert len(open(other.__file__).read().splitlines()) < 400


def test_t5_passes_when_the_loop_stops_with_eagain_below_the_cap_and_the_vm_runs(case: Any) -> None:
    daemon = daemon_with()

    run(case, T5_NAME, daemon)

    assert daemon.container.removed


def test_t5_skips_without_a_kata_runtime(case: Any) -> None:
    with pytest.raises(pytest.skip.Exception):
        run(case, T5_NAME, daemon_with(runtimes=("runc", "runsc")))


def test_t5_skips_when_the_script_is_not_declared_applied_and_the_guest_value_differs(
    case: Any,
) -> None:
    daemon = daemon_with(guest="1048576")

    with pytest.raises(pytest.skip.Exception, match="not declared applied"):
        run(case, T5_NAME, daemon)
    assert daemon.container.removed


def test_t5_fails_when_the_script_is_declared_applied_and_the_guest_ignored_it(
    case: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(ENV, "4096")
    daemon = daemon_with(guest="1048576")

    message = run_expecting_failure(case, T5_NAME, daemon)

    assert "kernel_params entry not applied by the guest (read 1048576" in message
    assert daemon.container.removed


def test_t5_uses_the_declared_value_as_the_cap(case: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(ENV, "8192")

    run(case, T5_NAME, daemon_with(guest="8192", out=counted(8100, EAGAIN_LINE)))


@pytest.mark.parametrize(
    ("out", "status"),
    [
        (counted(4050, "loop_done\n"), "running"),
        (STOPPED_AT_CAP, "exited"),
        (counted(4300, EAGAIN_LINE), "running"),
        (counted(100, EAGAIN_LINE), "running"),
    ],
    ids=["no-eagain", "vm-died", "ran-past-the-cap", "stopped-far-below-the-cap"],
)
def test_t5_fails_when_the_cap_does_not_behave(case: Any, out: str, status: str) -> None:
    with pytest.raises(AssertionError):
        run(case, T5_NAME, daemon_with(out=out, status=status))


def test_t5b_records_an_eagain_stop_at_the_default_size(case: Any, capsys: Any) -> None:
    run(case, T5B_NAME, daemon_with())

    assert "at 512 MiB: EAGAIN, VM running" in capsys.readouterr().out


def test_t5b_accepts_a_vm_that_died_before_the_cap_without_failing(case: Any, capsys: Any) -> None:
    run(case, T5B_NAME, daemon_with(out=counted(1300, ""), status="exited"))

    assert "VM stopped" in capsys.readouterr().out


def test_t5b_fails_when_nothing_stopped_the_loop(case: Any) -> None:
    with pytest.raises(AssertionError):
        run(case, T5B_NAME, daemon_with(out=counted(4300, "loop_done\n")))


def test_t5b_skips_without_kata_and_fails_when_declared_but_not_applied(
    case: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(pytest.skip.Exception):
        run(case, T5B_NAME, daemon_with(runtimes=("runc",)))
    monkeypatch.setenv(ENV, "4096")
    assert "not applied by the guest" in run_expecting_failure(
        case, T5B_NAME, daemon_with(guest="1048576")
    )

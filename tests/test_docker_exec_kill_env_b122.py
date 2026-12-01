"""B122: the kill exec starts /bin/sh with a fixed env, never through the container PATH."""

import socket
from collections.abc import Iterator
from typing import Any

import pytest

from sandfort.drivers.base import ExecRequest
from sandfort.drivers.docker import exec as exec_module
from sandfort.drivers.docker.exec import exec_run
from sandfort.drivers.errors import DriverError

DOCKER_DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
LOADER_NAMES = ("LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT")


class RecordingApi:
    """Records every exec_create call with all of its keyword arguments."""

    def __init__(self, sock: socket.socket | None = None) -> None:
        self.sock = sock
        self.created: list[dict[str, Any]] = []

    def exec_create(self, container: str, **kwargs: Any) -> dict[str, str]:
        self.created.append(kwargs)
        return {"Id": f"exec{len(self.created)}"}

    def exec_start(self, exec_id: str, **kwargs: Any) -> Any:
        return self.sock if kwargs.get("socket") else b""

    def exec_inspect(self, exec_id: str) -> dict[str, Any]:
        return {"Running": False, "ExitCode": 137}


class RecordingClient:
    def __init__(self, api: RecordingApi) -> None:
        self.api = api


@pytest.fixture
def pair() -> Iterator[tuple[socket.socket, socket.socket]]:
    ours, theirs = socket.socketpair()
    try:
        yield ours, theirs
    finally:
        ours.close()
        theirs.close()


def kill_call(api: RecordingApi) -> dict[str, Any]:
    (call,) = [c for c in api.created if "kill" in c["cmd"][2]]
    return call


async def test_the_kill_exec_after_a_timeout_runs_absolute_sh_with_a_fixed_env(
    pair: tuple[socket.socket, socket.socket],
) -> None:
    ours, _theirs = pair
    api = RecordingApi(ours)
    request = ExecRequest(
        argv=["sleep", "600"],
        env={"PATH": "/tmp/planted", "LD_PRELOAD": "/tmp/x.so"},
        timeout_s=0.3,
    )

    await exec_run(RecordingClient(api), "ref", request)

    kill = kill_call(api)
    assert kill["cmd"][0] == "/bin/sh"
    assert kill["cmd"][1] == "-c"
    assert kill["cmd"][2] == exec_module._KILL_SCRIPT
    assert kill["cmd"][4] == api.created[0]["cmd"][4]  # same pid file
    environment = kill["environment"]
    assert environment["PATH"] == DOCKER_DEFAULT_PATH
    assert all(environment[name] == "" for name in LOADER_NAMES)


async def test_the_kill_exec_env_ignores_the_request_env(
    pair: tuple[socket.socket, socket.socket],
) -> None:
    ours, _theirs = pair
    api = RecordingApi(ours)
    request = ExecRequest(argv=["sleep", "600"], env={"LD_AUDIT": "/tmp/a.so"}, timeout_s=0.3)

    await exec_run(RecordingClient(api), "ref", request)

    assert kill_call(api)["environment"]["LD_AUDIT"] == ""


def test_the_kill_helper_sets_user_and_env_for_the_pty_close_path() -> None:
    api = RecordingApi()

    exec_module._kill_blocking(RecordingClient(api), "ref", "1000", "/tmp/.sf-exec-x.pid")

    (call,) = api.created
    assert call["cmd"] == ["/bin/sh", "-c", exec_module._KILL_SCRIPT, "sh", "/tmp/.sf-exec-x.pid"]
    assert call["user"] == "1000"
    assert call["environment"]["PATH"] == DOCKER_DEFAULT_PATH


def test_the_kill_helper_without_a_user_still_sets_the_env() -> None:
    api = RecordingApi()

    exec_module._kill_blocking(RecordingClient(api), "ref", None, "/tmp/.sf-exec-y.pid")

    (call,) = api.created
    assert "user" not in call
    assert call["environment"]["PATH"] == DOCKER_DEFAULT_PATH
    assert all(call["environment"][name] == "" for name in LOADER_NAMES)


class NoBinShApi(RecordingApi):
    """An image without /bin/sh: the daemon refuses to start an exec of that path."""

    def exec_start(self, exec_id: str, **kwargs: Any) -> Any:
        if self.created[-1]["cmd"][0] == "/bin/sh":
            raise DriverError("OCI runtime exec failed: /bin/sh: no such file")
        return b""


def test_an_image_without_bin_sh_gets_a_second_kill_try_with_sh_on_the_fixed_path() -> None:
    api = NoBinShApi()

    exec_module._kill_blocking(RecordingClient(api), "ref", "1000", "/tmp/.sf-exec-z.pid")

    assert [call["cmd"][0] for call in api.created] == ["/bin/sh", "sh"]
    second = api.created[1]
    assert second["cmd"][1:] == ["-c", exec_module._KILL_SCRIPT, "sh", "/tmp/.sf-exec-z.pid"]
    assert second["environment"]["PATH"] == DOCKER_DEFAULT_PATH
    assert second["user"] == "1000"


def test_a_kill_that_starts_on_bin_sh_is_not_tried_twice() -> None:
    api = RecordingApi()

    exec_module._kill_blocking(RecordingClient(api), "ref", None, "/tmp/.sf-exec-w.pid")

    assert len(api.created) == 1

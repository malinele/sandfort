"""Process, api and sandbox helpers of gate 12 (examples/gate12.py).

Kept apart so the gate itself stays short. Nothing here knows about TLS termination: the
helpers start and stop the two subprocesses, migrate the temporary database, register the
snapshot, create and destroy the sandbox and run one command in it.
"""

from __future__ import annotations

import os
import re
import shlex
import ssl
import subprocess
import sys
import time
from pathlib import Path
from typing import IO, Any

import httpx

HEALTH_TIMEOUT_S = 40.0
START_WAIT_S = 120.0
DESTROY_TIMEOUT_S = 90.0
EXEC_TIMEOUT_S = 60
STOP_TIMEOUT_S = 15
LOG_TAIL_LINES = 30
GONE_STATES = frozenset({"destroyed", "deleted"})
PREFIX = "GATE12"
STDERR_TAIL_LINES = 3
_USERINFO = re.compile(r"://[^/@\s]+@")


def check(condition: bool, message: str) -> None:
    """Fail the gate (non-zero exit) unless ``condition`` holds."""
    if not condition:
        raise SystemExit(f"{PREFIX} FAIL: {message}")


def step(message: str) -> None:
    print(f"CHECK {message}", flush=True)


def note(message: str) -> None:
    print(f"NOTE {message}", flush=True)


def wait_health(base: str, process: subprocess.Popen[bytes]) -> None:
    deadline = time.time() + HEALTH_TIMEOUT_S
    while time.time() < deadline:
        check(process.poll() is None, f"the server for {base} exited at startup")
        try:
            if httpx.get(f"{base}/healthz", timeout=2).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.3)
    raise SystemExit(f"{PREFIX} FAIL: {base} did not become healthy")


def provision(env: dict[str, str]) -> str:
    """Migrate and bootstrap in-process and return the platform key."""
    os.environ.update(env)
    from sandfort import admin_cli

    admin_cli.migrate()
    key = admin_cli.bootstrap("Gate12", "gate12")
    check(key.startswith("sf_"), "bootstrap did not return an sf_ key")
    return key


def upstream_roots(env: dict[str, str]) -> dict[str, str]:
    """``SSL_CERT_FILE`` for the proxy when this Python finds no default root bundle.

    The proxy checks the real host's certificate against the proxy host's default roots. A venv
    Python on macOS may have none, and then the certifi bundle is handed to the proxy subprocess
    only (an environment setting of this host, not a product change). An ``SSL_CERT_FILE``
    already set in the environment is kept.
    """
    if env.get("SSL_CERT_FILE"):
        return {}
    cafile = ssl.get_default_verify_paths().cafile
    if cafile and Path(cafile).is_file():
        return {}
    try:
        import certifi
    except ImportError:
        note("no default root bundle and no certifi: the upstream handshake may fail")
        return {}
    note("no default root bundle here: SSL_CERT_FILE=certifi bundle for the proxy only")
    return {"SSL_CERT_FILE": certifi.where()}


def spawn(
    env: dict[str, str], argv: list[str], log: IO[bytes], cwd: Path
) -> subprocess.Popen[bytes]:
    """Start ``argv`` with this interpreter in ``cwd``. stdout and stderr go to ``log``."""
    return subprocess.Popen(
        [sys.executable, *argv], cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT
    )


def stop(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=STOP_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def log_tail(path: Path) -> str:
    try:
        lines = path.read_text(errors="replace").splitlines()
    except OSError:
        return ""
    return "\n".join(lines[-LOG_TAIL_LINES:])


def register_snapshot(client: httpx.Client, image: str, name: str) -> str:
    """Register a public image as a snapshot and return its id."""
    registered = client.post("/v1/snapshots", json={"image": image, "name": name}, timeout=300)
    check(registered.status_code == 201, f"register -> {registered.status_code} {registered.text}")
    data = registered.json()["data"]
    check(data["state"] == "ready", f"snapshot is {data['state']!r}, not ready")
    return str(data["id"])


def create(client: httpx.Client, body: dict[str, Any]) -> str:
    """Create the sandbox and return its id. Waiting is apart, so a failed wait still cleans up."""
    created = client.post("/v1/sandboxes", json=body)
    check(created.status_code in (200, 201, 202), f"create -> {created.status_code} {created.text}")
    return str(created.json()["data"]["id"])


def wait_started(client: httpx.Client, sandbox_id: str) -> None:
    deadline = time.time() + START_WAIT_S
    state = "unknown"
    while time.time() < deadline:
        polled = client.get(f"/v1/sandboxes/{sandbox_id}")
        check(polled.status_code == 200, f"poll {sandbox_id} -> {polled.status_code}")
        state = str(polled.json()["data"]["state"])
        if state == "started":
            return
        check(state not in ("error", "start_failed"), f"sandbox {sandbox_id} is {state!r}")
        time.sleep(0.5)
    raise SystemExit(f"{PREFIX} FAIL: sandbox {sandbox_id} is {state!r}, not started")


def destroy(client: httpx.Client, sandbox_id: str) -> None:
    """Delete the sandbox and wait until it is gone."""
    client.delete(f"/v1/sandboxes/{sandbox_id}")
    deadline = time.time() + DESTROY_TIMEOUT_S
    while time.time() < deadline:
        response = client.get(f"/v1/sandboxes/{sandbox_id}")
        if response.status_code == 404:
            return
        if response.status_code == 200 and response.json()["data"]["state"] in GONE_STATES:
            return
        time.sleep(0.5)
    raise SystemExit(f"{PREFIX} FAIL: sandbox {sandbox_id} was not destroyed in time")


def release(client: httpx.Client, sandbox_id: str, failure: BaseException | None) -> None:
    """Destroy the sandbox without hiding an earlier step failure.

    When a step already failed (``failure`` is set), a cleanup failure is printed as a note and
    the step failure keeps propagating, so the operator sees the real cause. With no earlier
    failure the cleanup failure is raised.
    """
    try:
        destroy(client, sandbox_id)
    except (SystemExit, httpx.HTTPError) as cleanup_error:
        if failure is None:
            raise
        note(f"cleanup also failed after the step failure: {cleanup_error}")


def run_exec(client: httpx.Client, sandbox_id: str, command: str) -> dict[str, Any]:
    body: dict[str, Any] = {"command": command, "timeout_s": EXEC_TIMEOUT_S}
    response = client.post(f"/v1/sandboxes/{sandbox_id}/toolbox/process/execute", json=body)
    check(response.status_code == 200, f"exec -> {response.status_code} {response.text}")
    result: dict[str, Any] = response.json()["data"]
    return result


def brief(result: dict[str, Any]) -> str:
    """The exit code and the last stderr lines of an exec, proxy credentials removed.

    ``curl -v`` echoes the proxy url, whose userinfo is the sandbox's egress token.
    """
    tail = str(result.get("stderr", "")).splitlines()[-STDERR_TAIL_LINES:]
    text = _USERINFO.sub("://<credential>@", " | ".join(tail))
    return f"exit {result.get('exit_code')}, stderr: {text!r}"


def curl_command(url: str, *extra: str) -> str:
    """curl through the injected proxy variables, no ``-k``. The last stdout line holds the status.

    ``%{http_code}`` is the answer inside the tunnel, ``%{http_connect}`` the proxy's answer to
    the CONNECT. The body is printed before them.
    """
    argv = ["curl", "-sS", "--max-time", "25", *extra, "-w", r"\n%{http_code} %{http_connect}", url]
    return " ".join(shlex.quote(part) for part in argv)


def curl_codes(result: dict[str, Any]) -> tuple[str, str, str]:
    """``(http_code, http_connect, body)`` of a ``curl_command`` result."""
    body, _, last = str(result["stdout"]).rpartition("\n")
    codes = last.split()
    check(len(codes) == 2, f"curl printed no status line: {brief(result)}")
    return codes[0], codes[1], body

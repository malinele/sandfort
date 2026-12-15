"""Gate 12: egress TLS termination (B13 phase 1h), end to end on a local Docker daemon.

This is the local rehearsal before ``SANDFORT_EGRESS_TLS_SECRET`` is set on a deployed proxy.
The egress proxy and one server process (role ``all``) run as subprocesses, both with
``SANDFORT_EGRESS_TLS_SECRET`` and ``SANDFORT_EGRESS_SECRET`` set (two random values made per
run, never stored). The proxy reads policies from the server's v2 policy route. A sandbox on the
``container`` tier, from ``python:3.12`` (it ships curl), is created with
``egress_allowlist: ["example.com"]`` and one ``egress_tls`` rule for ``example.com``
(``methods: ["GET"]``, ``path_prefixes: ["/allowed"]``). Then:

1. the per-sandbox CA files are in ``/etc/sandfort``, curl points at the bundle, and a curl
   without ``-k`` completes the handshake with a leaf whose issuer names the sandbox. The same
   curl with only the image's own bundle fails, so the leaf came from the proxy.
2. a GET under ``/allowed`` reaches example.com through the bridge (the body is the upstream's
   page, whatever status example.com gives for that path).
3. a POST (``http_method``) and a GET outside the prefix (``http_path``) get the bridge's 403
   with an empty body, and the proxy log names both ``http_rules`` reasons.
4. ``example.org``, not on the allowlist, is still refused at the CONNECT (403).

Run: .venv/bin/python examples/gate12.py
Requires a local Docker daemon with ``python:3.12`` available and OUTBOUND INTERNET access: the
proxy dials the real example.com, because it refuses loopback, link-local and RFC 1918 targets
and checks the upstream certificate against the proxy host's default roots only, so a local TLS
upstream cannot stand in. When this Python finds no default root bundle (a venv Python on macOS
can lack one), ``SSL_CERT_FILE`` is set to the certifi bundle for the proxy subprocess only. That
is a setting of the host running the gate, not of the product.

Ports: ``GATE12_API_PORT`` (default 4207) and ``GATE12_PROXY_PORT`` (default 4208). Sandboxes
reach the proxy at ``GATE12_PROXY_HOST`` when set, else ``host.docker.internal`` everywhere but
Linux, where the ``sf-egress-net`` gateway is used. On a Linux host where ``deploy/host-setup.sh``
has been applied, the host guard lets sandboxes reach only the configured proxy port (normally
3128), so set ``GATE12_PROXY_PORT`` to that port and stop the deployed egress proxy while the gate
runs. Any other port is refused by the host guard (no route to host). A fresh temporary sqlite
database is migrated and bootstrapped in-process. One line per step, a non-zero exit on any failure, and the
processes, the sandbox and the database are removed on every path. The deploy rule that keeps the
secret off a deployed proxy until phase 1h is about deployments, and these are throwaway processes.
"""

from __future__ import annotations

import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
from gate12_support import (
    brief,
    check,
    create,
    curl_codes,
    curl_command,
    log_tail,
    note,
    provision,
    register_snapshot,
    release,
    run_exec,
    spawn,
    step,
    stop,
    upstream_roots,
    wait_health,
    wait_started,
)

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "src"))

API_PORT = int(os.environ.get("GATE12_API_PORT", "4207"))
PROXY_PORT = int(os.environ.get("GATE12_PROXY_PORT", "4208"))
API = f"http://127.0.0.1:{API_PORT}"
IMAGE = "python:3.12"
SNAPSHOT_NAME = "gate12-python"
HOST = "example.com"
DENIED_HOST = "example.org"
ALLOWED_URL = f"https://{HOST}/allowed/page"
OUTSIDE_URL = f"https://{HOST}/denied"
TLS_RULE = {"host": HOST, "methods": ["GET"], "path_prefixes": ["/allowed"]}
BUNDLE = "/etc/sandfort/ca-bundle.pem"
CA_FILE = "/etc/sandfort/egress-ca.pem"
IMAGE_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"
UPSTREAM_MARK = "Example Domain"  # in example.com's pages, its 404 page included
LOG_WAIT_S = 5.0
SECRET_BYTES = 48


def proxy_host() -> str:
    """The name or address sandboxes use to reach the host-run proxy (see the docstring)."""
    configured = os.environ.get("GATE12_PROXY_HOST", "").strip()
    if configured:
        return configured
    if sys.platform != "linux":
        return "host.docker.internal"
    import asyncio

    from sandfort.drivers.docker.client import make_client
    from sandfort.drivers.docker.egress_probe import gateway_of
    from sandfort.drivers.docker.networks import EGRESS_NETWORK_NAME, ensure_network

    client = make_client()
    try:
        asyncio.run(ensure_network(client, EGRESS_NETWORK_NAME))
        address = gateway_of(client.networks.get(EGRESS_NETWORK_NAME).attrs)
    finally:
        client.close()
    check(address is not None, "the egress network reports no gateway address")
    return str(address)


def wait_log(path: Path, needle: str) -> None:
    deadline = time.time() + LOG_WAIT_S
    while needle not in path.read_text(errors="replace"):
        check(time.time() < deadline, f"the proxy log never named {needle!r}")
        time.sleep(0.2)


def check_trust(client: httpx.Client, sandbox_id: str) -> None:
    probe = f'test -s {BUNDLE} && test -s {CA_FILE} && printf %s "$CURL_CA_BUNDLE"'
    files = run_exec(client, sandbox_id, probe)
    check(files["exit_code"] == 0, f"the CA files are missing in the sandbox: {brief(files)}")
    check(files["stdout"] == BUNDLE, f"CURL_CA_BUNDLE is {files['stdout']!r}, not {BUNDLE}")
    verbose = run_exec(client, sandbox_id, curl_command(ALLOWED_URL, "-v", "-o", "/dev/null"))
    issuer = [line for line in str(verbose["stderr"]).splitlines() if "issuer:" in line]
    shown = issuer[0].strip() if issuer else "no issuer line"
    print(f"  curl without -k: exit {verbose['exit_code']}, {shown}")
    check(verbose["exit_code"] == 0, f"curl did not trust the sandbox CA: {brief(verbose)}")
    check(any(sandbox_id in line for line in issuer), "the leaf issuer does not name the sandbox")
    plain = run_exec(client, sandbox_id, curl_command(ALLOWED_URL, "--cacert", IMAGE_BUNDLE))
    print(f"  curl with the image bundle only: exit {plain['exit_code']}")
    check(plain["exit_code"] != 0, "the image bundle alone trusted the leaf: no termination")
    step(f"sandbox CA installed in {BUNDLE} and curl trusts the proxy's leaf for {HOST} without -k")


def check_allowed(client: httpx.Client, sandbox_id: str) -> None:
    result = run_exec(client, sandbox_id, curl_command(ALLOWED_URL))
    code, connect, body = curl_codes(result)
    print(f"  GET /allowed/page: exit {result['exit_code']}, CONNECT {connect}, status {code}")
    check(result["exit_code"] == 0 and connect == "200", f"allowed GET failed: {brief(result)}")
    check(code != "403", "the allowed GET was refused inside the tunnel")
    check(UPSTREAM_MARK in body, f"the allowed GET did not return {HOST}'s page")
    step(f"GET under /allowed reached {HOST} through the bridge (upstream status {code})")


def check_refused(client: httpx.Client, sandbox_id: str, log: Path) -> None:
    cases = (
        ("POST /allowed/page", ("-X", "POST"), ALLOWED_URL, "reason=http_method"),
        ("GET /denied", (), OUTSIDE_URL, "reason=http_path"),
    )
    for label, extra, url, reason in cases:
        result = run_exec(client, sandbox_id, curl_command(url, *extra))
        code, connect, body = curl_codes(result)
        print(f"  {label}: CONNECT {connect}, status {code}, body {len(body)} bytes")
        check(
            connect == "200" and code == "403", f"{label} was not refused with 403: {brief(result)}"
        )
        check(body == "", f"{label} got a body, so the 403 did not come from the bridge")
        wait_log(log, reason)
        step(f"{label} refused with 403 by http_rules ({reason.removeprefix('reason=')})")


def check_denied_host(client: httpx.Client, sandbox_id: str) -> None:
    result = run_exec(client, sandbox_id, curl_command(f"https://{DENIED_HOST}/"))
    _, connect, _ = curl_codes(result)
    print(f"  {DENIED_HOST}: exit {result['exit_code']}, CONNECT {connect}")
    check(
        result["exit_code"] != 0 and connect == "403",
        f"{DENIED_HOST} was not refused: {brief(result)}",
    )
    step(f"https://{DENIED_HOST} refused at the CONNECT: not on the allowlist")


def run_gate(key: str, proxy_log: Path) -> None:
    headers = {"Authorization": f"Bearer {key}"}
    with httpx.Client(base_url=API, headers=headers, timeout=90) as client:
        sandbox_id = ""
        failure: BaseException | None = None
        try:
            snapshot_id = register_snapshot(client, IMAGE, SNAPSHOT_NAME)
            step(f"snapshot {snapshot_id} registered from {IMAGE}")
            body = {
                "snapshot": snapshot_id,
                "name": "gate12",
                "isolation": "container",
                "egress_allowlist": [HOST],
                "egress_tls": [TLS_RULE],
            }
            sandbox_id = create(client, body)
            wait_started(client, sandbox_id)
            spec = client.get(f"/v1/sandboxes/{sandbox_id}").json()["data"]
            check(spec.get("egress_tls") == [TLS_RULE], f"egress_tls not read back: {spec}")
            step(f"sandbox {sandbox_id} started on the container tier with egress_tls {TLS_RULE}")
            check_trust(client, sandbox_id)
            check_allowed(client, sandbox_id)
            check_refused(client, sandbox_id, proxy_log)
            check_denied_host(client, sandbox_id)
        except BaseException as error:
            failure = error
            raise
        finally:
            if sandbox_id:
                release(client, sandbox_id, failure)
        step("sandbox deleted and destroyed")


def base_env(tmp: Path) -> dict[str, str]:
    return {
        **os.environ,
        "PYTHONPATH": str(REPO / "src"),
        "SANDFORT_DATABASE_URL": f"sqlite+aiosqlite:///{tmp / 'gate12.db'}",
        "SANDFORT_DRIVER": "docker",
        "SANDFORT_API_KEY_PEPPER": os.urandom(16).hex(),
        "SANDFORT_EGRESS_SECRET": secrets.token_urlsafe(SECRET_BYTES),
        "SANDFORT_EGRESS_TLS_SECRET": secrets.token_urlsafe(SECRET_BYTES),
        "SANDFORT_ISOLATION_RUNTIMES": "",
        "SANDFORT_DEFAULT_ISOLATION": "container",
        "SANDFORT_SANDBOX_JOBS_ENABLED": "false",
    }


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="sandfort-gate12-"))
    proxy_log, server_log = tmp / "proxy.log", tmp / "server.log"
    processes: list[subprocess.Popen[bytes]] = []
    try:
        env = base_env(tmp)
        key = provision(env)
        step("database migrated and org bootstrapped")
        proxy_env = {
            **env,
            **upstream_roots(env),
            "SANDFORT_EGRESS_LISTEN_HOST": "0.0.0.0",  # noqa: S104 - containers must reach it
            "SANDFORT_EGRESS_LISTEN_PORT": str(PROXY_PORT),
            "SANDFORT_EGRESS_POLICY_URL": API,
        }
        with proxy_log.open("wb") as plog, server_log.open("wb") as slog:
            proxy = spawn(proxy_env, ["-m", "sandfort.egress.proxy"], plog, REPO)
            processes.append(proxy)
            time.sleep(1.0)
            check(proxy.poll() is None, "egress proxy exited at startup")
            step(f"egress proxy with the TLS secret listening on 0.0.0.0:{PROXY_PORT}")
            address = f"{proxy_host()}:{PROXY_PORT}"
            server_env = {
                **env,
                "SANDFORT_ROLE": "all",
                "SANDFORT_PORT": str(API_PORT),
                "SANDFORT_EGRESS_POLICY_ROUTE_ENABLED": "true",
                "SANDFORT_EGRESS_PROXY_ADDRESS": address,
            }
            server = spawn(server_env, ["-m", "sandfort.main"], slog, REPO)
            processes.append(server)
            wait_health(API, server)
            step(f"server with the TLS secret healthy, sandboxes reach the proxy at {address}")
            run_gate(key, proxy_log)
        print("GATE12 PASS", flush=True)
        return 0
    except SystemExit:
        note(f"proxy log tail:\n{log_tail(proxy_log)}")
        note(f"server log tail:\n{log_tail(server_log)}")
        raise
    finally:
        for process in processes:
            stop(process)
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())

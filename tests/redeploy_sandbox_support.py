"""The environment every test that sources the maintainer deploy script runs in (B213).

The developer environment points ``KUBECONFIG`` at the beta cluster, and the script exports it
with a default of its own. A test that sources the script therefore gets a stub ``kubectl`` first
on ``PATH`` (it fails with ``STUB_EXIT`` and leaves a marker on any call) and a ``KUBECONFIG`` that
names an empty file, so a later change to a sourced function cannot reach a real cluster.
"""

import os
from pathlib import Path

STUB_EXIT = 97
KUBECTL_MARKER = "kubectl-called"


def sandboxed_env(root: Path) -> dict[str, str]:
    """Environment whose kubectl is a stub that fails and records the call, no kubeconfig."""
    stub_dir = root / "stub-bin"
    stub_dir.mkdir(exist_ok=True)
    stub = stub_dir / "kubectl"
    stub.write_text(
        f'#!/bin/sh\necho "$@" >> "{root / KUBECTL_MARKER}"\nexit {STUB_EXIT}\n',
        encoding="utf-8",
    )
    stub.chmod(0o755)
    kubeconfig = root / "empty-kubeconfig"
    kubeconfig.write_text("", encoding="utf-8")
    env = dict(os.environ)
    env["PATH"] = f"{stub_dir}{os.pathsep}{env.get('PATH', '')}"
    env["KUBECONFIG"] = str(kubeconfig)
    return env

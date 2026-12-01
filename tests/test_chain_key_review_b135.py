"""B135 review: the k8s Secret commands, the dev wording and the audit-writing admin commands.

The audit-writing admin commands (``bootstrap``, ``create-org``, ``create-key``,
``revoke-key``, ``set-quota``, ``audit-reanchor``) refuse in ``prod`` what the server start
refuses: an unset ``SANDFORT_AUDIT_CHAIN_KEY`` without the acknowledgement. Otherwise a shell
without the key on a keyed install appends an unkeyed row after a keyed one, which
``audit-verify`` reports as a ``hash_mismatch`` (exit 3) until ``audit-reanchor``. The
read-only commands stay ungated (``tests/test_chain_key_gate_b135.py``).
"""

import logging
import os
import re
from pathlib import Path

import pytest
from click.testing import Result
from cryptography.fernet import Fernet
from typer.testing import CliRunner

from sandfort import admin_cli
from sandfort.config import Settings
from sandfort.preflight import UNKEYED_AUDIT_CHAIN_MESSAGE

ROOT = Path(__file__).resolve().parents[1]
CHAIN_ENV = "SANDFORT_AUDIT_CHAIN_KEY"
ACK_ENV = "SANDFORT_UNKEYED_AUDIT_CHAIN_ACKNOWLEDGED"
CHAIN_KEY = "c" * 40
REFUSED_EXIT = 1
SECRET_COMMAND = "kubectl -n sandfort create secret generic sandfort-secrets"
SECRET_DOCS = ("deploy/k8s/README.md", "docs/operations.md")
WRITER_COMMANDS = {
    "bootstrap": ["bootstrap", "--org-name", "B", "--org-slug", "b"],
    "create-org": ["create-org", "--org-name", "C", "--org-slug", "c"],
    "create-key": ["create-key", "--org-slug", "a", "--name", "second"],
    "revoke-key": ["revoke-key", "--org-slug", "a", "--prefix", "sf_live_nothere"],
    "set-quota": ["set-quota", "--org-slug", "a", "--max-sandboxes", "5"],
    "audit-reanchor": ["audit-reanchor", "--org", "org_none", "--note", "review"],
}


def flat(relative: str) -> str:
    return " ".join((ROOT / relative).read_text(encoding="utf-8").split())


def secret_blocks(text: str) -> list[str]:
    """Every shell command that creates ``sandfort-secrets``, continuation lines included."""
    blocks: list[str] = []
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if line.strip().startswith(SECRET_COMMAND):
            block = [line]
            while block[-1].rstrip().endswith("\\"):
                index += 1
                block.append(lines[index])
            blocks.append("\n".join(block))
    return blocks


# --- the k8s Secret commands ------------------------------------------------------------------


@pytest.mark.parametrize("relative", SECRET_DOCS)
def test_every_k8s_secret_command_creates_the_chain_key(relative: str) -> None:
    blocks = secret_blocks((ROOT / relative).read_text(encoding="utf-8"))

    assert len(blocks) == 1, relative
    assert re.search(rf"--from-literal={CHAIN_ENV}=\"\$\(openssl rand -hex 32\)\"", blocks[0])


@pytest.mark.parametrize("relative", SECRET_DOCS)
def test_the_k8s_secret_docs_say_prod_pods_refuse_without_the_chain_key(relative: str) -> None:
    text = flat(relative)

    assert f"Without `{CHAIN_ENV}` the pod refuses to start in `prod`" in text, relative
    assert f"`{ACK_ENV}=true`" in text, relative


def test_the_operations_guide_no_longer_says_a_cluster_without_the_keys_still_starts() -> None:
    text = flat("docs/operations.md")

    assert "so a cluster without these keys still starts" not in text
    assert "a missing key shows up as the preflight refusal in the pod log" in text


# --- outside prod there is no warning, and there is no test environment ------------------------


@pytest.mark.parametrize("relative", ["README.md", "docs/operations.md"])
def test_the_docs_do_not_claim_a_dev_or_test_warning(relative: str) -> None:
    text = flat(relative)

    assert "dev and test log a warning" not in text, relative
    assert "outside `prod` the server starts with no warning" in text, relative


def test_dev_without_the_chain_key_logs_no_warning(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="sandfort.config"):
        Settings.from_env({"SANDFORT_ENVIRONMENT": "dev"})

    assert not [record for record in caplog.records if CHAIN_ENV in record.getMessage()]


def test_test_is_not_an_environment() -> None:
    with pytest.raises(ValueError, match="SANDFORT_ENVIRONMENT"):
        Settings.from_env({"SANDFORT_ENVIRONMENT": "test"})


# --- the audit-writing admin commands ----------------------------------------------------------


@pytest.fixture
def prod_db(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> pytest.MonkeyPatch:
    """A migrated prod database with org ``a``; the chain key and acknowledgement are unset."""
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    for name in [name for name in os.environ if name.startswith("SANDFORT_")]:
        monkeypatch.delenv(name)
    monkeypatch.setenv("SANDFORT_ENVIRONMENT", "prod")
    monkeypatch.setenv("SANDFORT_WEBHOOK_SECRET_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("SANDFORT_DATABASE_URL", f"sqlite+aiosqlite:///{tmp_path / 'r.db'}")
    monkeypatch.setenv("SANDFORT_API_KEY_PEPPER", "p" * 32)
    assert invoke(["migrate"]).exit_code == 0
    return monkeypatch


def invoke(args: list[str]) -> Result:
    return CliRunner().invoke(admin_cli.app, args)


def bootstrap_a(monkeypatch: pytest.MonkeyPatch, key: str | None) -> None:
    if key is None:
        monkeypatch.setenv(ACK_ENV, "true")
    else:
        monkeypatch.setenv(CHAIN_ENV, key)
    booted = invoke(["bootstrap", "--org-name", "A", "--org-slug", "a"])
    assert booted.exit_code == 0, booted.output
    monkeypatch.delenv(ACK_ENV, raising=False)
    monkeypatch.delenv(CHAIN_ENV, raising=False)


def verify_output(monkeypatch: pytest.MonkeyPatch, key: str | None) -> tuple[int, str]:
    if key is not None:
        monkeypatch.setenv(CHAIN_ENV, key)
    result = invoke(["audit-verify"])
    monkeypatch.delenv(CHAIN_ENV, raising=False)
    return result.exit_code, result.output


@pytest.mark.parametrize("command", sorted(WRITER_COMMANDS))
def test_an_audit_writing_command_refuses_in_prod_without_the_chain_key(
    prod_db: pytest.MonkeyPatch, command: str
) -> None:
    bootstrap_a(prod_db, CHAIN_KEY)
    before = verify_output(prod_db, CHAIN_KEY)

    result = invoke(WRITER_COMMANDS[command])

    assert result.exit_code == REFUSED_EXIT, result.output
    assert UNKEYED_AUDIT_CHAIN_MESSAGE in " ".join(result.output.split())
    assert "audit rows" in result.output
    assert before[0] == 0 and before[1].startswith("ok: "), before
    assert verify_output(prod_db, CHAIN_KEY) == before


def test_a_keyed_shell_writes_keyed_rows_that_verify(prod_db: pytest.MonkeyPatch) -> None:
    bootstrap_a(prod_db, CHAIN_KEY)
    prod_db.setenv(CHAIN_ENV, CHAIN_KEY)

    created = invoke(WRITER_COMMANDS["create-key"])

    assert created.exit_code == 0, created.output
    code, output = verify_output(prod_db, CHAIN_KEY)
    assert code == 0 and "unkeyed" not in output, output


def test_the_acknowledgement_lets_an_unkeyed_prod_install_be_provisioned(
    prod_db: pytest.MonkeyPatch,
) -> None:
    bootstrap_a(prod_db, None)
    prod_db.setenv(ACK_ENV, "true")

    created = invoke(WRITER_COMMANDS["create-key"])

    assert created.exit_code == 0, created.output
    assert verify_output(prod_db, None)[0] == 0


def test_dev_writer_commands_run_without_the_chain_key(prod_db: pytest.MonkeyPatch) -> None:
    prod_db.setenv("SANDFORT_ENVIRONMENT", "dev")

    booted = invoke(WRITER_COMMANDS["bootstrap"])

    assert booted.exit_code == 0, booted.output


def test_the_operations_guide_says_the_admin_shell_needs_the_servers_chain_key() -> None:
    text = flat("docs/operations.md")

    for command in ("bootstrap", "create-org", "create-key", "revoke-key", "set-quota"):
        assert f"`{command}`" in text
    assert f"must carry the same `{CHAIN_ENV}` as the server" in text
    assert "refuse in `prod` without the chain key" in text

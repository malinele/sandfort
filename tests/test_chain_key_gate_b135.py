"""B135: in ``prod`` the server refuses to start without ``SANDFORT_AUDIT_CHAIN_KEY``.

The refusal itself shipped in round 79 (``55e0b60b``): the preflight finding
``UNKEYED_AUDIT_CHAIN_MESSAGE`` refuses the start unless
``SANDFORT_UNKEYED_AUDIT_CHAIN_ACKNOWLEDGED=true``. These tests pin it on the real entry point
(both server roles), pin that no message prints key material, pin that the read-only admin CLI
commands do not apply the start gate, and pin that the deploy kit and the operations guide no
longer tell an operator that a ``prod`` start without the key only warns.
"""

import argparse
import logging
import os
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from typer.testing import CliRunner

import sandfort.main as server_main
from sandfort import admin_cli
from sandfort.config import Settings
from sandfort.preflight import UNKEYED_AUDIT_CHAIN_MESSAGE, check_preflight, prod_findings

ROOT = Path(__file__).resolve().parents[1]
CHAIN_ENV = "SANDFORT_AUDIT_CHAIN_KEY"
ACK_ENV = "SANDFORT_UNKEYED_AUDIT_CHAIN_ACKNOWLEDGED"
SHORT_KEY = "short-chain-key-value-b135"  # under 32 bytes, so the settings load refuses it
CHAIN_KEY = "k" * 40
EXIT_CONFIGURATION = 2
# Wording that told an operator a prod start without the key goes ahead with a warning.
STALE_CLAIMS = (
    "prod starts with\n# a warning",
    "prod starts with a warning",
    "prod starts without it",
    "still starts",
)
DEPLOY_FILES = (
    "deploy/selfhost/sandfort.env.example",
    "deploy/k8s/configmap.yaml",
    "deploy/k8s/api.yaml",
)


@pytest.fixture
def prod_env(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    """A prod environment that is ready except for the audit chain key."""
    for name in [name for name in os.environ if name.startswith("SANDFORT_")]:
        monkeypatch.delenv(name)
    monkeypatch.setenv("SANDFORT_ENVIRONMENT", "prod")
    monkeypatch.setenv("SANDFORT_WEBHOOK_SECRET_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("SANDFORT_HOST_CAPACITY_CPU_MILLICORES", "4000")
    monkeypatch.setenv("SANDFORT_HOST_CAPACITY_MEMORY_MIB", "8192")
    monkeypatch.setenv("SANDFORT_ALLOWED_REGISTRIES", "docker.io")  # B278: empty refuses prod
    return monkeypatch


def load(role: str | None = None) -> Settings:
    return server_main._load_settings(argparse.Namespace(role=role, host=None, port=None))


# --- the server entry point -------------------------------------------------------------------


@pytest.mark.parametrize("role", [None, "all", "api", "worker"])
def test_a_prod_start_without_the_chain_key_exits_2_naming_both_variables(
    prod_env: pytest.MonkeyPatch, role: str | None, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exited:
        load(role)

    assert exited.value.code == EXIT_CONFIGURATION
    err = capsys.readouterr().err
    assert err.splitlines() == [f"error: {UNKEYED_AUDIT_CHAIN_MESSAGE}"]
    assert CHAIN_ENV in err and f"{ACK_ENV}=true" in err


def test_a_short_chain_key_refuses_the_start_without_printing_the_key(
    prod_env: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    prod_env.setenv(CHAIN_ENV, SHORT_KEY)

    with pytest.raises(SystemExit) as exited:
        load()

    assert exited.value.code == EXIT_CONFIGURATION
    captured = capsys.readouterr()
    assert CHAIN_ENV in captured.err
    assert SHORT_KEY not in captured.err + captured.out


def test_the_acknowledgement_starts_prod_unkeyed_and_logs_the_warning(
    prod_env: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    prod_env.setenv(ACK_ENV, "true")

    with caplog.at_level(logging.WARNING, logger="sandfort.config"):
        settings = load()

    assert settings.environment == "prod"
    assert settings.audit_chain_key == ""
    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert any(CHAIN_ENV in w and "unkeyed" in w for w in warnings), warnings


def test_a_set_chain_key_starts_prod_with_no_unkeyed_warning(
    prod_env: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    prod_env.setenv(CHAIN_ENV, CHAIN_KEY)

    with caplog.at_level(logging.WARNING, logger="sandfort.config"):
        settings = load()

    assert settings.audit_chain_key == CHAIN_KEY
    assert not [r for r in caplog.records if CHAIN_ENV in r.getMessage()]
    assert CHAIN_KEY not in caplog.text


@pytest.mark.parametrize("value", ["false", "0", "no"])
def test_a_false_acknowledgement_still_refuses(
    prod_env: pytest.MonkeyPatch, value: str, capsys: pytest.CaptureFixture[str]
) -> None:
    prod_env.setenv(ACK_ENV, value)

    with pytest.raises(SystemExit):
        load()

    assert UNKEYED_AUDIT_CHAIN_MESSAGE in capsys.readouterr().err


def test_dev_without_the_chain_key_starts(prod_env: pytest.MonkeyPatch) -> None:
    prod_env.setenv("SANDFORT_ENVIRONMENT", "dev")

    assert load().environment == "dev"


# --- the read-only admin CLI keeps working on a refused install -----------------------------------


@pytest.fixture
def admin_db(prod_env: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    db_path = tmp_path / "b135.db"
    prod_env.setenv("SANDFORT_DATABASE_URL", f"sqlite+aiosqlite:///{db_path}")
    prod_env.setenv("SANDFORT_API_KEY_PEPPER", "p" * 32)
    return db_path


def test_migrate_audit_verify_and_audit_export_run_in_prod_without_the_chain_key(
    admin_db: Path,
) -> None:
    runner = CliRunner()
    assert prod_findings(Settings.from_env()) == [UNKEYED_AUDIT_CHAIN_MESSAGE]  # gate refuses

    migrated = runner.invoke(admin_cli.app, ["migrate"])
    verified = runner.invoke(admin_cli.app, ["audit-verify"])
    exported = runner.invoke(admin_cli.app, ["audit-export"])
    booted = runner.invoke(admin_cli.app, ["bootstrap", "--org-name", "A", "--org-slug", "a"])

    assert migrated.exit_code == 0, migrated.output
    assert verified.exit_code == 0, verified.output
    assert verified.stdout.startswith("ok: ")
    assert exported.exit_code == 0, exported.output
    assert admin_db.is_file()
    assert booted.exit_code == 1  # writes audit rows: tests/test_chain_key_review_b135.py


# --- the deploy kit and the guide say what the gate does ---------------------------------------


@pytest.mark.parametrize("relative", DEPLOY_FILES)
def test_the_deploy_kit_says_prod_refuses_without_the_chain_key(relative: str) -> None:
    text = (ROOT / relative).read_text(encoding="utf-8")
    flat = " ".join(line.lstrip("# ").strip() for line in text.splitlines())

    for claim in STALE_CLAIMS:
        assert claim not in text and claim not in flat, (relative, claim)
    assert CHAIN_ENV in text and f"{ACK_ENV}=true" in text, relative
    assert "refuses to start" in flat, relative


def test_the_shipped_env_example_is_refused_only_for_the_chain_key() -> None:
    values: dict[str, str] = {}
    example = ROOT / "deploy/selfhost/sandfort.env.example"
    for line in example.read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            name, _, value = line.partition("=")
            values[name] = value
    values["SANDFORT_API_KEY_PEPPER"] = "p" * 32
    values["SANDFORT_WEBHOOK_SECRET_KEY"] = Fernet.generate_key().decode()
    values["SANDFORT_ENVIRONMENT"] = "prod"  # compose sets it

    assert prod_findings(Settings.from_env(values)) == [UNKEYED_AUDIT_CHAIN_MESSAGE]
    check_preflight(Settings.from_env({**values, CHAIN_ENV: CHAIN_KEY}))


def test_install_md_says_the_key_is_required_in_prod() -> None:
    text = (ROOT / "deploy/selfhost/INSTALL.md").read_text(encoding="utf-8")
    flat = " ".join(text.split())

    assert f"Without `{CHAIN_ENV}` the server refuses to start in prod" in flat
    assert f"`{ACK_ENV}=true`" in flat


def test_the_operations_start_gate_lists_the_chain_key() -> None:
    text = (ROOT / "docs/operations.md").read_text(encoding="utf-8")
    gate = text.split("## Production start gate", 1)[1].split("\n## ", 1)[0]
    rows = [line for line in gate.splitlines() if line.startswith("| Audit chain key |")]

    assert len(rows) == 1
    assert f"`{CHAIN_ENV}`" in rows[0] and f"`{ACK_ENV}=true`" in rows[0]
    preflight = " ".join(gate.split("**2. Isolation gate", 1)[0].split())
    assert f"`{CHAIN_ENV}`" in preflight
    assert "admin_cli" in preflight and "does not run the start gate" in preflight


def test_the_operations_doctor_list_says_neither_key_fails_in_prod() -> None:
    text = " ".join((ROOT / "docs/operations.md").read_text(encoding="utf-8").split())

    assert "- Neither key: `WARN`, the audit chain is an unkeyed hash" not in text
    assert f"- Neither key: `FAIL` in `prod` unless `{ACK_ENV}=true`" in text

"""B278 step 2: a prod start refuses an empty ``SANDFORT_ALLOWED_REGISTRIES`` unless it is ``*``.

With an empty list a tenant key can make the Docker daemon pull from any registry host,
including addresses on the host's own networks. The preflight finding refuses the prod start,
``*`` accepts any registry on purpose, and the doctor row carries the same verdict, so its
final line counts the empty list as a refusing finding exactly when the start gate refuses.
"""

import argparse
import os
from pathlib import Path

import pytest
import yaml
from cryptography.fernet import Fernet

import sandfort.main as server_main
from sandfort import admin_doctor
from sandfort.admin_doctor_rows import CheckResult, Status, gate_verdict, registries_row
from sandfort.config import Settings
from sandfort.preflight import (
    ANY_REGISTRY,
    EMPTY_REGISTRY_LIST_MESSAGE,
    ConfigurationError,
    check_preflight,
    prod_findings,
    registry_findings,
)

ROOT = Path(__file__).resolve().parents[1]
ROW_NAME = "allowed registries"
REGISTRIES_ENV = "SANDFORT_ALLOWED_REGISTRIES"
GATE_ROW = "| Registry allowlist |"
EXIT_CONFIGURATION = 2
KEY = Fernet.generate_key().decode()
CHAIN_KEY = "k" * 40


def prod(registries: tuple[str, ...]) -> Settings:
    """A prod configuration that is ready except, perhaps, for the registry list."""
    return Settings(
        environment="prod",
        webhook_secret_key=KEY,
        host_capacity_cpu_millicores=4000,
        host_capacity_memory_mib=8192,
        audit_chain_key=CHAIN_KEY,
        allowed_registries=registries,
    )


def registry_row(settings: Settings) -> CheckResult:
    rows = [r for r in admin_doctor.evaluate(settings, None, "no daemon") if r.name == ROW_NAME]
    assert len(rows) == 1
    return rows[0]


# --- the preflight finding ------------------------------------------------------------------


def test_any_registry_is_the_star() -> None:
    assert ANY_REGISTRY == "*"


def test_an_empty_list_in_prod_is_the_only_finding_of_a_ready_config() -> None:
    assert prod_findings(prod(())) == [EMPTY_REGISTRY_LIST_MESSAGE]
    assert registry_findings(prod(())) == [EMPTY_REGISTRY_LIST_MESSAGE]


def test_check_preflight_refuses_an_empty_list_in_prod() -> None:
    with pytest.raises(ConfigurationError) as refused:
        check_preflight(prod(()))

    assert EMPTY_REGISTRY_LIST_MESSAGE in refused.value.findings


def test_the_registry_finding_comes_last() -> None:
    unready = Settings(environment="prod")

    findings = prod_findings(unready)

    assert len(findings) > 1
    assert findings[-1] == EMPTY_REGISTRY_LIST_MESSAGE


@pytest.mark.parametrize("registries", [("*",), ("docker.io",), ("docker.io", "ghcr.io")])
def test_a_listed_set_or_the_star_passes_in_prod(registries: tuple[str, ...]) -> None:
    assert registry_findings(prod(registries)) == []
    check_preflight(prod(registries))  # does not raise


@pytest.mark.parametrize("environment", ["dev", "test", "staging"])
def test_an_empty_list_outside_prod_is_no_finding(environment: str) -> None:
    assert registry_findings(Settings(environment=environment)) == []


def test_the_message_names_the_variable_the_star_and_an_example_list() -> None:
    message = EMPTY_REGISTRY_LIST_MESSAGE
    assert message.startswith(f"{REGISTRIES_ENV} is empty")
    assert f"{REGISTRIES_ENV}=*" in message
    assert "docker.io,ghcr.io,quay.io" in message
    assert "\n" not in message


# --- the doctor row -------------------------------------------------------------------------


def test_doctor_passes_a_listed_set() -> None:
    row = registries_row(prod(("docker.io", "ghcr.io")))

    assert row == CheckResult(ROW_NAME, Status.PASS, "docker.io, ghcr.io")


def test_doctor_warns_on_the_star() -> None:
    row = registries_row(prod(("*",)))

    detail = "any registry (acknowledged with SANDFORT_ALLOWED_REGISTRIES=*)"
    assert row == CheckResult(ROW_NAME, Status.WARN, detail)


def test_doctor_warns_on_a_list_that_holds_the_star_beside_a_host() -> None:
    """A Settings built in code skips the parser; the image policy reads any '*' as any registry,
    so the doctor must not print a PASS naming hosts that are not enforced."""
    row = registries_row(prod(("*", "docker.io")))

    detail = "any registry (acknowledged with SANDFORT_ALLOWED_REGISTRIES=*)"
    assert row == CheckResult(ROW_NAME, Status.WARN, detail)


def test_doctor_fails_an_empty_list_in_prod_with_the_preflight_message() -> None:
    row = registries_row(prod(()))

    assert row == CheckResult(ROW_NAME, Status.FAIL, EMPTY_REGISTRY_LIST_MESSAGE)
    assert "any registry" in row.detail  # tests/test_image_policy_r58.py pins these words


def test_doctor_warns_on_an_empty_list_outside_prod() -> None:
    row = registries_row(Settings(environment="dev"))

    detail = "any registry (SANDFORT_ALLOWED_REGISTRIES is empty)"
    assert row == CheckResult(ROW_NAME, Status.WARN, detail)


def test_evaluate_reports_the_registries_row() -> None:
    assert registry_row(prod(())).status is Status.FAIL
    assert registry_row(prod(("docker.io",))).status is Status.PASS


def test_the_doctor_verdict_counts_the_empty_list_as_a_refusal() -> None:
    listed = admin_doctor.evaluate(prod(("docker.io",)), None, "no daemon")
    empty = admin_doctor.evaluate(prod(()), None, "no daemon")

    listed_failures = sum(1 for r in listed if r.status is Status.FAIL)
    expected = f"the start gate would refuse: {listed_failures + 1} failing check(s)"
    assert gate_verdict(empty) == expected
    assert admin_doctor.has_failure(empty)


# --- the server entry point -----------------------------------------------------------------


@pytest.fixture
def prod_env(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    """A prod environment that is ready except for the registry list."""
    for name in [name for name in os.environ if name.startswith("SANDFORT_")]:
        monkeypatch.delenv(name)
    monkeypatch.setenv("SANDFORT_ENVIRONMENT", "prod")
    monkeypatch.setenv("SANDFORT_WEBHOOK_SECRET_KEY", KEY)
    monkeypatch.setenv("SANDFORT_HOST_CAPACITY_CPU_MILLICORES", "4000")
    monkeypatch.setenv("SANDFORT_HOST_CAPACITY_MEMORY_MIB", "8192")
    monkeypatch.setenv("SANDFORT_AUDIT_CHAIN_KEY", CHAIN_KEY)
    return monkeypatch


def load(role: str | None = None) -> Settings:
    return server_main._load_settings(argparse.Namespace(role=role, host=None, port=None))


@pytest.mark.parametrize("role", [None, "api", "worker"])
def test_a_prod_start_with_an_empty_list_exits_2_with_the_line(
    prod_env: pytest.MonkeyPatch, role: str | None, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exited:
        load(role)

    assert exited.value.code == EXIT_CONFIGURATION
    assert capsys.readouterr().err.splitlines() == [f"error: {EMPTY_REGISTRY_LIST_MESSAGE}"]


def test_a_prod_start_with_a_listed_set_starts(prod_env: pytest.MonkeyPatch) -> None:
    prod_env.setenv(REGISTRIES_ENV, "docker.io,ghcr.io")

    assert load().allowed_registries == ("docker.io", "ghcr.io")


def test_a_dev_start_with_an_empty_list_starts(prod_env: pytest.MonkeyPatch) -> None:
    prod_env.setenv("SANDFORT_ENVIRONMENT", "dev")

    assert load().allowed_registries == ()


# --- the shipped kit and the operations guide -----------------------------------------------


def test_the_k8s_configmap_list_clears_the_prod_refusal() -> None:
    (configmap,) = yaml.safe_load_all((ROOT / "deploy/k8s/configmap.yaml").read_text())
    data = {key: str(value) for key, value in configmap["data"].items()}

    settings = Settings.from_env({**data, "SANDFORT_ENVIRONMENT": "prod"})

    assert settings.allowed_registries
    assert registry_findings(settings) == []


def _operations() -> str:
    return (ROOT / "docs/operations.md").read_text(encoding="utf-8")


def _start_gate() -> str:
    return _operations().split("## Production start gate", 1)[1].split("\n## ", 1)[0]


def _registry_gate_rows() -> list[str]:
    return [line for line in _start_gate().splitlines() if line.startswith(GATE_ROW)]


def test_the_start_gate_table_has_one_registry_row_naming_the_star() -> None:
    rows = _registry_gate_rows()

    assert len(rows) == 1
    assert f"`{REGISTRIES_ENV}=*`" in rows[0]


def test_the_registry_row_says_the_star_pulls_what_the_empty_list_pulls() -> None:
    (row,) = _registry_gate_rows()
    override = row.rstrip(" |").rsplit(" | ", 1)[1]

    assert "same pulls as the empty list" in override
    assert "resolves to a private address is still pulled" in override
    assert "`deploy/dockerd-egress-guard.sh`" in override
    assert "cannot be combined with other entries" in override
    assert "unless listed by name" not in override


def test_the_config_table_row_says_the_star_pulls_what_the_empty_list_pulls() -> None:
    config_row = f"| `{REGISTRIES_ENV}` |"
    rows = [line for line in _operations().splitlines() if line.startswith(config_row)]

    assert len(rows) == 1
    assert "same pulls as the empty list" in rows[0]
    assert "`deploy/dockerd-egress-guard.sh`" in rows[0]


def test_the_preflight_paragraph_names_the_empty_registry_list() -> None:
    preflight = " ".join(_start_gate().split("**2. Isolation gate", 1)[0].split())

    assert f"an empty `{REGISTRIES_ENV}`" in preflight


def test_the_doctor_section_names_the_four_registry_states() -> None:
    text = " ".join(_operations().split())

    assert "`allowed registries` has four states" in text
    assert "A listed set is a `PASS` that names the hosts" in text
    assert f'"any registry (acknowledged with {REGISTRIES_ENV}=*)"' in text
    assert "An empty list is a `FAIL` in `prod` that prints the preflight finding" in text
    assert f'"any registry ({REGISTRIES_ENV} is empty)"' in text


def test_the_compose_start_list_names_the_registry_list() -> None:
    text = " ".join(_operations().split())
    start = text.index("A compose host that started before now refuses to start until")
    sentence = text[start : text.index(" are in place.", start)]

    assert f"a non-empty `{REGISTRIES_ENV}` (or `*`)" in sentence

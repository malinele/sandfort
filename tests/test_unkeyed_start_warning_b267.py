"""B267: the start warning for an unkeyed audit chain names the length-only rows.

The refused prod start (``preflight.UNKEYED_AUDIT_CHAIN_MESSAGE``) already says that an audit
row written without the chain key keeps only the byte length of stdin, command, code, args, cmd
and token (B273 added stdin, cmd and token). An
operator who acknowledges the unkeyed chain never sees that message, only the warning that
``Settings.from_env`` logs, so the warning carries the same clause.
"""

import logging
from collections.abc import Mapping

import pytest

from sandfort.config import AUDIT_CHAIN_KEY_ENV, Settings
from sandfort.config_auth import UNKEYED_AUDIT_CHAIN_WARNING
from sandfort.preflight import UNKEYED_AUDIT_CHAIN_MESSAGE

ACKNOWLEDGED_ENV = "SANDFORT_UNKEYED_AUDIT_CHAIN_ACKNOWLEDGED"
LENGTH_ONLY_CLAUSE = "keeps only the byte length of stdin, command, code, args, cmd and token"
CONFIG_LOGGER = "sandfort.config"


def _unkeyed_warnings(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [
        record.getMessage()
        for record in caplog.records
        if record.name == CONFIG_LOGGER
        and record.levelno == logging.WARNING
        and "unkeyed hash" in record.getMessage()
    ]


def _load(environment: str, extra: Mapping[str, str] | None = None) -> Settings:
    source = {"SANDFORT_ENVIRONMENT": environment, **(extra or {})}
    return Settings.from_env(source)


def test_acknowledged_prod_start_warns_with_the_length_only_clause(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.WARNING, logger=CONFIG_LOGGER):
        settings = _load("prod", {ACKNOWLEDGED_ENV: "true"})

    assert settings.unkeyed_audit_chain_acknowledged is True
    messages = _unkeyed_warnings(caplog)
    assert len(messages) == 1
    assert AUDIT_CHAIN_KEY_ENV in messages[0]
    assert LENGTH_ONLY_CLAUSE in messages[0]
    assert "\n" not in messages[0]


def test_warning_and_refusal_use_the_same_clause() -> None:
    assert LENGTH_ONLY_CLAUSE in UNKEYED_AUDIT_CHAIN_WARNING
    assert LENGTH_ONLY_CLAUSE in UNKEYED_AUDIT_CHAIN_MESSAGE
    assert AUDIT_CHAIN_KEY_ENV in UNKEYED_AUDIT_CHAIN_WARNING


def test_prod_without_acknowledgement_still_warns_in_from_env(
    caplog: pytest.LogCaptureFixture,
) -> None:
    # from_env only warns: the refusal to start lives in preflight (UNKEYED_AUDIT_CHAIN_MESSAGE).
    with caplog.at_level(logging.WARNING, logger=CONFIG_LOGGER):
        settings = _load("prod")

    assert settings.unkeyed_audit_chain_acknowledged is False
    messages = _unkeyed_warnings(caplog)
    assert len(messages) == 1
    assert LENGTH_ONLY_CLAUSE in messages[0]


def test_dev_start_without_key_does_not_warn(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger=CONFIG_LOGGER):
        _load("dev")

    assert _unkeyed_warnings(caplog) == []


def test_prod_with_a_key_does_not_warn(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger=CONFIG_LOGGER):
        _load("prod", {AUDIT_CHAIN_KEY_ENV: "k" * 32, ACKNOWLEDGED_ENV: "true"})

    assert _unkeyed_warnings(caplog) == []

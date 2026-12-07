"""B13-1b.2: ``SANDFORT_EGRESS_TLS_SECRET`` reaches Settings, ProxyConfig and EgressReminting.

The secret stays out of every repr. An unset variable changes nothing for a running deployment:
the proxy never exits for a missing TLS secret and ``config.py`` does not grow.
"""

from pathlib import Path

import pytest

from sandfort.config import Settings
from sandfort.egress.env import EgressReminting
from sandfort.egress.proxy_limits import ProxyConfig
from sandfort.wiring import egress_reminting

ROOT = Path(__file__).resolve().parents[1]
CONFIG_LINE_LIMIT = 761
EGRESS = "egress-secret-b13-settings-aaaaaaaaaaaaaaaa"
TLS = "tls-secret-b13-settings-bbbbbbbbbbbbbbbbbbbbb"
ADDRESS = "10.0.0.5:3128"
NAME = "SANDFORT_EGRESS_TLS_SECRET"


def test_settings_default_has_no_tls_secret() -> None:
    assert Settings().egress_tls_secret == ""
    assert Settings.from_env({}).egress_tls_secret == ""


def test_settings_from_env_reads_the_variable() -> None:
    settings = Settings.from_env({"SANDFORT_EGRESS_SECRET": EGRESS, NAME: TLS})

    assert settings.egress_secret == EGRESS
    assert settings.egress_tls_secret == TLS


def test_a_too_short_value_raises_without_the_value() -> None:
    with pytest.raises(ValueError) as raised:
        Settings.from_env({NAME: "short-secret"})
    assert NAME in str(raised.value)
    assert "short-secret" not in f"{raised.value!s}{raised.value!r}"


def test_a_value_equal_to_the_egress_secret_raises_without_the_value() -> None:
    with pytest.raises(ValueError) as raised:
        Settings.from_env({"SANDFORT_EGRESS_SECRET": EGRESS, NAME: EGRESS})
    assert NAME in str(raised.value)
    assert EGRESS not in f"{raised.value!s}{raised.value!r}"


def test_the_egress_secret_too_short_message_is_byte_identical() -> None:
    with pytest.raises(ValueError) as raised:
        Settings.from_env({"SANDFORT_EGRESS_SECRET": "short"})
    assert str(raised.value) == "SANDFORT_EGRESS_SECRET must be at least 32 characters"


def test_settings_repr_hides_the_tls_secret() -> None:
    settings = Settings.from_env({"SANDFORT_EGRESS_SECRET": EGRESS, NAME: TLS})
    assert settings.egress_tls_secret == TLS
    assert settings.egress_secret == EGRESS
    assert TLS not in repr(settings)
    assert EGRESS not in repr(settings)


def test_proxy_config_reads_the_variable_and_hides_it() -> None:
    config = ProxyConfig.from_env({"SANDFORT_EGRESS_SECRET": EGRESS, NAME: TLS})

    assert config.tls_secret == TLS
    assert TLS not in repr(config)
    assert EGRESS not in repr(config)


def test_proxy_config_without_the_variable_keeps_empty_and_does_not_exit() -> None:
    config = ProxyConfig.from_env({"SANDFORT_EGRESS_SECRET": EGRESS})
    assert config.tls_secret == ""


def test_proxy_config_refuses_a_bad_value_without_echoing_it() -> None:
    with pytest.raises(ValueError) as raised:
        ProxyConfig.from_env({"SANDFORT_EGRESS_SECRET": EGRESS, NAME: EGRESS})
    assert NAME in str(raised.value)
    assert EGRESS not in f"{raised.value!s}{raised.value!r}"


def test_reminting_default_is_empty_and_the_repr_hides_it() -> None:
    plain = EgressReminting(ADDRESS, EGRESS, 3600)
    withtls = EgressReminting(ADDRESS, EGRESS, 3600, tls_secret=TLS)

    assert plain.tls_secret == ""
    assert withtls.tls_secret == TLS
    assert TLS not in repr(withtls)
    assert EGRESS not in repr(withtls)


def test_egress_reminting_carries_the_tls_secret() -> None:
    settings = Settings(egress_proxy_address=ADDRESS, egress_secret=EGRESS, egress_tls_secret=TLS)
    reminting = egress_reminting(settings)

    assert reminting is not None
    assert reminting.tls_secret == TLS
    assert reminting.secret == EGRESS


def test_egress_reminting_is_still_none_without_a_proxy_address_or_egress_secret() -> None:
    assert egress_reminting(Settings(egress_secret=EGRESS, egress_tls_secret=TLS)) is None
    assert egress_reminting(Settings(egress_proxy_address=ADDRESS, egress_tls_secret=TLS)) is None


def test_config_py_does_not_grow() -> None:
    lines = (ROOT / "src/sandfort/config.py").read_text(encoding="utf-8").count("\n")
    assert lines <= CONFIG_LINE_LIMIT

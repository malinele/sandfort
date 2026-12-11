"""B5 phase 4 proxy settings (decision 27): the report interval and the report timeout.

``SANDFORT_EGRESS_REPORT_S`` is 0 (off, the default) or 10 to 300 and needs a policy URL when it
is above 0. ``SANDFORT_EGRESS_REPORT_TIMEOUT_S`` is 1 to 30, default 10. Anything else is a
``ValueError`` from ``ProxyConfig.from_env``, which ``proxy.main`` turns into exit 2.
"""

import pytest

from sandfort.egress.proxy import main
from sandfort.egress.proxy_limits import (
    ENV_POLICY_URL,
    ENV_REPORT_S,
    ENV_REPORT_TIMEOUT_S,
    ENV_SECRET,
    ProxyConfig,
)

POLICY_URL = "http://api:8000"


def _env(**extra: str) -> dict[str, str]:
    return {ENV_SECRET: "test-egress-secret-report-setting", **extra}


def test_the_names_are_the_documented_ones() -> None:
    assert ENV_REPORT_S == "SANDFORT_EGRESS_REPORT_S"
    assert ENV_REPORT_TIMEOUT_S == "SANDFORT_EGRESS_REPORT_TIMEOUT_S"


def test_reports_are_off_and_the_timeout_is_10_by_default() -> None:
    config = ProxyConfig.from_env(_env())

    assert config.report_s == 0
    assert config.report_timeout_s == 10
    assert ProxyConfig("127.0.0.1", 3128, "s").report_s == 0
    assert ProxyConfig("127.0.0.1", 3128, "s").report_timeout_s == 10


@pytest.mark.parametrize("value", ["0", "10", "60", "300", " 30 "])
def test_report_s_accepts_zero_and_10_to_300(value: str) -> None:
    config = ProxyConfig.from_env(_env(**{ENV_REPORT_S: value, ENV_POLICY_URL: POLICY_URL}))

    assert config.report_s == int(value)


@pytest.mark.parametrize("value", ["1", "5", "9", "301", "3600", "-1", "", "ten", "1.5", "١٠"])
def test_report_s_refuses_everything_else(value: str) -> None:
    with pytest.raises(ValueError, match=ENV_REPORT_S):
        ProxyConfig.from_env(_env(**{ENV_REPORT_S: value, ENV_POLICY_URL: POLICY_URL}))


@pytest.mark.parametrize("value", ["5", "301", "3600", "x", "-1"])
def test_every_bad_report_interval_names_the_whole_range(value: str) -> None:
    with pytest.raises(ValueError) as caught:
        ProxyConfig.from_env(_env(**{ENV_REPORT_S: value, ENV_POLICY_URL: POLICY_URL}))

    assert str(caught.value) == f"{ENV_REPORT_S} must be 0 or an integer 10..300"


def test_report_s_above_zero_needs_a_policy_url() -> None:
    with pytest.raises(ValueError, match=ENV_POLICY_URL):
        ProxyConfig.from_env(_env(**{ENV_REPORT_S: "60"}))
    with pytest.raises(ValueError, match=ENV_POLICY_URL):
        ProxyConfig.from_env(_env(**{ENV_REPORT_S: "60", ENV_POLICY_URL: "  "}))


def test_report_s_zero_needs_no_policy_url() -> None:
    assert ProxyConfig.from_env(_env(**{ENV_REPORT_S: "0"})).report_s == 0


@pytest.mark.parametrize("value", ["1", "10", "30"])
def test_report_timeout_accepts_1_to_30(value: str) -> None:
    config = ProxyConfig.from_env(_env(**{ENV_REPORT_TIMEOUT_S: value}))

    assert config.report_timeout_s == int(value)


@pytest.mark.parametrize("value", ["0", "31", "300", "-1", "", "x"])
def test_report_timeout_refuses_everything_else(value: str) -> None:
    with pytest.raises(ValueError, match=ENV_REPORT_TIMEOUT_S):
        ProxyConfig.from_env(_env(**{ENV_REPORT_TIMEOUT_S: value}))


def test_main_exits_2_on_a_report_setting_error_without_echoing_the_secret(
    caplog: pytest.LogCaptureFixture,
) -> None:
    secret = "do-not-echo-this-secret-value"

    assert main({ENV_SECRET: secret, ENV_REPORT_S: "60"}) == 2
    assert main({ENV_SECRET: secret, ENV_REPORT_TIMEOUT_S: "31"}) == 2
    assert secret not in caplog.text

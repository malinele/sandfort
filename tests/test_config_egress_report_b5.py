"""R120 B5 phase 2b: the two api settings of the egress summary report, and the moved probe block.

``SANDFORT_EGRESS_REPORT_ROUTE_ENABLED`` (default off) mounts the signed report route and
``SANDFORT_EGRESS_SUMMARY_WINDOW_S`` (900, 1800 or 3600, default 3600) sizes the summary windows.
The egress probe settings moved from ``config.py`` into ``config_egress.py`` to make room; their
defaults and error texts are pinned here so the move cannot change them.
"""

from pathlib import Path

import pytest

import sandfort.config as config
import sandfort.config_egress as config_egress
from test_config_split_b47 import GOLDEN_ENV, GOLDEN_SETTINGS

SRC = Path(__file__).resolve().parents[1] / "src" / "sandfort"
CONFIG_LINE_CEILING = 751
FLAG = "SANDFORT_EGRESS_REPORT_ROUTE_ENABLED"
WINDOW = "SANDFORT_EGRESS_SUMMARY_WINDOW_S"
WINDOW_TEXT = "SANDFORT_EGRESS_SUMMARY_WINDOW_S must be one of 900, 1800 or 3600, got {raw!r}"


def test_the_report_route_flag_defaults_to_off() -> None:
    assert config.Settings().egress_report_route_enabled is False
    assert config.Settings.from_env({}).egress_report_route_enabled is False


@pytest.mark.parametrize("raw", ["1", "true", "TRUE", " yes ", "on"])
def test_the_report_route_flag_turns_on(raw: str) -> None:
    assert config.Settings.from_env({FLAG: raw}).egress_report_route_enabled is True


@pytest.mark.parametrize("raw", ["0", "false", "no", "off", "Off"])
def test_the_report_route_flag_turns_off(raw: str) -> None:
    assert config.Settings.from_env({FLAG: raw}).egress_report_route_enabled is False


def test_a_flag_that_is_not_a_boolean_fails_at_load() -> None:
    with pytest.raises(ValueError) as caught:
        config.Settings.from_env({FLAG: "maybe"})

    assert str(caught.value) == f"{FLAG} must be a boolean, got 'maybe'"


def test_the_flag_does_not_touch_the_policy_route_flag() -> None:
    settings = config.Settings.from_env({FLAG: "true"})

    assert settings.egress_policy_route_enabled is False


def test_the_policy_route_flag_keeps_its_default_values_and_error_text() -> None:
    policy = "SANDFORT_EGRESS_POLICY_ROUTE_ENABLED"

    assert config.Settings.from_env({}).egress_policy_route_enabled is False
    assert config.Settings.from_env({policy: "true"}).egress_policy_route_enabled is True
    assert config.Settings.from_env({policy: " 0 "}).egress_policy_route_enabled is False
    assert config.Settings.from_env({policy: "true"}).egress_report_route_enabled is False
    with pytest.raises(ValueError) as caught:
        config.Settings.from_env({policy: "perhaps"})
    assert str(caught.value) == f"{policy} must be a boolean, got 'perhaps'"


def test_the_summary_window_defaults_to_one_hour() -> None:
    assert config.Settings().egress_summary_window_s == 3600
    assert config.Settings.from_env({}).egress_summary_window_s == 3600
    assert config_egress.DEFAULT_EGRESS_SUMMARY_WINDOW_S == 3600


@pytest.mark.parametrize("window", [900, 1800, 3600])
def test_each_allowed_summary_window_is_accepted(window: int) -> None:
    settings = config.Settings.from_env({WINDOW: str(window)})

    assert settings.egress_summary_window_s == window


def test_the_allowed_summary_windows_are_exactly_these_three() -> None:
    assert config_egress.ALLOWED_EGRESS_SUMMARY_WINDOWS_S == (900, 1800, 3600)


@pytest.mark.parametrize(
    "raw",
    [
        "1200", "0", "-900", "+900", "899", "901", "3601", "7200", "86400", "900.0", "1e3", "abc",
        "", " ", "９００", "9" * 5000, "0" * 5000,
    ],
)
def test_any_other_summary_window_fails_at_load_with_the_same_text(raw: str) -> None:
    with pytest.raises(ValueError) as caught:
        config.Settings.from_env({WINDOW: raw})

    assert str(caught.value) == WINDOW_TEXT.format(raw=raw)


def test_a_summary_window_with_surrounding_blanks_is_read_stripped() -> None:
    assert config.Settings.from_env({WINDOW: " 1800 "}).egress_summary_window_s == 1800


@pytest.mark.parametrize(("raw", "expected"), [("0900", 900), ("000" + "3600", 3600)])
def test_a_summary_window_with_leading_zeros_is_still_accepted(raw: str, expected: int) -> None:
    assert config.Settings.from_env({WINDOW: raw}).egress_summary_window_s == expected


def test_the_two_settings_are_read_together_from_one_environment() -> None:
    settings = config.Settings.from_env({FLAG: "true", WINDOW: "900"})

    assert (settings.egress_report_route_enabled, settings.egress_summary_window_s) == (True, 900)


def test_the_golden_settings_list_both_new_fields_with_their_defaults() -> None:
    assert GOLDEN_SETTINGS["egress_report_route_enabled"] is False
    assert GOLDEN_SETTINGS["egress_summary_window_s"] == 3600
    assert FLAG not in GOLDEN_ENV
    assert WINDOW not in GOLDEN_ENV


def test_config_py_does_not_grow_past_its_recorded_line_count() -> None:
    lines = (SRC / "config.py").read_text(encoding="utf-8").splitlines()

    assert len(lines) <= CONFIG_LINE_CEILING


def test_config_egress_stays_under_the_line_ceiling() -> None:
    assert len((SRC / "config_egress.py").read_text(encoding="utf-8").splitlines()) < 400


# The probe block moved out of config.py: defaults and error texts stay as they were.
def test_the_egress_probe_is_unset_by_default() -> None:
    settings = config.Settings.from_env({})

    assert settings.egress_probe is None
    assert settings.egress_probe_image == "alpine:3.20"
    assert settings.egress_dns_sink_address == ""


@pytest.mark.parametrize(("raw", "expected"), [("true", True), ("0", False), (" Off ", False)])
def test_a_set_egress_probe_is_an_explicit_choice(raw: str, expected: bool) -> None:
    assert config.Settings.from_env({"SANDFORT_EGRESS_PROBE": raw}).egress_probe is expected


def test_an_egress_probe_that_is_not_a_boolean_raises_the_same_text() -> None:
    with pytest.raises(ValueError) as caught:
        config.Settings.from_env({"SANDFORT_EGRESS_PROBE": "maybe"})

    assert str(caught.value) == "SANDFORT_EGRESS_PROBE must be a boolean, got 'maybe'"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("", "alpine:3.20"), ("   ", "alpine:3.20"), (" busybox:1.36 ", "busybox:1.36")],
)
def test_the_probe_image_is_stripped_and_blank_means_the_default(raw: str, expected: str) -> None:
    settings = config.Settings.from_env({"SANDFORT_EGRESS_PROBE_IMAGE": raw})

    assert settings.egress_probe_image == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("", ""), (" 172.19.0.1 ", "172.19.0.1"), ("172.19.0.1:53", "172.19.0.1")],
)
def test_the_dns_sink_address_is_parsed_as_before(raw: str, expected: str) -> None:
    settings = config.Settings.from_env({"SANDFORT_EGRESS_DNS_SINK_ADDRESS": raw})

    assert settings.egress_dns_sink_address == expected


def test_a_bad_dns_sink_address_raises_the_same_text() -> None:
    with pytest.raises(ValueError) as caught:
        config.Settings.from_env({"SANDFORT_EGRESS_DNS_SINK_ADDRESS": "::1"})

    assert str(caught.value) == (
        "SANDFORT_EGRESS_DNS_SINK_ADDRESS '::1' is not a single IPv4 address"
        " (optionally with :53)"
    )


def test_the_moved_probe_parsing_lives_in_config_egress() -> None:
    assert callable(config_egress.egress_probe_settings_from)
    assert callable(config_egress.egress_route_settings_from)
    assert config_egress.DEFAULT_EGRESS_PROBE_IMAGE == "alpine:3.20"

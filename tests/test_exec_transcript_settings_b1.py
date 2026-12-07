"""Round 116 (B1): ``SANDFORT_EXEC_TRANSCRIPT_ORG_IDS``, the operator's per-org opt-in list.

The list names the orgs whose exec audit rows carry the redacted command text. It is empty by
default, so no org gets command text unless the operator names it. A bad entry fails at load
time with a message that names the variable and never echoes the value.
"""

from pathlib import Path

import pytest

from sandfort.config import Settings
from sandfort.exec_transcript import ENV_ORG_IDS, parse_org_ids

ROOT = Path(__file__).resolve().parents[1]
CONFIG_LINE_LIMIT = 990
NAME = "SANDFORT_EXEC_TRANSCRIPT_ORG_IDS"


def test_the_variable_name_is_the_documented_one() -> None:
    assert ENV_ORG_IDS == NAME


def test_the_default_is_an_empty_set() -> None:
    assert Settings().exec_transcript_org_ids == frozenset()
    assert Settings.from_env({}).exec_transcript_org_ids == frozenset()


def test_an_empty_variable_gives_an_empty_set() -> None:
    assert Settings.from_env({NAME: ""}).exec_transcript_org_ids == frozenset()
    assert parse_org_ids("") == frozenset()
    assert parse_org_ids("  ") == frozenset()


def test_two_org_ids_parse_to_both() -> None:
    settings = Settings.from_env({NAME: "org_a,org_b"})

    assert settings.exec_transcript_org_ids == frozenset({"org_a", "org_b"})


def test_spaces_around_entries_and_empty_entries_are_ignored() -> None:
    assert parse_org_ids(" org_a , org_b ,") == frozenset({"org_a", "org_b"})


def test_a_real_org_id_shape_is_accepted() -> None:
    real = "org_01JF8Z3K4M5N6P7Q8R9STVWXYZ"[:30]

    assert parse_org_ids(real) == frozenset({real})


@pytest.mark.parametrize(
    "raw, secret",
    [
        ("org a", "org a"),
        ("org_a,org b", "org b"),
        ("org_a;rm -rf /", "rm -rf"),
        ("org_" + "x" * 27, "x" * 27),  # 31 characters, one over the id width
        ("org_é", "é"),
    ],
)
def test_a_bad_entry_raises_naming_the_variable_not_the_value(raw: str, secret: str) -> None:
    with pytest.raises(ValueError) as raised:
        Settings.from_env({NAME: raw})

    shown = f"{raised.value!s}{raised.value!r}"
    assert NAME in shown
    assert secret not in shown


def test_thirty_characters_is_the_widest_accepted_id() -> None:
    widest = "org_" + "x" * 26

    assert parse_org_ids(widest) == frozenset({widest})


def test_config_py_stays_within_its_line_limit() -> None:
    lines = (ROOT / "src" / "sandfort" / "config.py").read_text(encoding="utf-8").splitlines()

    assert len(lines) <= CONFIG_LINE_LIMIT

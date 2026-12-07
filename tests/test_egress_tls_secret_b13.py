"""B13-1b.1: the parser of ``SANDFORT_EGRESS_TLS_SECRET`` (a separate secret from the egress one).

Pure function in ``sandfort/egress/tls_secret.py``. Empty means the mode is off. A set value is at
least 32 printable ASCII characters and differs from the egress secret. No message echoes a value.
"""

import ast
from pathlib import Path

import pytest

from sandfort.config import MIN_SESSION_SECRET_CHARS
from sandfort.egress import tls_secret
from sandfort.egress.tls_secret import (
    ENV_TLS_SECRET,
    MIN_TLS_SECRET_CHARS,
    egress_secrets_from,
    parse_tls_secret,
)

EGRESS = "egress-secret-b13-aaaaaaaaaaaaaaaaaaaaaa"
GOOD = "tls-secret-b13-bbbbbbbbbbbbbbbbbbbbbbbbbbb"
NAME = "SANDFORT_EGRESS_TLS_SECRET"


def parse(raw: str, egress: str = EGRESS) -> str:
    return parse_tls_secret(raw, egress_secret=egress, env_name=NAME)


def test_the_variable_name_is_exact() -> None:
    assert ENV_TLS_SECRET == NAME


def test_unset_or_empty_gives_empty_without_an_error() -> None:
    assert parse("") == ""
    assert parse("", egress="") == ""


def test_31_characters_are_refused_and_32_are_accepted() -> None:
    with pytest.raises(ValueError, match="at least 32 characters"):
        parse("a" * 31)
    assert parse("a" * 32) == "a" * 32


def test_a_value_equal_to_the_egress_secret_is_refused() -> None:
    with pytest.raises(ValueError, match="differ from SANDFORT_EGRESS_SECRET"):
        parse(EGRESS)


def test_a_value_is_not_a_clash_with_an_empty_egress_secret() -> None:
    assert parse(GOOD, egress="") == GOOD


@pytest.mark.parametrize(
    "bad",
    [
        "é" * 40,
        GOOD + "\n",
        GOOD + "\x00",
        GOOD + "\t",
        GOOD + " ",
        "a" * 16 + " " + "b" * 16,
        GOOD + "\x7f",
        GOOD + "☃",
    ],
)
def test_non_ascii_control_and_space_characters_are_refused(bad: str) -> None:
    with pytest.raises(ValueError, match="printable ASCII"):
        parse(bad)


def test_every_refusal_names_the_variable_and_never_the_value() -> None:
    for raw in ("a" * 31, EGRESS, GOOD + "\n", "é" * 40):
        with pytest.raises(ValueError) as raised:
            parse(raw)
        text = f"{raised.value!s} {raised.value!r}"
        assert NAME in text
        assert raw.strip() not in text


def test_the_minimum_equals_the_session_secret_minimum() -> None:
    assert MIN_TLS_SECRET_CHARS == 32
    assert MIN_TLS_SECRET_CHARS == MIN_SESSION_SECRET_CHARS


def test_the_module_imports_nothing_from_sandfort() -> None:
    tree = ast.parse(Path(tls_secret.__file__).read_text(encoding="utf-8"))
    names: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.append(node.module or "")
    assert all(name.split(".")[0] != "sandfort" for name in names), names


# ---- egress_secrets_from ------------------------------------------------------------------


def test_secrets_from_an_empty_source_are_both_empty() -> None:
    assert egress_secrets_from({}) == ("", "")


def test_secrets_from_returns_both_values() -> None:
    source = {"SANDFORT_EGRESS_SECRET": EGRESS, NAME: GOOD}
    assert egress_secrets_from(source) == (EGRESS, GOOD)


def test_the_egress_secret_too_short_message_is_byte_identical() -> None:
    with pytest.raises(ValueError) as raised:
        egress_secrets_from({"SANDFORT_EGRESS_SECRET": "short"})
    assert str(raised.value) == "SANDFORT_EGRESS_SECRET must be at least 32 characters"


def test_a_tls_secret_without_an_egress_secret_is_accepted() -> None:
    assert egress_secrets_from({NAME: GOOD}) == ("", GOOD)


def test_a_tls_secret_equal_to_the_egress_secret_is_refused_from_a_source() -> None:
    with pytest.raises(ValueError, match="differ from"):
        egress_secrets_from({"SANDFORT_EGRESS_SECRET": EGRESS, NAME: EGRESS})

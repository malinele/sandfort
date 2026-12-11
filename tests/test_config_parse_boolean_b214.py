"""B214: one boolean env parser, ``parse_boolean`` in ``sandfort.config_parse``.

The boolean parser used to exist three times (a closure in ``Settings.from_env``, ``_boolean`` in
``config_egress`` and ``audit_chain_accept_unkeyed_from`` in ``config_auth``), so a fourth copy
could drift. The words and the error text are pinned here from the documented behaviour: the
true words are 1, true, yes and on, the false words are 0, false, no and off, case and
surrounding blanks do not matter, an unset variable gives the default, and anything else raises
``ValueError`` naming the variable and quoting the raw value. The text "must be a boolean" must
occur in exactly one place across ``src/sandfort/config*.py``.
"""

from pathlib import Path

import pytest

import sandfort.config as config
import sandfort.config_auth as config_auth
import sandfort.config_parse as config_parse
from sandfort.config_parse import parse_boolean

ROOT = Path(__file__).resolve().parents[1]
CONFIG_FILES = sorted((ROOT / "src" / "sandfort").glob("config*.py"))
TRUE_WORDS = ("1", "true", "yes", "on")
FALSE_WORDS = ("0", "false", "no", "off")


@pytest.mark.parametrize("word", TRUE_WORDS)
def test_every_true_word_is_true_even_when_the_default_is_false(word: str) -> None:
    assert parse_boolean({"SANDFORT_X": word}, "X", False) is True


@pytest.mark.parametrize("word", FALSE_WORDS)
def test_every_false_word_is_false_even_when_the_default_is_true(word: str) -> None:
    assert parse_boolean({"SANDFORT_X": word}, "X", True) is False


@pytest.mark.parametrize("raw", ["TRUE", "True", "  yes  ", "\tOn\n", " 1 "])
def test_case_and_surrounding_blanks_do_not_matter_for_true(raw: str) -> None:
    assert parse_boolean({"SANDFORT_X": raw}, "X", False) is True


@pytest.mark.parametrize("raw", ["FALSE", "False", "  no  ", "\tOFF\n", " 0 "])
def test_case_and_surrounding_blanks_do_not_matter_for_false(raw: str) -> None:
    assert parse_boolean({"SANDFORT_X": raw}, "X", True) is False


@pytest.mark.parametrize("default", [True, False])
def test_an_unset_variable_gives_the_default(default: bool) -> None:
    assert parse_boolean({}, "X", default) is default
    assert parse_boolean({"SANDFORT_OTHER": "true"}, "X", default) is default


def test_the_name_is_read_with_the_sandfort_prefix_only() -> None:
    assert parse_boolean({"X": "true"}, "X", False) is False


@pytest.mark.parametrize("raw", ["maybe", "", "  ", "2", "truee", "y", "t", "enabled"])
def test_any_other_value_is_refused_with_the_name_and_the_raw_value(raw: str) -> None:
    with pytest.raises(ValueError) as caught:
        parse_boolean({"SANDFORT_X": raw}, "X", True)
    assert str(caught.value) == f"SANDFORT_X must be a boolean, got {raw!r}"


def test_the_error_text_for_maybe_is_exact() -> None:
    with pytest.raises(ValueError, match=r"^SANDFORT_X must be a boolean, got 'maybe'$"):
        parse_boolean({"SANDFORT_X": "maybe"}, "X", False)


def test_the_word_lists_live_in_config_parse_and_are_the_same_objects_everywhere() -> None:
    assert config_parse.TRUE_WORDS == TRUE_WORDS
    assert config_parse.FALSE_WORDS == FALSE_WORDS
    assert config_auth.TRUE_WORDS is config_parse.TRUE_WORDS
    assert config_auth.FALSE_WORDS is config_parse.FALSE_WORDS
    assert config.TRUE_WORDS is config_parse.TRUE_WORDS
    assert config.FALSE_WORDS is config_parse.FALSE_WORDS


def test_the_audit_chain_switch_uses_the_same_words_and_text() -> None:
    parse = config_auth.audit_chain_accept_unkeyed_from
    assert parse({}) is True
    assert parse({"SANDFORT_AUDIT_CHAIN_ACCEPT_UNKEYED": " Off "}) is False
    assert parse({"SANDFORT_AUDIT_CHAIN_ACCEPT_UNKEYED": "YES"}) is True
    with pytest.raises(ValueError, match="^SANDFORT_AUDIT_CHAIN_ACCEPT_UNKEYED must be a boolean"):
        parse({"SANDFORT_AUDIT_CHAIN_ACCEPT_UNKEYED": "maybe"})


def test_settings_from_env_and_the_egress_probe_switch_use_the_same_text() -> None:
    from sandfort.config_egress import egress_probe_settings_from

    limit_text = "^SANDFORT_RATE_LIMIT_ENABLED must be a boolean, got 'x'$"
    with pytest.raises(ValueError, match=limit_text):
        config.Settings.from_env({"SANDFORT_RATE_LIMIT_ENABLED": "x"})
    probe_text = "^SANDFORT_EGRESS_PROBE must be a boolean, got 'x'$"
    with pytest.raises(ValueError, match=probe_text):
        egress_probe_settings_from({"SANDFORT_EGRESS_PROBE": "x"})
    settings = config.Settings.from_env({"SANDFORT_RATE_LIMIT_ENABLED": " no "})
    assert settings.rate_limit_enabled is False
    assert egress_probe_settings_from({"SANDFORT_EGRESS_PROBE": "on"}).enabled is True


def test_the_text_must_be_a_boolean_occurs_once_across_the_config_modules() -> None:
    hits = [
        f"{path.name}:{number}"
        for path in CONFIG_FILES
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if "must be a boolean" in line
    ]
    assert len(CONFIG_FILES) >= 5
    assert hits == [hits[0]] and hits[0].startswith("config_parse.py:"), hits


def test_config_parse_reads_no_environment() -> None:
    text = (ROOT / "src" / "sandfort" / "config_parse.py").read_text(encoding="utf-8")
    assert "os.environ" not in text
    assert "os.getenv" not in text


def test_config_re_exports_parse_boolean_as_the_same_public_object() -> None:
    assert config.parse_boolean is config_parse.parse_boolean
    assert "parse_boolean" in config.__all__

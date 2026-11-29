"""Credential injection phase 1a (round 108): the ``egress_tls`` domain rules and migration."""

from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config

from sandfort.domain.egress_tls import (
    EgressTlsRule,
    check_egress_tls,
    rules_from_json,
    rules_to_json,
)

ROOT = Path(__file__).resolve().parents[1]
ALLOWLIST = ("api.example.com", ".example.org", "8.8.8.0/24")


class Refused(Exception):
    pass


def check(rules: list[EgressTlsRule] | None, allowlist: tuple[str, ...] | None = ALLOWLIST) -> None:
    check_egress_tls(rules, allowlist, Refused)


def test_none_always_passes_and_an_empty_list_needs_an_allowlist() -> None:
    check(None, None)
    check([])
    with pytest.raises(Refused, match="egress_allowlist"):
        check([], None)


def test_a_host_form_allowlist_entry_passes() -> None:
    check([EgressTlsRule(host="api.example.com", methods=("GET",), path_prefixes=("/v1/",))])


@pytest.mark.parametrize(
    ("rule", "fragment"),
    [
        (EgressTlsRule(host=".example.org"), "not a domain"),
        (EgressTlsRule(host="8.8.8.0/24"), "not a domain or a CIDR"),
        (EgressTlsRule(host="b.example.com"), "not an entry"),
        (EgressTlsRule(host="api.example.com", methods=()), "1 to 16"),
        (EgressTlsRule(host="api.example.com", methods=("GET", "GET")), "repeat"),
        (EgressTlsRule(host="api.example.com", methods=("get",)), "upper-case"),
        (EgressTlsRule(host="api.example.com", path_prefixes=()), "1 to 32"),
        (EgressTlsRule(host="api.example.com", path_prefixes=("/a", "/a")), "repeat"),
        (EgressTlsRule(host="api.example.com", path_prefixes=("a",)), "start with /"),
        (EgressTlsRule(host="api.example.com", path_prefixes=("/" + "a" * 600,)), "at most 512"),
        (EgressTlsRule(host="api.example.com", path_prefixes=("/a#b",)), "printable ASCII"),
        (EgressTlsRule(host="api.example.com", path_prefixes=("/a\\b",)), "printable ASCII"),
        (EgressTlsRule(host="api.example.com", path_prefixes=("/é",)), "printable ASCII"),
    ],
)
def test_a_bad_rule_is_refused(rule: EgressTlsRule, fragment: str) -> None:
    with pytest.raises(Refused, match=fragment):
        check([rule])


def test_a_repeated_host_is_refused() -> None:
    with pytest.raises(Refused, match="twice"):
        check([EgressTlsRule(host="api.example.com"), EgressTlsRule(host="api.example.com")])


def test_the_json_form_round_trips() -> None:
    rules = (EgressTlsRule(host="api.example.com", methods=("GET",), path_prefixes=None),)

    stored = rules_to_json(rules)

    assert stored == [{"host": "api.example.com", "methods": ["GET"], "path_prefixes": None}]
    assert rules_from_json(stored) == rules
    assert rules_to_json(None) is None
    assert rules_from_json(None) is None


def _config(tmp_path: Path) -> Config:
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", f"sqlite:///{tmp_path / 'migrate.db'}")
    return config


def _columns(tmp_path: Path) -> set[str]:
    engine = sa.create_engine(f"sqlite:///{tmp_path / 'migrate.db'}")
    try:
        return {column["name"] for column in sa.inspect(engine).get_columns("sandboxes")}
    finally:
        engine.dispose()


def test_the_migration_adds_and_drops_the_column_on_sqlite(tmp_path: Path) -> None:
    config = _config(tmp_path)

    command.upgrade(config, "0028")
    assert "egress_tls" not in _columns(tmp_path)
    command.upgrade(config, "head")
    assert "egress_tls" in _columns(tmp_path)
    command.downgrade(config, "0028")
    assert "egress_tls" not in _columns(tmp_path)
    command.upgrade(config, "head")
    assert "egress_tls" in _columns(tmp_path)

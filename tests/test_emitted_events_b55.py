"""The one list of event types the product emits, and how a webhook filter meets it (W1-L10)."""

import ast
from pathlib import Path

import pytest

from sandfort.domain.issue_report import ISSUE_ACTION
from sandfort.services.emitted_events import (
    EMITTED_EVENT_TYPES,
    ISSUE_REPORTED_EVENT,
    admits_any_emitted,
)
from sandfort.services.events import STATE_EVENTS
from sandfort.workers.webhook_dispatcher import matches

SRC = Path(__file__).resolve().parent.parent / "src" / "sandfort"
DOMAIN_MODULE = SRC / "domain" / "issue_report.py"


def test_the_emitted_types_are_the_five_of_today_plus_the_issue_report() -> None:
    assert EMITTED_EVENT_TYPES == frozenset(
        {
            "sandbox.created",
            "sandbox.started",
            "sandbox.stopped",
            "sandbox.deleted",
            "sandbox.error",
            "sandbox.issue_reported",
        }
    )
    assert isinstance(EMITTED_EVENT_TYPES, frozenset)


def test_the_issue_event_type_is_the_audit_action_name() -> None:
    assert ISSUE_REPORTED_EVENT == "sandbox.issue_reported"
    assert ISSUE_REPORTED_EVENT == ISSUE_ACTION


def test_every_state_event_is_listed() -> None:
    assert {str(value) for value in STATE_EVENTS.values()} < EMITTED_EVENT_TYPES


@pytest.mark.parametrize(
    "pattern", ["*", "sandbox.*", "sandbox.stopped", "sandbox.issue_reported", "sandbox.created"]
)
def test_a_filter_that_matches_an_emitted_type_is_admitted(pattern: str) -> None:
    assert admits_any_emitted(pattern) is True


@pytest.mark.parametrize(
    "pattern",
    [
        "snapshot.*",
        "sandbox.auto_stopped",
        "volume.created",
        "quota.exceeded",
        "sandbox",
        "sandbox.",
        "sandbox.start",
        "sandbox.stopped.*",
        ".*",
        "",
        "Sandbox.*",
    ],
)
def test_a_filter_that_matches_no_emitted_type_is_not_admitted(pattern: str) -> None:
    assert admits_any_emitted(pattern) is False


@pytest.mark.parametrize(
    "pattern",
    ["*", "sandbox.*", "sandbox.stopped", "snapshot.*", "sandbox.auto_stopped", "sandbox.", "x.*"],
)
def test_the_rule_is_the_dispatchers_rule(pattern: str) -> None:
    expected = any(matches([pattern], event_type) for event_type in EMITTED_EVENT_TYPES)

    assert admits_any_emitted(pattern) is expected


def _imports(path: Path) -> list[str]:
    names: list[str] = []
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Import):
            names.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.append(node.module or "")
    return names


def test_the_domain_module_imports_nothing_from_services() -> None:
    imports = _imports(DOMAIN_MODULE)

    assert not [name for name in imports if name.startswith("sandfort.services")]


def test_the_domain_module_imports_the_standard_library_only() -> None:
    imports = _imports(DOMAIN_MODULE)

    assert not [name for name in imports if name.split(".")[0] in {"sandfort", "pydantic"}]

"""The db layer and the domain share one stored-count ceiling (round 120 integration, B5).

Lane W1-A defined the ceiling in the db layer because the domain module belonged to lane W1-B.
Two definitions can drift, so the db repositories must take the value from the domain module.
"""

import ast
from pathlib import Path

from sandfort.db.repositories import egress_reporters, egress_summary
from sandfort.domain import egress_summary as domain

REPOSITORIES = Path(__file__).resolve().parents[1] / "src" / "sandfort" / "db" / "repositories"


def _assigned_names(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in tree.body:
        targets: list[ast.expr] = []
        if isinstance(node, ast.Assign):
            targets = list(node.targets)
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
        names.update(t.id for t in targets if isinstance(t, ast.Name))
    return names


def test_the_ceiling_is_the_number_the_typescript_sdk_can_carry() -> None:
    assert domain.MAX_STORED_COUNT == 2**53 - 1


def test_the_db_layer_uses_the_domain_ceiling() -> None:
    assert egress_summary.MAX_STORED_COUNT == domain.MAX_STORED_COUNT
    assert egress_reporters.MAX_STORED_COUNT == domain.MAX_STORED_COUNT


def test_no_db_repository_defines_its_own_ceiling() -> None:
    for name in ("egress_summary.py", "egress_reporters.py", "egress_watermarks.py"):
        assert "MAX_STORED_COUNT" not in _assigned_names(REPOSITORIES / name), name

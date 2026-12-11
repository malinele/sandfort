"""B212: the domain import contract forbids every other top-level part of the server.

The import-linter contract "domain depends on stdlib and pydantic only" lists the modules the
domain package must not import. A part of `src/sandfort` that is missing from that list is held
by review only, so a new top-level package or module has to be added to the list or the domain
rule silently weakens. This test computes the parts from the source tree: a top-level package
(a directory with `__init__.py`, so `__pycache__` is skipped) or module (`*.py`) other than
`domain` and `__init__`, and asserts that each `sandfort.<name>` is in `forbidden_modules`.
It reads `pyproject.toml` and the source tree only, both of which the public export keeps.
"""

import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "sandfort"
CONTRACT = "domain depends on stdlib and pydantic only"
ALLOWED = {"domain", "__init__"}


def _forbidden(pyproject_text: str) -> set[str]:
    data = tomllib.loads(pyproject_text)
    for contract in data["tool"]["importlinter"]["contracts"]:
        if contract["name"] == CONTRACT:
            assert contract["type"] == "forbidden"
            assert contract["source_modules"] == ["sandfort.domain"]
            return set(contract["forbidden_modules"])
    raise AssertionError(f"contract {CONTRACT!r} not found")


def _top_level_parts(src: Path) -> set[str]:
    names: set[str] = set()
    for entry in src.iterdir():
        if entry.is_dir() and (entry / "__init__.py").is_file():
            names.add(entry.name)
        elif entry.is_file() and entry.suffix == ".py":
            names.add(entry.stem)
    return names - ALLOWED


def _missing(src: Path, pyproject_text: str) -> list[str]:
    forbidden = _forbidden(pyproject_text)
    parts = _top_level_parts(src)
    return sorted(f"sandfort.{n}" for n in parts if f"sandfort.{n}" not in forbidden)


def _pyproject() -> str:
    return (ROOT / "pyproject.toml").read_text(encoding="utf-8")


def test_every_top_level_part_of_the_server_is_forbidden_to_the_domain() -> None:
    missing = _missing(SRC, _pyproject())
    assert missing == [], f"{len(missing)} parts missing from forbidden_modules: {missing}"


def test_the_domain_package_itself_is_not_in_its_own_forbidden_list() -> None:
    assert "sandfort.domain" not in _forbidden(_pyproject())


def test_the_third_party_names_stay_forbidden() -> None:
    assert {"fastapi", "sqlalchemy"} <= _forbidden(_pyproject())


def test_a_new_top_level_module_and_a_new_package_are_found_missing(tmp_path: Path) -> None:
    (tmp_path / "__init__.py").write_text("")
    (tmp_path / "domain").mkdir()
    (tmp_path / "domain" / "__init__.py").write_text("")
    (tmp_path / "newmod.py").write_text("")
    (tmp_path / "newpkg").mkdir()
    (tmp_path / "newpkg" / "__init__.py").write_text("")
    (tmp_path / "__pycache__").mkdir()
    (tmp_path / "notpkg").mkdir()
    text = (
        "[[tool.importlinter.contracts]]\n"
        f'name = "{CONTRACT}"\ntype = "forbidden"\nsource_modules = ["sandfort.domain"]\n'
        'forbidden_modules = ["sandfort.newmod"]\n'
    )
    assert _missing(tmp_path, text) == ["sandfort.newpkg"]

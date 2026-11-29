"""Round 107 (B53, B48 doc part): the uvicorn upper bound and the entry point that raises nofile.

The log redaction (``install_log_redaction``) reads uvicorn's access and websocket log
arguments, and uvicorn 0.55.0 changed the logged path on its release day (round 104b). uvicorn
is pre-1.0, so a minor can change that shape again. The bound makes a new minor an explicit
step: raise it only after the redaction tests pass on the new minor.
"""

import tomllib
from importlib.metadata import version
from pathlib import Path

import pytest
from packaging.requirements import Requirement
from packaging.version import Version

ROOT = Path(__file__).resolve().parent.parent
AGENTS = ROOT / "AGENTS.md"
UPPER_BOUND = Version("0.56")
AGENTS_SENTENCE = (
    "`uvicorn --factory` does not raise the open-file limit. "
    "Start with `sandfort-server` or `python -m sandfort.main` to get it."
)
OPERATIONS_SENTENCE = (
    "`uvicorn --factory sandfort.main:create_app` skips this step, "
    "so start with `sandfort-server` or `python -m sandfort.main` to get it."
)
RAISE_SENTENCE = (
    "`sandfort-server` raises its soft `RLIMIT_NOFILE` to the hard limit at start-up "
    "(at most 1048576), because Docker gives a container a soft limit of 1024."
)


def _uvicorn_requirements(entries: list[str]) -> list[Requirement]:
    """The uvicorn requirements that apply on this Python and platform.

    Every uvicorn line must apply here: a marker that switches the bound off on the project
    Python (``python_version < '3.0'``) would leave the line in the file and the bound gone, so
    a line whose marker evaluates false fails the test instead of being skipped.
    """
    found = [req for req in map(Requirement, entries) if req.name == "uvicorn"]
    inactive = [str(req) for req in found if req.marker and not req.marker.evaluate()]
    assert not inactive, f"uvicorn requirement does not apply on this Python: {inactive}"
    return found


def _project() -> dict[str, object]:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert isinstance(project, dict)
    return project


def _upper_bounds(requirement: Requirement) -> list[Version]:
    return [Version(spec.version) for spec in requirement.specifier if spec.operator == "<"]


def test_runtime_dependency_has_the_uvicorn_upper_bound() -> None:
    dependencies = _project()["dependencies"]
    assert isinstance(dependencies, list)
    [requirement] = _uvicorn_requirements(dependencies)
    assert _upper_bounds(requirement) == [UPPER_BOUND]


def test_dev_extra_has_the_same_uvicorn_upper_bound() -> None:
    extras = _project()["optional-dependencies"]
    assert isinstance(extras, dict)
    [requirement] = _uvicorn_requirements(extras["dev"])
    assert _upper_bounds(requirement) == [UPPER_BOUND]


def test_installed_uvicorn_is_inside_the_bound() -> None:
    assert Version(version("uvicorn")) < UPPER_BOUND


def test_agents_md_says_the_dev_server_skips_the_open_file_limit() -> None:
    text = AGENTS.read_text(encoding="utf-8")
    [line] = [line for line in text.splitlines() if "open-file limit" in line]
    assert line.strip() == AGENTS_SENTENCE


def test_operations_md_names_the_entry_points_that_raise_the_limit() -> None:
    text = (ROOT / "docs" / "operations.md").read_text(encoding="utf-8")
    [sentence] = [line for line in text.splitlines() if "skips this step" in line]
    assert sentence.strip() == OPERATIONS_SENTENCE


def test_operations_md_says_sandfort_server_raises_the_limit_and_the_factory_does_not() -> None:
    text = (ROOT / "docs" / "operations.md").read_text(encoding="utf-8")
    lines = text.splitlines()
    [last] = [i for i, line in enumerate(lines) if "skips this step" in line]
    first = max(i for i in range(last) if lines[i].startswith("- "))
    paragraph = " ".join(" ".join(lines[first : last + 1]).split())
    assert RAISE_SENTENCE in paragraph
    assert OPERATIONS_SENTENCE in paragraph
    assert paragraph.count("RLIMIT_NOFILE") == 1
    assert " not " not in f" {RAISE_SENTENCE} "
    assert paragraph.index(RAISE_SENTENCE) < paragraph.index(OPERATIONS_SENTENCE)


def test_only_main_raises_the_limit_and_both_documented_entry_points_run_main() -> None:
    scripts = _project()["scripts"]
    assert isinstance(scripts, dict)
    assert scripts["sandfort-server"] == "sandfort.main:main"
    main_text = (ROOT / "src" / "sandfort" / "main.py").read_text(encoding="utf-8")
    before_main, main_and_after = main_text.split("\ndef main(", 1)
    main_body, module_tail = main_and_after.split("\nif __name__", 1)
    assert "raise_open_file_limit(" in main_body
    assert "raise_open_file_limit(" not in before_main
    assert "main()" in module_tail


def test_uvicorn_marker_that_never_applies_is_rejected() -> None:
    with pytest.raises(AssertionError, match="does not apply"):
        _uvicorn_requirements(["uvicorn<0.56; python_version < '3.0'"])


def test_uvicorn_marker_that_applies_here_is_accepted() -> None:
    [req] = _uvicorn_requirements(["uvicorn<0.56; python_version >= '3.12'"])
    assert _upper_bounds(req) == [UPPER_BOUND]

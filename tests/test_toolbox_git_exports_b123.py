"""B123a: the git toolbox helpers moved to ``git_output`` and stay importable from ``git``."""

from pathlib import Path

import pytest

from sandfort.toolbox import git, git_output

MOVED = [
    "GitOutput",
    "RepoStatus",
    "FileStatus",
    "clone_argv",
    "commit_argv",
    "parse_status",
    "is_git_missing",
    "is_missing_identity",
    "IDENTITY_MARKERS",
    "GIT_MISSING",
    "GIT_MISSING_MESSAGE",
    "MISSING_IDENTITY_MESSAGE",
    "COMMIT_LOCALE_ENV",
    "_check_text",
    "_check_files",
    "_failure",
    "_text",
]
STAYING = [
    "GitToolbox",
    "REMOTE_TIMEOUT_S",
    "REMOTE_ENV",
    "ISOLATED_CONFIG_ENV",
    "HARDENING_OVERRIDES",
    "EDITOR_ENV",
    "credential_overrides",
    "refuse_unsafe_config",
    "config_list_argv",
]


@pytest.mark.parametrize("name", MOVED)
def test_moved_name_is_the_same_object_in_both_modules(name: str) -> None:
    assert getattr(git, name) is getattr(git_output, name)


@pytest.mark.parametrize("name", STAYING)
def test_name_still_importable_from_git(name: str) -> None:
    assert hasattr(git, name)


def test_git_module_stays_small_and_output_under_limit() -> None:
    root = Path(git.__file__).parent
    assert len((root / "git.py").read_text().splitlines()) <= 395
    assert len((root / "git_output.py").read_text().splitlines()) < 400


PARENT_ALL = ["HARDENING_OVERRIDES", "ISOLATED_CONFIG_ENV", "GitToolbox", "credential_overrides"]


def test_all_still_lists_every_name_it_listed_before_the_move() -> None:
    assert set(PARENT_ALL) <= set(git.__all__)


def test_all_names_resolve() -> None:
    assert all(hasattr(git, name) for name in git.__all__)

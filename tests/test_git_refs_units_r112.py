"""Round 112 (B109): units on ``sandfort.toolbox.git_refs``.

``check_ref_name`` accepts a plain branch (or remote) name and refuses a refspec, a full ref
and every shape ``git check-ref-format --branch`` refuses. ``SyncTarget`` (moved from
``sandfort.toolbox.git``) requires ``branch`` with ``remote_url``, builds the refspecs git
gets, and the tracking update argv a push to the bound url runs afterwards. The behavior
through the routes is in ``tests/test_toolbox_git_refs_r112.py``.
"""

from pathlib import Path

import pytest

from sandfort.errors import Unprocessable
from sandfort.toolbox.git_refs import SyncTarget, check_ref_name
from test_toolbox_git import HARDENING, ISOLATE, REPO, URL
from test_toolbox_git_refs_r112 import NOT_BRANCH_NAMES, PULL_REFSPEC, PUSH_REFSPEC, UPDATE_REF

ROOT = Path(__file__).resolve().parents[1]
GIT_PY = ROOT / "src" / "sandfort" / "toolbox" / "git.py"
GIT_REFS_PY = ROOT / "src" / "sandfort" / "toolbox" / "git_refs.py"
# git.py was 568 lines when git-env and git-egress landed. It is over the 400 line rule
# already, so this lane must not grow it.
GIT_PY_LINES_BEFORE_ROUND_112_REFS = 568
LINE_LIMIT = 400
BRANCH_NAMES = [
    "main",
    "feature/x",
    "release-1.2",
    "a@b",
    "x.locked",
    "v1.0",
    "user/name_1",
    "c++fix",
    "a+b",
    "trailing+",
]
TS_README = ROOT / "sdk" / "typescript" / "README.md"


@pytest.mark.parametrize("name", NOT_BRANCH_NAMES)
def test_check_ref_name_refuses(name: str) -> None:
    with pytest.raises(Unprocessable) as caught:
        check_ref_name(name, "branch")
    assert caught.value.details == {"field": "branch"}


@pytest.mark.parametrize("name", BRANCH_NAMES)
def test_check_ref_name_accepts(name: str) -> None:
    check_ref_name(name, "branch")


def test_refspecs_by_name_are_unchanged() -> None:
    assert SyncTarget("origin", "main", None, None).refspecs("push") == ["main"]
    assert SyncTarget("origin", "HEAD:main", None, None).refspecs("push") == ["HEAD:main"]
    assert SyncTarget("origin", None, None, None).refspecs("pull") == []


def test_refspecs_against_the_bound_url() -> None:
    url_bound = SyncTarget("origin", "main", None, URL)
    url_remote = SyncTarget(URL, "main", None, URL)

    assert url_bound.refspecs("push") == [PUSH_REFSPEC]
    assert url_bound.refspecs("pull") == [PULL_REFSPEC]
    assert url_remote.refspecs("push") == [PUSH_REFSPEC]
    assert url_remote.refspecs("pull") == ["refs/heads/main"]


def test_tracking_update_only_after_a_push_to_the_bound_url_of_a_named_remote() -> None:
    url_bound = SyncTarget("origin", "main", None, URL)

    assert SyncTarget("origin", "main", None, None).tracking_update_argv("push", REPO) is None
    assert url_bound.tracking_update_argv("pull", REPO) is None
    assert SyncTarget(URL, "main", None, URL).tracking_update_argv("push", REPO) is None
    expected = [*ISOLATE, "git", "-C", REPO, *HARDENING, *UPDATE_REF]
    assert url_bound.tracking_update_argv("push", REPO) == expected


def test_validated_requires_a_branch_only_with_remote_url() -> None:
    assert SyncTarget("origin", None, None, None).validated() is None
    assert SyncTarget("origin", "HEAD:main", None, None).validated() is None
    with pytest.raises(Unprocessable) as caught:
        SyncTarget("origin", None, None, URL).validated()
    assert caught.value.details == {"field": "branch"}
    with pytest.raises(Unprocessable) as caught:
        SyncTarget("a b", "main", None, URL).validated()
    assert caught.value.details == {"field": "remote"}
    assert SyncTarget("origin", "main", None, URL).validated() == URL
    assert SyncTarget(URL, "main", None, URL).validated() == URL


def test_git_py_does_not_grow_and_git_refs_stays_small() -> None:
    assert (
        len(GIT_PY.read_text(encoding="utf-8").splitlines()) <= GIT_PY_LINES_BEFORE_ROUND_112_REFS
    )
    assert len(GIT_REFS_PY.read_text(encoding="utf-8").splitlines()) < LINE_LIMIT


def test_a_plus_inside_a_name_is_a_valid_branch_and_remote_with_remote_url() -> None:
    assert SyncTarget("origin", "c++fix", None, URL).validated() == URL
    assert SyncTarget("up+stream", "a+b", None, URL).validated() == URL
    assert SyncTarget("origin", "c++fix", None, URL).refspecs("push") == [
        "refs/heads/c++fix:refs/heads/c++fix"
    ]
    with pytest.raises(Unprocessable):
        SyncTarget("origin", "+c++fix", None, URL).validated()


def test_the_typescript_readme_credential_example_names_the_branch() -> None:
    text = TS_README.read_text(encoding="utf-8")
    section = text.split("## Git credentials", 1)[1].split("\n## ", 1)[0]
    example = section.split("```ts", 1)[1].split("```", 1)[0]

    assert "remoteUrl:" in example
    assert 'branch: "main"' in example
    assert "`branch` is required with `remoteUrl`" in section
    assert "422" in section.split("`branch` is required with `remoteUrl`", 1)[1]


def test_the_changelog_migration_names_the_refspec_and_full_ref_refusal() -> None:
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    migration = [
        line
        for line in text.splitlines()
        if line.startswith("- Migration.") and "names a tag through `branch`" in line
    ]

    assert len(migration) == 1
    assert "refspec or a full ref" in migration[0]
    assert "refs/for/*" in migration[0]

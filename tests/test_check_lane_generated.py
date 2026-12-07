"""Secret rule of scripts/check_lane.py for generated, single-line files (B193, round 118).

``site/docs/openapi.json`` is one minified line and its prose already matches the redaction rules
(auth header words followed by a plain word). Every regeneration changes that one line, so a
line based rule would report it every time. The rule compares the secret matches of the branch
file with those of the base file and reports only matches that are new. Secret-shaped strings
are assembled at run time so this file never holds one literally.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from check_lane_support import (
    _check,
    _git,
    _lane,
    _lane_steps,
    _violations,
    _write,
    make_repo,
)

SPEC = "site/docs/openapi.json"
AWS_KEY = "AKIA" + "ABCDEFGH12345678"
BEARER_CREDENTIAL = "Bearer " + "abcdef0123456789xyz"
OLD_MATCH = "bearer" + " and"
PROSE = f"Send the key as a {OLD_MATCH} keep it secret"


def _minified(version: str, extra: str = "") -> str:
    paths = {f"/v1/sandboxes/{n}/operation": {"get": {"summary": f"Operation {n}"}}
             for n in range(30)}
    doc = {"info": {"version": version, "description": PROSE + extra}, "paths": paths}
    return json.dumps(doc, separators=(",", ":"))


def _commit_on_main(repo: Path, rel: str, text: str) -> None:
    _write(repo, rel, text)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", f"base {rel}")


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = make_repo(tmp_path)
    _commit_on_main(root, SPEC, _minified("1"))
    return root


def _secret_lines(done: subprocess.CompletedProcess[str]) -> list[str]:
    return [ln for ln in _violations(done) if " secret " in ln]


def test_the_prose_in_the_spec_really_matches_the_redaction_rules() -> None:
    """Guards the fixture: without the match there is nothing for the rule to tell apart."""
    assert OLD_MATCH in _minified("1")


def test_regenerating_the_spec_without_a_new_match_passes(repo: Path) -> None:
    _lane(repo, {SPEC: _minified("2")})
    done = _check(repo, [SPEC])
    assert done.returncode == 0, done.stdout


def test_adding_a_real_token_to_the_spec_is_a_violation(repo: Path) -> None:
    _lane(repo, {SPEC: _minified("2", f" key {AWS_KEY}")})
    done = _check(repo, [SPEC])
    assert done.returncode == 1, done.stdout
    hits = _secret_lines(done)
    assert len(hits) == 1 and SPEC in hits[0] and "aws access key" in hits[0]
    assert AWS_KEY not in done.stdout


def test_a_new_product_rule_match_next_to_the_old_one_is_a_violation(repo: Path) -> None:
    _lane(repo, {SPEC: _minified("2", f" use {BEARER_CREDENTIAL}")})
    done = _check(repo, [SPEC])
    assert done.returncode == 1, done.stdout
    assert len(_secret_lines(done)) == 1 and "abcdef0123456789xyz" not in done.stdout


def test_an_edited_old_match_counts_as_new(repo: Path) -> None:
    """The comparison is on the matched text, so a changed match is reported."""
    _lane(repo, {SPEC: _minified("2").replace(OLD_MATCH, OLD_MATCH + "x0123456789")})
    done = _check(repo, [SPEC])
    assert done.returncode == 1 and len(_secret_lines(done)) == 1


def test_a_new_file_with_the_same_content_is_scanned_in_full(repo: Path) -> None:
    _lane(repo, {"site/docs/copy.json": _minified("1")})
    done = _check(repo, ["site/docs/copy.json"])
    assert done.returncode == 1 and len(_secret_lines(done)) == 1


def test_a_spec_that_is_not_in_the_base_is_scanned_in_full(tmp_path: Path) -> None:
    root = make_repo(tmp_path)
    _lane(root, {SPEC: _minified("1")})
    done = _check(root, [SPEC])
    assert done.returncode == 1 and len(_secret_lines(done)) == 1


def test_a_spec_added_back_after_a_deleting_commit_is_scanned_in_full_at_that_commit(
    repo: Path,
) -> None:
    """Each commit is judged against its parent, so a file that is new there has no baseline."""
    _lane_steps(repo, [{SPEC: None}, {SPEC: _minified("2")}])
    sha = _git(repo, "rev-parse", "lane")
    hits = _secret_lines(_check(repo, [SPEC]))
    assert len(hits) == 1 and sha[:12] in hits[0]


def test_any_single_line_file_gets_the_same_treatment(tmp_path: Path) -> None:
    root = make_repo(tmp_path)
    _commit_on_main(root, "docs/one.json", _minified("1"))
    _lane(root, {"docs/one.json": _minified("2")})
    assert _check(root, ["docs/one.json"]).returncode == 0
    _lane(root, {"docs/one.json": _minified("3", f" {AWS_KEY}")}, name="bad")
    assert _check(root, ["docs/one.json"], branch="bad").returncode == 1


def test_a_single_line_file_that_becomes_longer_is_judged_against_the_base_line(
    tmp_path: Path,
) -> None:
    root = make_repo(tmp_path)
    _commit_on_main(root, "docs/one.json", _minified("1"))
    _lane(root, {"docs/one.json": _minified("2") + "\n" + f"k = '{AWS_KEY}'\n"})
    done = _check(root, ["docs/one.json"])
    assert done.returncode == 1 and len(_secret_lines(done)) == 1


def test_a_multi_line_file_that_is_not_a_known_copy_is_not_compared(tmp_path: Path) -> None:
    root = make_repo(tmp_path)
    _commit_on_main(root, "docs/many.txt", "head\n" + PROSE + "\ntail\n")
    _lane(root, {"docs/many.txt": "head\ntail\n" + PROSE + "\n"})
    done = _check(root, ["docs/many.txt"])
    assert done.returncode == 1 and len(_secret_lines(done)) == 1


def test_a_known_copy_that_is_pretty_printed_is_compared_by_match(tmp_path: Path) -> None:
    root = make_repo(tmp_path)
    _commit_on_main(root, SPEC, "{\n  \"a\": \"" + PROSE + "\",\n  \"v\": 1\n}\n")
    _lane(root, {SPEC: "{\n  \"v\": 2,\n  \"a\": \"" + PROSE + "\"\n}\n"})
    assert _check(root, [SPEC]).returncode == 0
    _lane(root, {SPEC: "{\n  \"v\": 2,\n  \"a\": \"" + PROSE + f" {AWS_KEY}\"\n}}\n"}, name="bad")
    assert _check(root, [SPEC], branch="bad").returncode == 1


def test_a_renamed_single_line_file_is_judged_against_the_old_file(tmp_path: Path) -> None:
    root = make_repo(tmp_path)
    _commit_on_main(root, "docs/old.json", _minified("1"))
    _lane(root, {"docs/old.json": None, "docs/new.json": _minified("2")})
    assert _git(root, "diff", "--raw", "-M", "main", "lane").split()[4][0] == "R"
    done = _check(root, ["docs/old.json", "docs/new.json"])
    assert done.returncode == 0, done.stdout
    _lane(root, {"docs/old.json": None, "docs/new.json": _minified("2", f" {AWS_KEY}")},
          name="bad")
    assert _check(root, ["docs/old.json", "docs/new.json"], branch="bad").returncode == 1


def test_a_swapped_provider_token_counts_as_new(tmp_path: Path) -> None:
    """The text of a provider match is compared too, not only its kind."""
    other_key = "AKIA" + "ZYXWVUTS87654321"
    root = make_repo(tmp_path)
    _commit_on_main(root, "docs/one.json", _minified("1", f" {AWS_KEY}"))
    _lane(root, {"docs/one.json": _minified("2", f" {other_key}")})
    done = _check(root, ["docs/one.json"])
    assert done.returncode == 1 and len(_secret_lines(done)) == 1
    assert AWS_KEY not in done.stdout and other_key not in done.stdout
    _lane(root, {"docs/one.json": _minified("3", f" {AWS_KEY}")}, name="same")
    assert _check(root, ["docs/one.json"], branch="same").returncode == 0


def test_an_exception_for_the_spec_still_waives_a_new_match(repo: Path) -> None:
    _lane(repo, {SPEC: _minified("2", f" {AWS_KEY}")})
    done = _check(repo, [SPEC], "--exception", f"{SPEC}=fixture value")
    assert done.returncode == 0 and "fixture value" in done.stdout


# ---- every commit of the branch -----------------------------------------------------------

def test_two_regenerating_commits_pass(repo: Path) -> None:
    _lane_steps(repo, [{SPEC: _minified("2")}, {SPEC: _minified("3")}])
    done = _check(repo, [SPEC])
    assert done.returncode == 0, done.stdout


def test_a_token_added_in_one_commit_and_removed_in_the_next_is_found(repo: Path) -> None:
    _lane_steps(repo, [{SPEC: _minified("2", f" {AWS_KEY}")}, {SPEC: _minified("3")}])
    sha = _git(repo, "rev-parse", "lane~1")
    done = _check(repo, [SPEC])
    hits = _secret_lines(done)
    assert done.returncode == 1 and len(hits) == 1 and sha[:12] in hits[0]
    assert AWS_KEY not in done.stdout


def test_a_token_added_in_the_second_commit_is_found_against_the_first(repo: Path) -> None:
    _lane_steps(repo, [{SPEC: _minified("2")}, {SPEC: _minified("3", f" {AWS_KEY}")}])
    done = _check(repo, [SPEC])
    assert done.returncode == 1 and len(_secret_lines(done)) == 1


def test_a_token_kept_by_a_later_commit_is_judged_per_commit(repo: Path) -> None:
    """Commit 2 changes a line that already holds the token, the net diff reports it once."""
    token_spec = _minified("2", f" {AWS_KEY}")
    _lane_steps(repo, [{SPEC: token_spec}, {SPEC: token_spec.replace('"2"', '"3"')}])
    done = _check(repo, [SPEC])
    assert done.returncode == 1 and len(_secret_lines(done)) == 1


def test_a_flagged_line_without_a_nameable_match_is_one_fragment(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed: if the product rules flag a line but no pattern names the match (for example
    after the product module renames its pattern lists), the whole line is the fragment, so a
    changed line of a compared file is still reported as new."""
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts"))
    import check_lane_secrets as secrets

    monkeypatch.setattr(secrets, "_product_patterns", lambda: ())
    flagged = secrets.secret_fragments("plain words", lambda line: (line, True))
    assert flagged == [(secrets.PRODUCT_LABEL, "plain words")]
    assert secrets.secret_fragments("plain words", lambda line: (line, False)) == []
    known = frozenset(flagged)
    assert secrets.line_findings([(7, "other words")], lambda line: (line, True), known)
    assert secrets.line_findings([(7, "plain words")], lambda line: (line, True), known) == []

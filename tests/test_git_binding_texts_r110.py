"""Round 110 close: the public git texts state the limits of the credentialed binding.

A ``filter.*`` driver is not refused (Git LFS sets it). Since round 115 (B97b) a credentialed
pull fetches under the askpass helper and merges or rebases after it is removed, so a filter
command planted in the repository config runs without the credential (round 116, B97b-2
rewords the texts that still said "with the credential in reach"). The ``-c http.proxy=`` pin
turns off the env proxies for a credentialed call. The OpenAPI field and route texts, the
Python SDK docstring and ``docs/security.md`` must say so and must not claim more.
"""

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python" / "src"))

import sandfort_sdk.git as sdk_git  # noqa: E402

from sandfort.api.openapi_descriptions import _GIT, DESCRIPTIONS  # noqa: E402
from sandfort.api.schemas.toolbox_git import REMOTE_URL_DESCRIPTION  # noqa: E402

OVERCLAIM = re.compile(r"cannot send the (credential|token) to another host")
SPEC = ROOT / "openapi" / "sandfort.v1.json"
SECURITY = ROOT / "docs" / "security.md"
TS_README = ROOT / "sdk" / "typescript" / "README.md"
TS_GIT = ROOT / "sdk" / "typescript" / "src" / "git.ts"
# The wording before round 111 (B114): it said the sandbox cannot redirect the token.
OLD_BINDING = re.compile(r"cannot redirect the (credential|token)|binds the token to this host")
# The pull wording before round 116 (B97b-2): one ``git pull`` inside the helper's lifetime.
OLD_PULL = "with the credential in reach"
TWO_STEP = "the merge or rebase runs after the helper is removed"


def flat(text: str) -> str:
    return " ".join(text.split())


def test_remote_url_text_names_the_filter_and_promisor_exceptions() -> None:
    text = flat(REMOTE_URL_DESCRIPTION)

    assert not OVERCLAIM.search(text)
    assert "`filter.*`" in text
    assert "promisor remote" in text
    assert OLD_PULL not in text
    assert TWO_STEP in text


def test_pull_route_text_names_the_filter_exception() -> None:
    text = flat(DESCRIPTIONS[("POST", _GIT + "/pull")])

    assert "`filter.*`" in text
    assert OLD_PULL not in text
    assert TWO_STEP in text
    assert "run without the credential" in text
    assert "409 `CONFLICT` with `exit_code` 128" in text
    assert "`branch.<current>.rebase` before `pull.rebase`, then `pull.ff`" in text


def test_push_route_text_says_filter_keys_are_not_refused() -> None:
    assert "`filter.*` keys are not refused" in flat(DESCRIPTIONS[("POST", _GIT + "/push")])


def test_sdk_git_docstring_names_the_filter_exception() -> None:
    text = flat(sdk_git.__doc__ or "")

    assert not OVERCLAIM.search(text)
    assert "``filter.*``" in text


def test_committed_spec_carries_no_overclaim() -> None:
    assert not OVERCLAIM.search(flat(SPEC.read_text(encoding="utf-8")))
    assert "`filter.*`" in json.dumps(json.loads(SPEC.read_text(encoding="utf-8")))


def test_committed_spec_carries_the_two_step_pull() -> None:
    text = flat(json.dumps(json.loads(SPEC.read_text(encoding="utf-8"))))

    assert OLD_PULL not in text
    assert TWO_STEP in text


def test_security_doc_says_the_proxy_pin_turns_off_env_proxies() -> None:
    section = flat(SECURITY.read_text(encoding="utf-8")).split("What the binding does not cover")[1]
    section = section.split("A snapshot taken during the operation")[0]

    assert "among them the proxy variables" not in section
    assert "turns off every proxy for a credentialed call, also one set in the environment" in (
        section
    )
    assert "`core.attributesFile`" in section


def ts_git_section() -> str:
    text = flat(TS_README.read_text(encoding="utf-8"))
    return text.split("## Git credentials")[1].split("## Code contexts")[0]


def test_typescript_readme_drops_the_old_binding_claim() -> None:
    section = ts_git_section()

    assert not OLD_BINDING.search(section)
    assert not OVERCLAIM.search(section)
    assert "any credential handed to a sandbox is disclosed to the code running there" in section
    assert "`filter.*` drivers are not refused" in section
    assert "promisor remote" in section


def test_typescript_remote_url_jsdoc_drops_the_old_binding_claim() -> None:
    jsdoc = flat(re.sub(r"^\s*\* ?", "", TS_GIT.read_text(encoding="utf-8"), flags=re.M))

    assert not OLD_BINDING.search(jsdoc)
    assert not OVERCLAIM.search(jsdoc)
    assert "disclosed to the code running there" in jsdoc
    assert "`filter.*` is not refused" in jsdoc
    assert "not a guarantee" in jsdoc

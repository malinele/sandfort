"""Round 113 review: the B98 and B116 wording is pinned in every public git text.

The OpenAPI ``remote_url`` text, the Python SDK docstring, the TypeScript README and the
``remoteUrl`` JSDoc must agree: a promisor remote at another path gets no token (not "can
receive it"), and a submodule checkout cannot be pushed or pulled with a credential (422).
``docs/security.md`` names the Git LFS endpoint and the ``.git`` redirect case.
"""

import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python" / "src"))

import sandfort_sdk.git as sdk_git  # noqa: E402

from sandfort.api.schemas.toolbox_git import REMOTE_URL_DESCRIPTION  # noqa: E402

NO_TOKEN = "gets no token"
SUBMODULE = "submodule checkout cannot be pushed or pulled with a credential"
OLD_WORDING = "can receive it"


def flat(text: str) -> str:
    return " ".join(text.split())


def _ts_readme() -> str:
    text = flat((ROOT / "sdk" / "typescript" / "README.md").read_text(encoding="utf-8"))
    return text.split("## Git credentials")[1].split("## Code contexts")[0]


def _ts_jsdoc() -> str:
    raw = (ROOT / "sdk" / "typescript" / "src" / "git.ts").read_text(encoding="utf-8")
    return flat(re.sub(r"^\s*\* ?", "", raw, flags=re.M))


def _spec_text() -> str:
    spec = json.loads((ROOT / "openapi" / "sandfort.v1.json").read_text(encoding="utf-8"))
    return flat(json.dumps(spec))


TEXTS = {
    "openapi field text": lambda: flat(REMOTE_URL_DESCRIPTION),
    "committed openapi spec": _spec_text,
    "python sdk docstring": lambda: flat(sdk_git.__doc__ or ""),
    "typescript readme": _ts_readme,
    "typescript jsdoc": _ts_jsdoc,
}


@pytest.mark.parametrize("name", TEXTS)
def test_public_texts_carry_the_round_113_wording(name: str) -> None:
    text = TEXTS[name]()

    assert OLD_WORDING not in text
    assert NO_TOKEN in text
    assert SUBMODULE in text


def test_security_doc_names_the_lfs_endpoint_and_the_git_suffix_redirect() -> None:
    text = flat((ROOT / "docs" / "security.md").read_text(encoding="utf-8"))

    assert "`<path>/info/lfs`" in text
    assert "redirects a url without `.git` to the url with `.git`" in text
    assert "plant the symbolic ref again between them" in text

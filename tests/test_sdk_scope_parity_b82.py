"""B82: the SDK scope catalog equals the server's, the CLI's and the TypeScript SDK's."""

import re
import sys
from pathlib import Path
from typing import get_args

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python" / "src"))
sys.path.insert(0, str(ROOT / "cli" / "src"))

import sandfort_sdk  # noqa: E402
from sandfort_cli.keys import KNOWN_SCOPES  # noqa: E402
from sandfort_sdk.scopes import ALL_SCOPES, Scope  # noqa: E402

from sandfort.domain.org import Scope as ServerScope  # noqa: E402

TS_SCOPES = ROOT / "sdk" / "typescript" / "src" / "scopes.ts"
_ARRAY = re.compile(r"export\s+const\s+SCOPES\s*(?::[^=]*)?=\s*\[(?P<body>[^\]]*)\]\s*as\s+const")
_LITERAL = re.compile(r"""["']([^"']*)["']""")
SERVER = {scope.value for scope in ServerScope}


def _ts_scopes() -> tuple[str, ...]:
    match = _ARRAY.search(TS_SCOPES.read_text(encoding="utf-8"))
    assert match is not None, "SCOPES must be declared in sdk/typescript/src/scopes.ts"
    return tuple(_LITERAL.findall(match.group("body")))


def test_the_server_has_twelve_scopes() -> None:
    assert len(SERVER) == 12


def test_literal_type_all_scopes_server_and_cli_agree() -> None:
    assert set(get_args(Scope)) == set(ALL_SCOPES) == SERVER == set(KNOWN_SCOPES)


def test_all_scopes_has_no_duplicates_and_follows_the_server_order() -> None:
    assert len(ALL_SCOPES) == len(set(ALL_SCOPES))
    assert ALL_SCOPES == tuple(scope.value for scope in ServerScope)


def test_the_typescript_array_equals_the_same_set() -> None:
    found = _ts_scopes()
    assert len(found) == len(set(found))
    assert set(found) == SERVER
    assert found == ALL_SCOPES


def test_the_typescript_file_exports_the_type() -> None:
    assert re.search(
        r"export\s+type\s+Scope\s*=\s*\(typeof\s+SCOPES\)\[number\]",
        TS_SCOPES.read_text(encoding="utf-8"),
    )


def test_exported_from_the_package() -> None:
    assert sandfort_sdk.ALL_SCOPES is ALL_SCOPES
    assert sandfort_sdk.Scope is Scope
    assert {"ALL_SCOPES", "Scope"} <= set(sandfort_sdk.__all__)

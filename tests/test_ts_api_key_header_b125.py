"""B125: the TypeScript SDK refuses a malformed api key with fixed text (as Python B113)."""

import re
from pathlib import Path

TS_SRC = Path(__file__).resolve().parents[1] / "sdk" / "typescript" / "src"


def text(name: str) -> str:
    return (TS_SRC / name).read_text(encoding="utf-8")


def test_validation_exports_checked_api_key_with_fixed_text() -> None:
    src = text("validation.ts")
    assert "export function checkedApiKey(" in src
    match = re.search(r"export function checkedApiKey\(.*?\n\}", src, re.DOTALL)
    assert match is not None
    body = match.group(0)
    refusal = re.search(r'fail\("(apiKey is malformed[^"]*)"\)', body)
    assert refusal is not None, "the refusal text must be a fixed string literal"
    assert "${" not in refusal.group(1)
    assert "key}" not in body and "${key" not in body and "${raw" not in body


def test_transport_and_binary_channel_use_the_helper() -> None:
    for name in ("transport.ts", "fs.ts"):
        src = text(name)
        assert "checkedApiKey(options.apiKey)" in src, name
        assert 'options.apiKey === ""' not in src, name

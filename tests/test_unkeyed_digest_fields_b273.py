"""B273: the unkeyed-audit messages name every field the audit row keeps only the length of.

Without ``SANDFORT_AUDIT_CHAIN_KEY`` an audit row keeps only the byte length of each field in
``sandfort.services.audit.DIGESTED_KEYS``. The refused prod start, the start warning and the
operations guide each list those fields; this drift guard parses the list out of all three and
compares it with the set the audit service digests, so a new digested field cannot go unnamed.
"""

import re
from pathlib import Path

import pytest

from sandfort.config_auth import UNKEYED_AUDIT_CHAIN_WARNING
from sandfort.preflight import UNKEYED_AUDIT_CHAIN_MESSAGE
from sandfort.services.audit import DIGESTED_KEYS

ROOT = Path(__file__).resolve().parents[1]
LEAD = "keeps only the byte length of "
MESSAGE_ENDING = "keeps only the byte length of stdin, command, code, args, cmd and token"
DOC_SENTENCE = (
    "An audit row written without the key keeps only the byte length of `stdin`, `command`,"
    " `code`, `args`, `cmd` and `token`, so it does not show which command ran."
)


def names_in_message(message: str) -> set[str]:
    listed = message.split(LEAD, 1)[1]
    return {name.strip() for name in re.split(r",| and ", listed) if name.strip()}


@pytest.mark.parametrize("message", [UNKEYED_AUDIT_CHAIN_MESSAGE, UNKEYED_AUDIT_CHAIN_WARNING])
def test_each_message_ends_with_the_six_fields(message: str) -> None:
    assert message.endswith(MESSAGE_ENDING)
    assert names_in_message(message) == set(DIGESTED_KEYS)


def test_the_operations_guide_names_the_six_fields() -> None:
    text = " ".join((ROOT / "docs/operations.md").read_text(encoding="utf-8").split())

    assert DOC_SENTENCE in text
    start = text.index(LEAD, text.index("An audit row written without the key"))
    listed = text[start + len(LEAD) : text.index(", so it does not show", start)]
    assert set(re.findall(r"`([a-z]+)`", listed)) == set(DIGESTED_KEYS)

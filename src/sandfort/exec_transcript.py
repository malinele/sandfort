"""``SANDFORT_EXEC_TRANSCRIPT_ORG_IDS``: the orgs whose exec audit rows carry command text (B1).

The operator sets it, comma-separated, for an org that asked for it. Empty (the default) means no
org gets command text, so every exec audit row keeps only the digests. Each entry has the shape
of an org id: letters, digits and ``_``, at most 30 characters. Spaces around an entry and empty
entries are ignored. No message echoes a value.

This module imports nothing from ``sandfort``: ``sandfort.config`` imports it.
"""

import re
from collections.abc import Mapping

ENV_ORG_IDS = "SANDFORT_EXEC_TRANSCRIPT_ORG_IDS"
MAX_ORG_ID_CHARS = 30  # equal to sandfort.ids.MAX_ID_LENGTH
_ORG_ID = re.compile(rf"[A-Za-z0-9_]{{1,{MAX_ORG_ID_CHARS}}}")


def parse_org_ids(raw: str) -> frozenset[str]:
    """The org ids in ``raw``; ``ValueError`` naming the variable and the entry's position."""
    found: set[str] = set()
    for position, entry in enumerate(raw.split(","), start=1):
        org_id = entry.strip()
        if not org_id:
            continue
        if _ORG_ID.fullmatch(org_id) is None:
            raise ValueError(
                f"{ENV_ORG_IDS} must be a comma-separated list of org ids (letters, digits"
                f" and '_', at most {MAX_ORG_ID_CHARS} characters each), entry {position} is not"
            )
        found.add(org_id)
    return frozenset(found)


def exec_transcript_org_ids_from(source: Mapping[str, str]) -> frozenset[str]:
    """The opted-in org ids from the environment, validated (an empty set when unset)."""
    return parse_org_ids(source.get(ENV_ORG_IDS, ""))

"""Secret rule of scripts/check_lane.py: which added lines look like a secret.

A line is a hit when it matches a redaction rule of ``sandfort.services.issue_text`` or the
shape of a provider token. The matched text is never returned, only a label and line numbers.
Limit: a line is matched alone, so a token split over two added lines or assembled from parts
(``"AKIA" + "...."``, variables, base64, an encoded file) is not seen. Joining lines would flag
every test fixture that builds a fake token on purpose, which this repository does a lot.

Generated and one-line files (B193): ``site/docs/openapi.json`` is one minified line whose prose
already matches the product rules, so every regeneration would be reported. For a modified or
renamed file that is a known generated copy, or whose base version is one line, the matches of
the branch lines are compared with the matches of the whole base file and only a match that is
not in the base is reported. A new file, a deleted-then-added file and every other file are
scanned in full. The matched text is compared, so an edited match counts as new.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from check_lane_git import AddedLines, Change, UsageError, added_lines, show

Redact = Callable[[str], tuple[str, bool]]
Fragment = tuple[str, str]  # (label, matched text)
# Generated copies whose text already matches the redaction rules (prose that reads like an HTTP
# auth header), so a regeneration is compared with the base file by match, not line by line.
GENERATED_COPIES = frozenset({"site/docs/openapi.json"})
BASELINE_STATUSES = "MR"
# Shapes of provider tokens, on top of the redaction rules of the product code.
EXTRA_SECRET_PATTERNS = {
    "aws access key": re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])"),
    "github token": re.compile(r"(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{36,}"),
    "slack token": re.compile(r"(?<![A-Za-z0-9])xox[abprs]-[A-Za-z0-9-]{10,}"),
    "sk- api key": re.compile(r"(?<![A-Za-z0-9])sk-(?:ant-)?[A-Za-z0-9_-]{20,}"),
    "google api key": re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}"),
    "private key header": re.compile(r"-----BEGIN [A-Z ]{0,20}PRIVATE KEY"),
}
PRODUCT_LABEL = "redaction rules of the product"


def load_redact(src: Path) -> Redact:
    if str(src) not in sys.path:
        sys.path.insert(0, str(src))
    try:
        from sandfort.services.issue_text import redact
    except ImportError as exc:
        raise UsageError(f"cannot import sandfort.services.issue_text: {exc}") from exc
    return redact


def provider_label(text: str) -> str | None:
    for label, pattern in EXTRA_SECRET_PATTERNS.items():
        if pattern.search(text):
            return label
    return None


def secret_label(line: str, redact: Redact) -> str | None:
    return provider_label(line) or (PRODUCT_LABEL if redact(line)[1] else None)


def _product_patterns() -> tuple[re.Pattern[str], ...]:
    """The patterns of the product redaction rules, or none when the module does not name them."""
    module = sys.modules.get("sandfort.services.issue_text")
    whole = getattr(module, "_WHOLE_MATCH_PATTERNS", ())
    userinfo = getattr(module, "_USERINFO", None)
    return (*whole, userinfo) if userinfo is not None else tuple(whole)


def secret_fragments(line: str, redact: Redact) -> list[Fragment]:
    """(label, matched text) per secret match in ``line``.

    A line that the redaction rules flag but whose match cannot be named counts as one fragment,
    the whole line, so the comparison with a base stays strict.
    """
    found = [(label, m.group(0)) for label, p in EXTRA_SECRET_PATTERNS.items()
             for m in p.finditer(line)]
    if redact(line)[1]:
        product = [(PRODUCT_LABEL, m.group(0)) for p in _product_patterns()
                   for m in p.finditer(line)]
        found += product or [(PRODUCT_LABEL, line)]
    return found


def line_findings(added: AddedLines, redact: Redact,
                  known: frozenset[Fragment] | None = None) -> list[str]:
    """One detail text per secret-looking line of ``added`` (line number, text).

    With ``known`` (the matches of the base file) a line is reported only for a match that is
    not in it.
    """
    details: list[str] = []
    for number, text in added:
        if known is None:
            label = secret_label(text, redact)
        else:
            new = [f for f in secret_fragments(text, redact) if f not in known]
            label = new[0][0] if new else None
        if label:
            details.append(f"added line {number} matches the {label}")
    return details


def base_matches(repo: Path, rev: str, path: str, redact: Redact) -> frozenset[Fragment] | None:
    """The secret matches of ``path`` at ``rev``, for a file that is compared to its base.

    Only a known generated copy or a file of one line qualifies. Any other file, and a file that
    is not there at ``rev``, returns None and is scanned line by line in full.
    """
    blob = show(repo, rev, path)
    if blob is None:
        return None
    text = blob.decode("utf-8", "replace")
    if path not in GENERATED_COPIES and "\n" in text.rstrip("\n"):
        return None
    return frozenset(f for line in text.split("\n") for f in secret_fragments(line, redact))


def change_findings(repo: Path, revs: Sequence[str], base_rev: str, change: Change,
                    redact: Redact) -> list[str]:
    """Secret details of one change, without the matches its generated base file already had.

    ``base_rev`` is the revision whose version of the file the change replaces. The base is read
    only when a line matched, and only for a modified or renamed file.
    """
    added = added_lines(repo, revs, change)
    details = line_findings(added, redact)
    if details and change.status in BASELINE_STATUSES:
        known = base_matches(repo, base_rev, change.paths[0], redact)
        if known is not None:
            return line_findings(added, redact, known)
    return details


def message_findings(message: str, redact: Redact) -> list[str]:
    details: list[str] = []
    for number, line in enumerate(message.splitlines(), 1):
        label = secret_label(line, redact)
        if label:
            details.append(f"commit message line {number} matches the {label}")
    return details

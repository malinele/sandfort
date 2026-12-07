"""Text rules of the B55 issue report: normalise, redact and digest (pure, no I/O).

The text comes from code running in a sandbox, so it is untrusted. ``normalise`` composes it to
NFC and refuses what would hide or garble it in a listing. ``redact`` replaces the secrets an
agent is likely to paste. ``digest`` identifies a report for the duplicate check.

``normalise`` repeats the content rules of ``api.schemas.text_checks`` on purpose: services may
not import the api layer. Only the characters that matter for free text are refused here (C0 and
C1 controls other than newline and tab, surrogates, bidi controls, line and paragraph
separators), the invisible characters that hide a whole string from a person (Unicode tag
characters, zero width space, word joiner and the invisible operators, byte order mark). Zero
width joiners and non-joiners and variation selectors stay accepted, so emoji and Indic text pass.
"""

import hashlib
import re
import unicodedata

from sandfort.domain.issue_report import MAX_DETAIL_CHARS, MAX_SUMMARY_CHARS, IssueCategory

REDACTED_MARKER = "[redacted]"

_LIMITS = {"summary": MAX_SUMMARY_CHARS, "detail": MAX_DETAIL_CHARS}
_ALLOWED_CONTROLS = frozenset("\n\t")
_BIDI_AND_SEPARATORS = frozenset(
    {0x061C, 0x200E, 0x200F, 0x2028, 0x2029, *range(0x202A, 0x202F), *range(0x2066, 0x206A)}
)
# Invisible format characters (category Cf) that let text stay unseen by a person while an agent
# or a model reading the listing still takes it in. The tag block (U+E0000 to U+E007F) is
# refused as a whole, so the subdivision flag emoji (England, Scotland, Wales) is refused too.
_HIDING = frozenset({0x200B, 0xFEFF, *range(0x2060, 0x2065), *range(0xE0000, 0xE0080)})
_REFUSED = _BIDI_AND_SEPARATORS | _HIDING

# Every pattern starts behind a lookbehind or at a fixed literal, so each scan is linear.
_PEM_BLOCK = re.compile(
    r"-----BEGIN [A-Z ]{0,20}PRIVATE KEY(?: BLOCK)?-----"
    r".*?(?:-----END [A-Z ]{0,20}PRIVATE KEY(?: BLOCK)?-----|\Z)",
    re.DOTALL,
)
# sf_ API keys, sfs_ session tokens, sfe_ and sfe2_ egress tokens. A token is
# "<prefix><payload>.<signature>", so the dotted parts go too. A final full stop is not part of it.
_API_KEY = re.compile(r"(?<![A-Za-z0-9])sf(?:s|e2?)?_[A-Za-z0-9_-]{16,}(?:\.[A-Za-z0-9_-]+)*")
_BEARER = re.compile(r"(?<![A-Za-z0-9])(?i:bearer)[ \t]+[A-Za-z0-9._~+/=-]+")
# "Basic" is also an English word, so the token must look like base64 (a digit, a capital,
# "+", "/" or "=" somewhere in it): "Basic functionality" is left alone.
_BASIC = re.compile(
    r"(?<![A-Za-z0-9])(?i:basic)[ \t]+(?=[A-Za-z0-9+/]*[0-9A-Z+/=])[A-Za-z0-9+/]{8,}={0,2}"
)
# A quoted value may span lines. A quote that is never closed takes the rest of the text, and
# text stuck to a closing quote (SANDFORT_X="a"b) goes with it, because a secret can hold quotes.
_ENV_PAIR = re.compile(
    r"(?<![A-Za-z0-9_])SANDFORT_[A-Za-z0-9_]+[ \t]*=[ \t]*"
    r"(?:\"[^\"]*(?:\"\S*)?|'[^']*(?:'\S*)?|\S*)"
)
# The userinfo runs to the last "@" before the path, as URL parsers and git read it, so a raw "@"
# in a password does not leave its tail behind.
_USERINFO = re.compile(r"(?<![A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]*://)([^\s/?#]+)@")

_WHOLE_MATCH_PATTERNS = (_PEM_BLOCK, _API_KEY, _BEARER, _BASIC, _ENV_PAIR)


def _problem(char: str) -> bool:
    if char in _ALLOWED_CONTROLS:
        return False
    return unicodedata.category(char) in {"Cc", "Cs"} or ord(char) in _REFUSED


def normalise(text: str, field: str) -> str:
    """``text`` in NFC; ``ValueError`` naming ``field`` for a refused character or a long text.

    ``field`` is ``summary`` (200 characters) or ``detail`` (2000 characters). The bound is
    counted after composition.
    """
    composed = unicodedata.normalize("NFC", text)
    for char in composed:
        if _problem(char):
            raise ValueError(f"{field} contains a refused character (U+{ord(char):04X})")
    limit = _LIMITS.get(field, MAX_DETAIL_CHARS)
    if len(composed) > limit:
        raise ValueError(f"{field} must be at most {limit} characters")
    return composed


def redact(text: str) -> tuple[str, bool]:
    """``text`` with secrets replaced by ``REDACTED_MARKER``, and whether any was found.

    Replaced: PEM and PGP private-key blocks (an unterminated block to the end of the text),
    ``sf_`` keys and ``sfs_``, ``sfe_`` and ``sfe2_`` tokens (the signature part too),
    ``Bearer`` and ``Basic`` credentials, ``SANDFORT_*=value`` pairs (an unterminated quote
    takes the rest of the text) and the userinfo of a URL (the scheme and host stay).

    The marker is longer than some of what it replaces, so the result can be longer than the
    field bound that ``normalise`` checked. A caller that stores or returns the text uses
    ``clean_field``, which checks the bound again after redaction.
    """
    found = 0
    for pattern in _WHOLE_MATCH_PATTERNS:
        text, count = pattern.subn(REDACTED_MARKER, text)
        found += count
    userinfo_hits = 0

    def strip(match: re.Match[str]) -> str:
        nonlocal userinfo_hits
        if match.group(2) == REDACTED_MARKER:
            return match.group(0)
        userinfo_hits += 1
        return f"{match.group(1)}{REDACTED_MARKER}@"

    text = _USERINFO.sub(strip, text)
    return text, found + userinfo_hits > 0


def clean_field(text: str, field: str) -> tuple[str, bool]:
    """``normalise`` then ``redact`` for ``field``, with the bound checked again afterwards.

    ``ValueError`` naming ``field`` for a refused character, for a text over the bound, or for a
    text that is within the bound only until the markers are put in. Returns the redacted text
    and whether anything was replaced.
    """
    cleaned, redacted = redact(normalise(text, field))
    limit = _LIMITS.get(field, MAX_DETAIL_CHARS)
    if len(cleaned) > limit:
        raise ValueError(f"{field} must be at most {limit} characters after redaction")
    return cleaned, redacted


def digest(category: IssueCategory | str, summary: str, detail: str) -> str:
    """Unsalted sha256 hex over category, summary and detail, redacted and in NFC.

    The fields are joined by a newline. Equal reports give equal digests, which is what the
    duplicate check needs. The digest is not a secret.
    """
    clean_summary, _ = redact(normalise(summary, "summary"))
    clean_detail, _ = redact(normalise(detail, "detail"))
    joined = "\n".join((str(category), clean_summary, clean_detail))
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()

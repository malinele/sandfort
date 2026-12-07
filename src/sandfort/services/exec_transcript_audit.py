"""The command text of an exec audit row, for an org that opted in (B1).

For an org in ``Settings.exec_transcript_org_ids`` the row that ``/process/execute`` and
``/process/code-run`` write before the driver runs also carries ``command_text``,
``command_truncated`` and ``command_redacted``. The text is the command (an ``argv`` is joined as
a shell line), or the code of a code run, redacted with ``issue_text.redact`` and then cut to
``MAX_COMMAND_CHARS``. For any other org the details pass through unchanged.

Only the first ``REDACT_WINDOW_CHARS`` characters are redacted: the stored 512 plus a lookahead,
so a secret that starts in the stored part and crosses the cut is still found whole. A body can
be as large as the request cap (16 MiB), and redacting all of it on the event loop would stall
every other request on the api process. An ``argv`` is quoted item by item only until the window
is full. When the window ends inside a URL authority (a userinfo longer than the lookahead),
everything after ``://`` is replaced, so a long password does not leak its start.

For a listed org the value under ``command``, ``args`` or ``code`` is replaced by the stored text,
so ``AuditRecorder`` digests the stored text and not what ran. An unsalted digest of the original
next to the text with only the secret replaced would let any reader of the row test guesses for
that secret offline, and its byte length would give the secret's length.

The redaction is a pattern list, not a guarantee: a secret in a form it does not know (a
password as a plain argument, a token in a header other than ``Authorization``) is stored.

After the redaction, characters that a viewer hides, moves or reads as a line break are written
as visible escapes (B146): ``\\xHH`` for a control character (C0 except tab and newline, DEL,
C1), ``\\uHHHH`` for a format character (Unicode category Cf: the bidirectional controls,
zero-width characters, the byte order mark, the soft hyphen), a line or paragraph separator (Zl,
Zp) or a lone surrogate (Cs), and ``\\UHHHHHHHH`` for such a character above U+FFFF (the tag
characters). A fixed list of other characters a viewer shows as nothing is escaped the same way
(B186): the Unicode Default_Ignorable_Code_Point set (Hangul fillers, variation selectors, the
combining grapheme joiner, the Khmer inherent vowels, the Mongolian variation selectors and the
reserved default-ignorable code points), every space separator (Zs) other than U+0020, which
reads as a space but is not one to a shell, U+2800 (Braille blank), U+1D159 (musical symbol null
notehead) and U+16FE4 (Khitan small script filler). The list is not every character some font
draws as blank, so a character outside it is stored as sent. Tab and newline are kept as sent,
because a viewer shows them as the whitespace that ran. Other characters are stored as sent, so
a homoglyph (a Cyrillic letter that looks Latin)
still reads as its look-alike. A backslash is doubled only where it would otherwise start an
escape (before ``x``, ``u``, ``U``, a backslash or an escaped character), so ordinary text is
unchanged and the stored text decodes back to the redacted text. The cut to
``MAX_COMMAND_CHARS`` never splits an escape.
"""

import re
import shlex
import unicodedata
from collections.abc import Collection, Iterator, Mapping, Sequence
from typing import Any, NamedTuple

from sandfort.services.audit import MAX_COMMAND_CHARS
from sandfort.services.issue_text import REDACTED_MARKER, redact

COMMAND_TEXT_KEY = "command_text"
COMMAND_TRUNCATED_KEY = "command_truncated"
COMMAND_REDACTED_KEY = "command_redacted"
REDACT_LOOKAHEAD_CHARS = 8192
REDACT_WINDOW_CHARS = MAX_COMMAND_CHARS + REDACT_LOOKAHEAD_CHARS
SCHEME_SEPARATOR = "://"
# The characters that end a URL authority, as in issue_text's userinfo pattern.
_AUTHORITY_END = re.compile(r"[\s/?#]")
BACKSLASH = "\\"
KEPT_CONTROLS = frozenset("\t\n")  # stored as sent: a viewer shows them as the whitespace that ran
CONTROL_CATEGORY = "Cc"  # C0, DEL and C1
# Format (holds the Bidi_Control set), line and paragraph separator, lone surrogate.
INVISIBLE_CATEGORIES = frozenset({"Cf", "Zl", "Zp", "Cs"})
SPACE_CATEGORY = "Zs"
PLAIN_SPACE = " "  # the one space separator stored as sent
# Unicode Default_Ignorable_Code_Point (DerivedCoreProperties.txt), inclusive ranges. Most of
# it is Cf and already escaped by category, the rest is Lo, Mn or unassigned (B186).
DEFAULT_IGNORABLE_RANGES = (
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)
BRAILLE_BLANK = 0x2800  # category So, renders blank
NULL_NOTEHEAD = 0x1D159  # MUSICAL SYMBOL NULL NOTEHEAD, category So, renders blank
KHITAN_FILLER = 0x16FE4  # KHITAN SMALL SCRIPT FILLER, category Mn, valid in a Python name
BLANK_POINTS = frozenset({BRAILLE_BLANK, NULL_NOTEHEAD, KHITAN_FILLER})
HIDDEN_POINTS = frozenset(
    {point for first, last in DEFAULT_IGNORABLE_RANGES for point in range(first, last + 1)}
    | BLANK_POINTS
)
BMP_END = 0x10000
_ESCAPE_STARTS = frozenset("xuU" + BACKSLASH)  # a backslash before one of these is doubled


class CommandText(NamedTuple):
    text: str
    truncated: bool
    redacted: bool


def _argv_window(argv: Sequence[str]) -> tuple[str, bool]:
    """``shlex.join(argv)`` up to the window, and whether the whole line is longer."""
    parts: list[str] = []
    length = -1
    for item in argv:
        if length >= REDACT_WINDOW_CHARS:
            return " ".join(parts)[:REDACT_WINDOW_CHARS], True
        part = shlex.quote(item[: REDACT_WINDOW_CHARS + 1])
        parts.append(part)
        length += len(part) + 1
    line = " ".join(parts)
    return line[:REDACT_WINDOW_CHARS], len(line) > REDACT_WINDOW_CHARS


def _window(source: str | Sequence[str]) -> tuple[str, bool]:
    if isinstance(source, str):
        return source[:REDACT_WINDOW_CHARS], len(source) > REDACT_WINDOW_CHARS
    return _argv_window(source)


def _close_open_authority(text: str) -> tuple[str, bool]:
    """Replace a URL authority that runs to the end of a cut window, and whether one did."""
    start = text.rfind(SCHEME_SEPARATOR)
    if start < 0:
        return text, False
    tail = text[start + len(SCHEME_SEPARATOR) :]
    if not tail or _AUTHORITY_END.search(tail) is not None:
        return text, False
    return text[: start + len(SCHEME_SEPARATOR)] + REDACTED_MARKER, True


def _hides(char: str, category: str) -> bool:
    """Whether a viewer shows ``char`` as nothing, or as a space it is not."""
    if category in INVISIBLE_CATEGORIES or ord(char) in HIDDEN_POINTS:
        return True
    return category == SPACE_CATEGORY and char != PLAIN_SPACE


def _escape_of(char: str) -> str | None:
    """The visible escape of a control or hidden character; ``None`` for any other."""
    if char in KEPT_CONTROLS:
        return None
    category = unicodedata.category(char)
    point = ord(char)
    if category == CONTROL_CATEGORY:
        return f"\\x{point:02x}"
    if not _hides(char, category):
        return None
    return f"\\u{point:04x}" if point < BMP_END else f"\\U{point:08x}"


def _escaped_pieces(text: str) -> Iterator[str]:
    """``text`` as stored pieces: an escape, a doubled backslash, or one character as is."""
    for index, char in enumerate(text):
        escape = _escape_of(char)
        if escape is not None:
            yield escape
            continue
        following = text[index + 1 : index + 2]
        if (
            char == BACKSLASH
            and following
            and (following in _ESCAPE_STARTS or _escape_of(following) is not None)
        ):
            yield BACKSLASH * 2
            continue
        yield char


def escape_within(text: str, limit: int) -> tuple[str, bool]:
    """``text`` escaped and cut to ``limit`` characters between pieces, and whether it was cut."""
    pieces: list[str] = []
    length = 0
    for piece in _escaped_pieces(text):
        if length + len(piece) > limit:
            return "".join(pieces), True
        pieces.append(piece)
        length += len(piece)
    return "".join(pieces), False


def escape_controls(text: str) -> str:
    """``text`` with every control and hidden character escaped, nothing cut."""
    return "".join(_escaped_pieces(text))


def command_text(source: str | Sequence[str]) -> CommandText:
    """``source`` redacted within the window, escaped, then cut to ``MAX_COMMAND_CHARS``.

    ``truncated`` is true when the command is longer than the window or the escaped text is
    longer than ``MAX_COMMAND_CHARS``. ``redacted`` is true when a marker was put in.
    """
    window, cut = _window(source)
    text, found = redact(window)
    if cut:
        text, open_authority = _close_open_authority(text)
        found = found or open_authority
    stored, over = escape_within(text, MAX_COMMAND_CHARS)
    return CommandText(stored, cut or over, found)


def with_command_text(
    details: Mapping[str, Any],
    source_key: str,
    *,
    org_id: str,
    enabled_orgs: Collection[str],
) -> dict[str, Any]:
    """A copy of ``details``, with the command keys when ``org_id`` opted in.

    ``source_key`` names the entry that holds what ran (``command``, ``args`` or ``code``). For a
    listed org it is replaced by the stored text, so its digest is taken over that text.
    """
    source = details.get(source_key)
    if org_id not in enabled_orgs or source is None:
        return dict(details)
    result = command_text(source)
    return {
        **details,
        source_key: result.text,
        COMMAND_TEXT_KEY: result.text,
        COMMAND_TRUNCATED_KEY: result.truncated,
        COMMAND_REDACTED_KEY: result.redacted,
    }

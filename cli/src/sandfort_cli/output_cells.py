"""Extended grapheme cluster boundaries (UAX #29) for cutting a table cell.

Moved, unchanged, out of :mod:`sandfort_cli.output`, which re-exports every name here.
"""

import unicodedata
from collections.abc import Iterator, Sequence
from typing import NamedTuple

from sandfort_cli.sanitise import ELLIPSIS

# Extended grapheme cluster boundaries (UAX #29) from the standard library's unicodedata: the
# break classes it cannot derive from the general category are listed here.
ZWJ = "‍"
HANGUL_L = ((0x1100, 0x115F), (0xA960, 0xA97C))
HANGUL_V = ((0x1160, 0x11A7), (0xD7B0, 0xD7C6))
HANGUL_T = ((0x11A8, 0x11FF), (0xD7CB, 0xD7FB))
HANGUL_SYLLABLES = (0xAC00, 0xD7A3)
HANGUL_T_COUNT = 28
REGIONAL_INDICATORS = (0x1F1E6, 0x1F1FF)
# Extend beyond the mark categories: ZWNJ, halfwidth sound marks, emoji modifiers, tag characters.
EXTEND_RANGES = ((0x200C, 0x200C), (0xFF9E, 0xFF9F), (0x1F3FB, 0x1F3FF), (0xE0020, 0xE007F))
SPACING_MARK_RANGES = ((0x0E33, 0x0E33), (0x0EB3, 0x0EB3))
PREPEND_RANGES = (
    (0x0600, 0x0605), (0x06DD, 0x06DD), (0x070F, 0x070F), (0x0890, 0x0891), (0x08E2, 0x08E2),
    (0x0D4E, 0x0D4E), (0x110BD, 0x110BD), (0x110CD, 0x110CD), (0x111C2, 0x111C3),
    (0x1193F, 0x1193F), (0x11941, 0x11941), (0x11A3A, 0x11A3A), (0x11A84, 0x11A89),
    (0x11D46, 0x11D46), (0x11F02, 0x11F02),
)  # fmt: skip
# Extended_Pictographic (emoji-data.txt), outside the regional indicators and emoji modifiers.
PICTOGRAPHIC_RANGES = (
    (0x00A9, 0x00A9), (0x00AE, 0x00AE), (0x203C, 0x203C), (0x2049, 0x2049), (0x2122, 0x2122),
    (0x2139, 0x2139), (0x2194, 0x2199), (0x21A9, 0x21AA), (0x231A, 0x231B), (0x2328, 0x2328),
    (0x2388, 0x2388), (0x23CF, 0x23CF), (0x23E9, 0x23F3), (0x23F8, 0x23FA), (0x24C2, 0x24C2),
    (0x25AA, 0x25AB), (0x25B6, 0x25B6), (0x25C0, 0x25C0), (0x25FB, 0x25FE), (0x2600, 0x2605),
    (0x2607, 0x2612), (0x2614, 0x2685), (0x2690, 0x2705), (0x2708, 0x2712), (0x2714, 0x2714),
    (0x2716, 0x2716), (0x271D, 0x271D), (0x2721, 0x2721), (0x2728, 0x2728), (0x2733, 0x2734),
    (0x2744, 0x2744), (0x2747, 0x2747), (0x274C, 0x274C), (0x274E, 0x274E), (0x2753, 0x2755),
    (0x2757, 0x2757), (0x2763, 0x2767), (0x2795, 0x2797), (0x27A1, 0x27A1), (0x27B0, 0x27B0),
    (0x27BF, 0x27BF), (0x2934, 0x2935), (0x2B05, 0x2B07), (0x2B1B, 0x2B1C), (0x2B50, 0x2B50),
    (0x2B55, 0x2B55), (0x3030, 0x3030), (0x303D, 0x303D), (0x3297, 0x3297), (0x3299, 0x3299),
    (0x1F000, 0x1F0FF), (0x1F10D, 0x1F10F), (0x1F12F, 0x1F12F), (0x1F16C, 0x1F171),
    (0x1F17E, 0x1F17F), (0x1F18E, 0x1F18E), (0x1F191, 0x1F19A), (0x1F1AD, 0x1F1E5),
    (0x1F201, 0x1F20F), (0x1F21A, 0x1F21A), (0x1F22F, 0x1F22F), (0x1F232, 0x1F23A),
    (0x1F23C, 0x1F23F), (0x1F249, 0x1F3FA), (0x1F400, 0x1F53D), (0x1F546, 0x1F64F),
    (0x1F680, 0x1F6FF), (0x1F774, 0x1F77F), (0x1F7D5, 0x1F7FF), (0x1F80C, 0x1F80F),
    (0x1F848, 0x1F84F), (0x1F85A, 0x1F85F), (0x1F888, 0x1F88F), (0x1F8AE, 0x1F8FF),
    (0x1F90C, 0x1F93A), (0x1F93C, 0x1F945), (0x1F947, 0x1FAFF), (0x1FC00, 0x1FFFD),
)  # fmt: skip
# Indic conjuncts (GB9c): the viramas that link two consonants, and the script blocks whose
# letters at offsets 0x15-0x3A (plus the nukta forms listed) are InCB=Consonant.
INDIC_LINKERS = frozenset("्্્୍్്")
INDIC_BLOCKS = (0x0900, 0x0980, 0x0A80, 0x0B00, 0x0C00, 0x0D00)
INDIC_CONSONANT_SPAN = (0x15, 0x3A)
INDIC_EXTRA_CONSONANTS = (
    (0x0958, 0x095F), (0x0978, 0x097F), (0x09DC, 0x09DD), (0x09DF, 0x09DF), (0x09F0, 0x09F1),
    (0x0AF9, 0x0AF9), (0x0B5C, 0x0B5D), (0x0B5F, 0x0B5F), (0x0B71, 0x0B71), (0x0C58, 0x0C5A),
)  # fmt: skip
HARD_BREAK_CLASSES = frozenset({"CR", "LF", "Control"})
EXTEND_CLASSES = frozenset({"Extend", "Linker"})


def _in(code: int, ranges: Sequence[tuple[int, int]]) -> bool:
    return any(low <= code <= high for low, high in ranges)


def _is_indic_consonant(char: str) -> bool:
    code = ord(char)
    if _in(code, INDIC_EXTRA_CONSONANTS):
        return True
    low, high = INDIC_CONSONANT_SPAN
    in_span = any(low <= code - base <= high for base in INDIC_BLOCKS)
    return in_span and unicodedata.category(char) == "Lo"


def _hangul_class(code: int) -> str | None:
    if _in(code, HANGUL_L):
        return "L"
    if _in(code, HANGUL_V):
        return "V"
    if _in(code, HANGUL_T):
        return "T"
    if HANGUL_SYLLABLES[0] <= code <= HANGUL_SYLLABLES[1]:
        return "LV" if (code - HANGUL_SYLLABLES[0]) % HANGUL_T_COUNT == 0 else "LVT"
    return None


def _break_class(char: str) -> str:
    """The grapheme break class of ``char`` (InCB consonants and linkers apart)."""
    code = ord(char)
    category = unicodedata.category(char)
    if char in "\r\n":
        return "CR" if char == "\r" else "LF"
    if char == ZWJ:
        return "ZWJ"
    if char in INDIC_LINKERS:
        return "Linker"
    if _in(code, PREPEND_RANGES):
        return "Prepend"
    if category in ("Mn", "Me") or _in(code, EXTEND_RANGES):
        return "Extend"
    if category in ("Cc", "Cf", "Zl", "Zp"):
        return "Control"
    if category == "Mc" or _in(code, SPACING_MARK_RANGES):
        return "SpacingMark"
    if REGIONAL_INDICATORS[0] <= code <= REGIONAL_INDICATORS[1]:
        return "RI"
    if _in(code, PICTOGRAPHIC_RANGES):
        return "Pict"
    if _is_indic_consonant(char):
        return "Consonant"
    return _hangul_class(code) or "Other"


class _ClusterState(NamedTuple):
    """What the rules need to know about the cluster so far: the run of regional indicators,
    an emoji (with extenders) and its trailing joiner, an open or linked Indic conjunct."""

    regional: int = 0
    pictographic: bool = False
    pictographic_zwj: bool = False
    conjunct: bool = False
    linked: bool = False


def _hangul_joins(prev: str, cur: str) -> bool:
    """GB6-GB8: Hangul syllable sequences."""
    if prev == "L":
        return cur in ("L", "V", "LV", "LVT")
    if prev in ("LV", "V"):
        return cur in ("V", "T")
    return prev in ("LVT", "T") and cur == "T"


def _joins(prev: str, cur: str, state: _ClusterState) -> bool:
    """True when there is no boundary between a character of class ``prev`` and one of ``cur``."""
    if prev == "CR" and cur == "LF":
        return True
    if prev in HARD_BREAK_CLASSES or cur in HARD_BREAK_CLASSES:
        return False
    if _hangul_joins(prev, cur):
        return True
    if cur in EXTEND_CLASSES or cur in ("ZWJ", "SpacingMark") or prev == "Prepend":
        return True
    if cur == "Consonant" and state.linked:
        return True
    if prev == "ZWJ" and cur == "Pict" and state.pictographic_zwj:
        return True
    return prev == "RI" and cur == "RI" and state.regional % 2 == 1


def _next_state(state: _ClusterState, cur: str) -> _ClusterState:
    """The state after a character of class ``cur``."""
    open_conjunct = state.conjunct and (cur in EXTEND_CLASSES or cur == "ZWJ")
    return _ClusterState(
        regional=state.regional + 1 if cur == "RI" else 0,
        pictographic=cur == "Pict" or (state.pictographic and cur in EXTEND_CLASSES),
        pictographic_zwj=cur == "ZWJ" and state.pictographic,
        conjunct=cur == "Consonant" or open_conjunct,
        linked=cur != "Consonant" and open_conjunct and (state.linked or cur == "Linker"),
    )


def grapheme_clusters(text: str) -> Iterator[str]:
    """The extended grapheme clusters of ``text`` (UAX #29), in order."""
    start = 0
    prev = ""
    state = _ClusterState()
    for index, char in enumerate(text):
        cur = _break_class(char)
        if index and not _joins(prev, cur, state):
            yield text[start:index]
            start = index
        state = _next_state(state, cur)
        prev = cur
    if text:
        yield text[start:]


def cut_at_cluster(text: str, limit: int) -> str:
    """``text`` when it fits in ``limit`` characters; else its longest prefix of whole grapheme
    clusters that fits with the ellipsis, plus the ellipsis (never half an emoji sequence, a
    base without its marks, a lone regional indicator or a conjunct cut at the virama)."""
    if len(text) <= limit:
        return text
    room = limit - len(ELLIPSIS)
    kept = 0
    for cluster in grapheme_clusters(text):
        if kept + len(cluster) > room:
            break
        kept += len(cluster)
    return text[:kept] + ELLIPSIS

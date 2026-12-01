"""``since_head`` and ``max_age_s``: continuity with a saved head, and a freshness limit.

An auditor who verified an export keeps its head (:class:`SinceHead`: the head row's id, its entry
hash and ``signed_at``). Later it passes that head as ``since_head`` to
:func:`~sandfort_sdk.audit_export.verify_export`: a later export of the same org continues it when
an event row with that id and that hash is still in the file and the new head is not dated before
the saved one. Anything else is reason ``"not_a_continuation"``. This is a lighter form of
``previous``: it needs the three saved values, not the whole earlier file, and it pins only the
literal ``id`` and ``hash`` of that one row. It does not bind the bytes of the earlier rows the way
``previous`` does, so ``previous`` stays the stronger evidence. It also needs a head that binds the
export's content: for a legacy head (``require_content_bound=False``) the event lines are unsigned,
so the saved row could have been spliced in, and ``since_head`` fails with
``"not_a_continuation"``. It does not prove the keyed row hashes, as the rest of the client check.

``max_age_s`` fails a head signed longer than that many seconds ago as ``"stale_head"``, so a
genuine but old export cannot pass as a fresh one. The head's age is read from its signed
``signed_at`` against this machine's clock.

This module imports nothing from :mod:`sandfort_sdk.audit_export`; that module imports from here.
"""

import json
import math
from collections.abc import AsyncIterable, AsyncIterator, Iterable, Iterator, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any

from sandfort_sdk.audit_continuation import MAX_LINE_CHARS, TRAILER_TYPES
from sandfort_sdk.audit_head import HeadVerification, check_head
from sandfort_sdk.audit_org import ExpectedOrg, org_or_warn

REASON_NOT_A_CONTINUATION = "not_a_continuation"
REASON_STALE_HEAD = "stale_head"
MAX_AGE_LIMIT_S = 100 * 365 * 86400  # a limit past this is no limit; it would overflow timedelta
SINCE_FIELDS = ("row_id", "entry_hash", "signed_at")
MAX_AGE_ERROR = "max_age_s must be a positive finite number of seconds"
SINCE_ERROR = (
    "since_head must be a SinceHead, a (row_id, entry_hash, signed_at) tuple or a mapping "
    "with those keys: row_id and entry_hash non-empty text, signed_at an RFC 3339 text or "
    "datetime with a UTC offset, or None"
)
NOT_VERIFIED = "since_head can only be taken from a verification that passed (ok is true)"


def _signed_at_value(value: object) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            raise ValueError(f"{SINCE_ERROR} (signed_at is not a date)") from None
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise ValueError(f"{SINCE_ERROR} (signed_at needs a UTC offset)")
    return value


@dataclass(frozen=True, slots=True)
class SinceHead:
    """What an auditor keeps of a verified head to check a later export against it.

    ``row_id`` and ``entry_hash`` name the head's row; ``signed_at`` is the head's date, or
    ``None`` to skip the date check. Build it from a passing verification with
    :meth:`from_verification`; save it with :meth:`to_dict` and read it back with
    :meth:`from_dict`.
    """

    row_id: str
    entry_hash: str
    signed_at: datetime | None = None

    def __post_init__(self) -> None:
        for name in ("row_id", "entry_hash"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value:
                raise ValueError(f"{SINCE_ERROR} ({name} is empty or not text)")
        object.__setattr__(self, "signed_at", _signed_at_value(self.signed_at))

    @classmethod
    def from_verification(cls, result: HeadVerification) -> "SinceHead":
        """The head of a verification that passed; ``ValueError`` when ``result.ok`` is false."""
        if not result.ok:
            raise ValueError(NOT_VERIFIED)
        return cls(result.row_id, result.entry_hash, result.signed_at)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "SinceHead":
        """The head saved by :meth:`to_dict`; ``ValueError`` for anything else."""
        if not isinstance(data, Mapping):
            raise ValueError(SINCE_ERROR)
        return cls(data.get("row_id"), data.get("entry_hash"), data.get("signed_at"))  # type: ignore[arg-type]

    def to_dict(self) -> dict[str, str | None]:
        """JSON-ready fields: ``row_id``, ``entry_hash`` and ``signed_at`` (ISO 8601 or null)."""
        moment = None if self.signed_at is None else self.signed_at.isoformat()
        return {"row_id": self.row_id, "entry_hash": self.entry_hash, "signed_at": moment}


SinceHeadLike = SinceHead | tuple[str, str, datetime | str | None] | Mapping[str, Any]


def coerce_since_head(value: SinceHeadLike) -> SinceHead:
    """A :class:`SinceHead` from itself, a 3-tuple or a mapping; ``ValueError`` otherwise."""
    if isinstance(value, SinceHead):
        return value
    if isinstance(value, Mapping):
        return SinceHead.from_dict(value)
    if isinstance(value, tuple) and len(value) == len(SINCE_FIELDS):
        return SinceHead.from_dict(dict(zip(SINCE_FIELDS, value, strict=True)))
    raise ValueError(SINCE_ERROR)


def check_max_age(max_age_s: float | None) -> None:
    """``ValueError`` unless ``max_age_s`` is ``None`` or a positive, finite number."""
    if max_age_s is None:
        return
    try:
        valid = (
            not isinstance(max_age_s, bool)
            and isinstance(max_age_s, int | float)
            and math.isfinite(max_age_s)
            and 0 < max_age_s <= MAX_AGE_LIMIT_S
        )
    except OverflowError:  # an int too large for a float
        valid = False
    if not valid:
        raise ValueError(MAX_AGE_ERROR)


def apply_max_age[R: HeadVerification](
    result: R, max_age_s: float | None, now: datetime | None = None
) -> R:
    """``result`` as ``ok=False`` with reason ``"stale_head"`` when its head is older than
    ``max_age_s`` seconds; unchanged without a limit, when it already failed, or when fresh."""
    check_max_age(max_age_s)
    if max_age_s is None or not result.ok or result.signed_at is None:
        return result
    if (now or datetime.now(UTC)) - result.signed_at <= timedelta(seconds=max_age_s):
        return result
    cleared: dict[str, Any] = {"ok": False, "reason": REASON_STALE_HEAD}
    for name in ("previous_rows", "new_rows", "since_ok"):
        if hasattr(result, name):
            cleared[name] = None
    return replace(result, **cleared)


def verify_head(
    head_line: str | Mapping[str, Any],
    public_key: str | bytes,
    *,
    expected_org_id: ExpectedOrg = None,
    require_content_bound: bool = True,
    max_age_s: float | None = None,
) -> HeadVerification:
    """:func:`sandfort_sdk.audit_head.verify_head` with a freshness limit.

    Takes every argument of that function (``expected_org_id`` with ``ANY_ORG`` and the
    ``UnboundOrgWarning`` when it is left out, ``require_content_bound``) and adds ``max_age_s``:
    a head whose signature, org and ``signed_at`` are fine but that was signed more than that many
    seconds ago returns ``ok=False`` with reason ``"stale_head"``. The other reasons keep their
    place: a head that is unsigned, forged, of another org, undated, dated in the future or not
    content bound reports that, not its age. ``max_age_s`` must be a positive finite number
    (``ValueError`` otherwise, also for an empty ``expected_org_id``).
    """
    check_max_age(max_age_s)
    org = org_or_warn(expected_org_id, "verify_head", stacklevel=2)
    result = check_head(
        head_line, public_key, expected_org_id=org, require_content_bound=require_content_bound
    )
    return apply_max_age(result, max_age_s)


class SinceWatch:
    """Looks for the saved head's row while an export is read, without keeping the rows.

    Feed it every raw line (the scan reads the same lines). A line counts when it is an event row
    (not a trailer) whose ``id`` is the saved ``row_id`` and whose ``hash`` is the saved hash.
    """

    def __init__(self, since: SinceHead) -> None:
        self.since = since
        self.matched = False

    def feed(self, raw: str) -> None:
        if self.matched or self.since.row_id not in raw or len(raw) > MAX_LINE_CHARS + 1:
            return
        try:
            record: Any = json.loads(raw.removesuffix("\n").removesuffix("\r"))
        except (ValueError, RecursionError):
            return
        if (
            isinstance(record, dict)
            and record.get("type") not in TRAILER_TYPES
            and record.get("id") == self.since.row_id
        ):
            self.matched = record.get("hash") == self.since.entry_hash

    def watch(self, lines: str | Iterable[str]) -> Iterator[str]:
        """``lines`` (a whole text is split at ``\\n``) passed through, each one fed first."""
        for raw in lines.split("\n") if isinstance(lines, str) else lines:
            self.feed(raw)
            yield raw

    async def watch_async(self, lines: AsyncIterable[str]) -> AsyncIterator[str]:
        """:meth:`watch` over an asynchronous stream of lines."""
        async for raw in lines:
            self.feed(raw)
            yield raw

    def continues(self, head_signed_at: datetime | None, content_bound: bool) -> bool:
        """Whether the row was found, the new head binds the content and is not dated before the
        saved one. Without a content binding the lines are unsigned, so nothing is a continuation.
        """
        if not self.matched or not content_bound:
            return False
        saved = self.since.signed_at
        return saved is None or head_signed_at is None or head_signed_at >= saved

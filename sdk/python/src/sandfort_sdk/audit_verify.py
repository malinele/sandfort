"""``verify_head`` and ``verify_export`` of the audit facades, as mixins.

``Audit`` and ``AsyncAudit`` inherit these; each facade supplies ``public_key`` and
``caller_org``. Without ``expected_org_id`` the facades check the head against the caller's own
org, read once from ``GET /v1/auth/whoami`` and kept for the facade's life, so a genuine export
of another org fails with ``"expected_org_mismatch"``. ``ANY_ORG`` accepts another org's export
on purpose and makes no request; a named org makes none either.
"""

from collections.abc import AsyncIterable, Iterable, Mapping
from typing import TYPE_CHECKING, Any

from sandfort_sdk.audit_export import (
    ExportVerification,
    export_result,
    scan_export,
    scan_export_async,
)
from sandfort_sdk.audit_head import (
    NO_STATUS_KEY,
    STATUS_KEY,
    HeadVerification,
    check_head,
    parse_head,
)
from sandfort_sdk.audit_org import AnyOrg, ExpectedOrg, check_expected_org
from sandfort_sdk.audit_since_head import (
    SinceHeadLike,
    SinceWatch,
    apply_max_age,
    check_max_age,
    coerce_since_head,
)


class AuditVerifyMixin:
    """The synchronous verification methods; needs ``public_key()`` and ``caller_org()``."""

    if TYPE_CHECKING:

        def public_key(self) -> str | None: ...

        def caller_org(self) -> str: ...

    def _org(self, expected_org_id: ExpectedOrg) -> str | AnyOrg:
        check_expected_org(expected_org_id)
        return self.caller_org() if expected_org_id is None else expected_org_id

    def _trusted(self, public_key: str | bytes) -> str | bytes:
        """``public_key``, or the status route's key for ``"status"`` (``ValueError`` if none)."""
        if public_key != STATUS_KEY:
            return public_key
        key = self.public_key()
        if key is None:
            raise ValueError(NO_STATUS_KEY)
        return key

    def verify_head(
        self,
        head_line: str | Mapping[str, Any],
        public_key: str | bytes,
        *,
        expected_org_id: ExpectedOrg = None,
        require_content_bound: bool = True,
        max_age_s: float | None = None,
    ) -> HeadVerification:
        """Check the Ed25519 signature of an export's ``audit_head`` line.

        ``public_key`` is the required trust anchor: a key you hold (urlsafe base64 or 32 raw
        bytes), or the text ``"status"`` to read ``audit_public_key`` from ``GET /v1/status`` of
        this client's server (one request, made only for ``"status"``). The key the line names
        is never trusted; it is only compared, and another key returns ``ok=False`` with reason
        ``"key_mismatch"``. A malformed line or key, or ``"status"`` with no published key,
        raises ``ValueError``; an unsigned head, a wrong key or a tampered line returns
        ``ok=False`` with reason ``"unsigned"`` or ``"signature"``. ``ok`` needs a valid
        ``signed_at``: a signed head without one (beta.60 to beta.64 heads) returns ``ok=False``
        with reason ``"undated"``. ``HeadVerification.anchored`` was removed.

        ``HeadVerification.org_id`` is the head's org. A signed head of another org (or without
        one) returns ``ok=False`` with reason ``"expected_org_mismatch"``. The org expected is
        ``expected_org_id``, or by default the caller's own org from ``GET /v1/auth/whoami``
        (read on the first call that needs it, after the line parsed, then kept).
        ``expected_org_id=ANY_ORG`` accepts a head of any org and makes no request. An empty
        ``expected_org_id`` raises ``ValueError``. A server without the whoami route (before
        round 109) answers 404: pass the org or ``ANY_ORG``.

        A signed, dated head without a content binding (beta.65 and beta.66) returns
        ``ok=False`` with reason ``"not_content_bound"`` unless ``require_content_bound=False``.

        ``max_age_s`` (a positive finite number of seconds) fails a head signed longer ago as
        ``"stale_head"``; it is checked after the other head reasons.

        Contract change: ``public_key`` has no default and is required (a call without it is a
        ``TypeError``), so the caller always names the trust anchor.
        """
        check_max_age(max_age_s)
        check_expected_org(expected_org_id)
        parse_head(head_line)
        key = self._trusted(public_key)
        result = check_head(
            head_line,
            key,
            expected_org_id=self._org(expected_org_id),
            require_content_bound=require_content_bound,
        )
        return apply_max_age(result, max_age_s)

    def verify_export(
        self,
        lines: str | Iterable[str],
        public_key: str | bytes,
        *,
        allow_unchained: bool = False,
        previous: str | Iterable[str] | None = None,
        expected_org_id: ExpectedOrg = None,
        require_unfiltered: bool = False,
        require_content_bound: bool = True,
        since_head: SinceHeadLike | None = None,
        max_age_s: float | None = None,
    ) -> ExportVerification:
        """:func:`~sandfort_sdk.audit_export.verify_export`; ``public_key`` as for
        :meth:`verify_head` (``"status"`` is read after the file was scanned), and so are
        ``expected_org_id`` (default: the caller's org, reason ``"expected_org_mismatch"``;
        ``ANY_ORG`` for any org) and ``require_content_bound`` (reason ``"not_content_bound"``).

        A head from round 63 on binds the export's content (line count, first row and a SHA-256 of
        every event line), so the file is checked as a whole against what the server signed
        (``content_bound``). A head of beta.65 or beta.66 binds none and fails unless
        ``require_content_bound=False``: then the client check binds only the last row (to
        the signed head) and the linkage between neighbouring rows: rows before the last can be
        replaced or removed by someone who rewrites ``prev_hash`` and ``hash`` consistently, and
        an older genuinely signed export still verifies (check ``signed_at``). Row hashes are
        keyed, so a server that signs a fabricated export verifies; only the server-side check
        proves the keyed hashes and the full chain: ``sandfort audit verify`` or ``audit-verify``
        of the admin CLI. Rows without a ``hash`` fail with ``"unchained_rows"`` unless
        ``allow_unchained`` is true. ``previous`` is an earlier export of the same org (text or
        lines): its event lines must be an exact byte prefix of this one's
        (``"not_a_continuation"`` otherwise), and ``new_rows`` counts the lines added since.
        With ``require_unfiltered=True`` a head marked filtered (any of ``from``, ``to``,
        ``request_id`` or ``outcome``) fails with ``"filtered_export"``, and a head without the
        ``unfiltered`` marker (signed before round 109) with ``"completeness_unknown"``, after
        the other checks.

        ``since_head`` is the head saved after an earlier successful check (a
        :class:`~sandfort_sdk.audit_since_head.SinceHead`, a ``(row_id, entry_hash, signed_at)``
        tuple or a mapping): this export must still hold that row with that hash, be dated no
        earlier and bind its content (``"not_a_continuation"`` otherwise). It pins one row; unlike
        ``previous`` it does not bind the bytes of the earlier rows. ``max_age_s`` fails a head
        signed longer ago as ``"stale_head"``.
        """
        check_max_age(max_age_s)
        check_expected_org(expected_org_id)
        watch = None if since_head is None else SinceWatch(coerce_since_head(since_head))
        scan = scan_export(lines if watch is None else watch.watch(lines), previous)
        key = self._trusted(public_key)
        return export_result(
            scan,
            key,
            allow_unchained=allow_unchained,
            expected_org_id=self._org(expected_org_id),
            require_unfiltered=require_unfiltered,
            require_content_bound=require_content_bound,
            since=watch,
            max_age_s=max_age_s,
        )


class AsyncAuditVerifyMixin:
    """The asynchronous verification methods; needs ``public_key()`` and ``caller_org()``."""

    if TYPE_CHECKING:

        async def public_key(self) -> str | None: ...

        async def caller_org(self) -> str: ...

    async def _org(self, expected_org_id: ExpectedOrg) -> str | AnyOrg:
        check_expected_org(expected_org_id)
        return await self.caller_org() if expected_org_id is None else expected_org_id

    async def _trusted(self, public_key: str | bytes) -> str | bytes:
        """``public_key``, or the status route's key for ``"status"`` (``ValueError`` if none)."""
        if public_key != STATUS_KEY:
            return public_key
        key = await self.public_key()
        if key is None:
            raise ValueError(NO_STATUS_KEY)
        return key

    async def verify_head(
        self,
        head_line: str | Mapping[str, Any],
        public_key: str | bytes,
        *,
        expected_org_id: ExpectedOrg = None,
        require_content_bound: bool = True,
        max_age_s: float | None = None,
    ) -> HeadVerification:
        """Check the Ed25519 signature of an export's ``audit_head`` line.

        Same as :meth:`Audit.verify_head`, the default org included. Contract change: it is a
        coroutine (``await`` it), because ``public_key="status"`` reads the key from
        ``GET /v1/status`` and the default org comes from ``GET /v1/auth/whoami``; an explicit
        key and an explicit org (or ``ANY_ORG``) make no request. ``public_key`` has no default
        and is required, as on the sync facade; so is ``max_age_s``.
        """
        check_max_age(max_age_s)
        check_expected_org(expected_org_id)
        parse_head(head_line)
        key = await self._trusted(public_key)
        result = check_head(
            head_line,
            key,
            expected_org_id=await self._org(expected_org_id),
            require_content_bound=require_content_bound,
        )
        return apply_max_age(result, max_age_s)

    async def verify_export(
        self,
        lines: str | Iterable[str] | AsyncIterable[str],
        public_key: str | bytes,
        *,
        allow_unchained: bool = False,
        previous: str | Iterable[str] | None = None,
        expected_org_id: ExpectedOrg = None,
        require_unfiltered: bool = False,
        require_content_bound: bool = True,
        since_head: SinceHeadLike | None = None,
        max_age_s: float | None = None,
    ) -> ExportVerification:
        """Same as :meth:`Audit.verify_export`, as a coroutine (``"status"`` reads the key from
        the server, and the default org comes from ``GET /v1/auth/whoami``). ``lines`` may also
        be an asynchronous iterable of lines, such as :meth:`export_lines`; ``previous`` is a
        plain text or an iterable of lines.

        Against a legacy head (accepted only with ``require_content_bound=False``) the client
        check binds only the last row and the linkage between neighbouring rows (rows before the
        last can be replaced by someone who rewrites ``prev_hash`` and ``hash``; check
        ``signed_at`` for an older export); a head that binds the content also fixes every event
        line. The row hashes are keyed: only ``sandfort audit verify`` or ``audit-verify``
        proves them, and the full chain. ``since_head`` and ``max_age_s`` as on the sync facade.
        """
        check_max_age(max_age_s)
        check_expected_org(expected_org_id)
        watch = None if since_head is None else SinceWatch(coerce_since_head(since_head))
        if isinstance(lines, AsyncIterable):
            scan = await scan_export_async(
                lines if watch is None else watch.watch_async(lines), previous
            )
        else:
            scan = scan_export(lines if watch is None else watch.watch(lines), previous)
        key = await self._trusted(public_key)
        return export_result(
            scan,
            key,
            allow_unchained=allow_unchained,
            expected_org_id=await self._org(expected_org_id),
            require_unfiltered=require_unfiltered,
            require_content_bound=require_content_bound,
            since=watch,
            max_age_s=max_age_s,
        )

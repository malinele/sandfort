"""Helpers of ``audit verify-head``: the public key from the server status (no login needed),
the success line that states what was proven, and the note on a filtered export."""

import os
from collections.abc import Iterable
from datetime import UTC, datetime

import httpx
from sandfort_sdk.audit_export import ExportVerification
from sandfort_sdk.audit_head import HeadVerification, public_key_from_status
from sandfort_sdk.audit_org import ANY_ORG, AnyOrg
from sandfort_sdk.exceptions import SandfortSDKError

from sandfort_cli.config import BASE_URL_ENV, read_profile, stored_base_url, validate_base_url
from sandfort_cli.output import CliError, cli_errors, shown
from sandfort_cli.sandboxes import strip_userinfo
from sandfort_cli.sanitise import caller_key

EXIT_USAGE = 2
STATUS_PATH = "/v1/status"
STATUS_TIMEOUT_S = 15.0
NOT_PROVEN = (
    "not verified: the keyed row hashes (only the chain key proves them: sandfort audit "
    "verify) and that this is the newest export"
)
SECONDS_PER = (("d", 86400), ("h", 3600), ("m", 60))
FILTER_ORDER = ("from", "to", "request_id", "outcome")
NOT_COMPLETE = "not the complete log"
UNFILTERED_PROVEN = "the unfiltered marker (the server made the export without a filter)"
COMPLETENESS_UNKNOWN = (
    "and completeness: the head carries neither a filtered nor an unfiltered marker "
    "(signed before round 109)"
)
UNBOUND_ORG_NOTE = (
    "note: no --expect-org: a genuine export of any org signed by this key verifies (org_id "
    "says whose); pass --expect-org <org_id>, or --any-org to check another org on purpose. "
    "From sandfort-sdk 0.2.0 the command requires one of them"
)
FILTERED_NOTE = (
    "note: filtered export ({bounds}): an export with a from, to, request_id or outcome filter "
    f"is {NOT_COMPLETE}, and the linkage between neighbouring rows was not checked"
)


def org_policy(expected_org: str | None, any_org: bool) -> str | AnyOrg:
    """The org the head must name, or ``ANY_ORG``; a usage error for an empty --expect-org or for
    --expect-org together with --any-org. Without either the check names no org (deprecated)."""
    if expected_org == "":
        raise CliError("--expect-org must not be empty", client=True)
    if expected_org is not None and any_org:
        raise CliError("--any-org and --expect-org exclude each other", client=True)
    return ANY_ORG if expected_org is None else expected_org


def unbound_org_note() -> str:
    """The stderr note of a check without --expect-org and without --any-org."""
    return UNBOUND_ORG_NOTE


def status_url() -> str:
    """The ``/v1/status`` url of the configured server; needs no api key (the route is public)."""
    base = os.environ.get(BASE_URL_ENV) or stored_base_url(read_profile())
    if not base:
        raise CliError(
            "no server url to read the public key from; pass --public-key, or run "
            f"'sandfort login' or set {BASE_URL_ENV}",
            client=True,
        )
    return validate_base_url(strip_userinfo(base)) + STATUS_PATH


def server_public_key() -> str:
    """``audit_public_key`` of the server status, fetched without credentials; a usage error
    when the server has none."""
    with cli_errors(EXIT_USAGE):
        url = status_url()
    failed: str | None = None
    key = None
    try:
        reply = httpx.get(url, timeout=STATUS_TIMEOUT_S, headers={"Accept": "application/json"})
        reply.raise_for_status()
        body = reply.json()
        key = public_key_from_status(body.get("data") if isinstance(body, dict) else None)
    except (httpx.HTTPError, ValueError, SandfortSDKError) as exc:
        failed = type(exc).__name__
    if failed is not None:
        with cli_errors():  # raised outside the except block: no httpx request in __context__
            raise CliError(f"cannot read the public key from {STATUS_PATH}: {failed}")
    if key is None:
        with cli_errors(EXIT_USAGE):
            raise CliError(
                "the server publishes no audit_public_key; pass --public-key or ask the "
                "operator to set SANDFORT_AUDIT_SIGNING_KEY together with "
                "SANDFORT_AUDIT_CHAIN_KEY",
                client=True,
            )
    return key


def age_text(moment: datetime | None) -> str:
    """How long ago ``moment`` was, in the largest whole unit (``3h``); ``unknown`` without one."""
    if moment is None:
        return "unknown"
    seconds = max(0, int((datetime.now(UTC) - moment).total_seconds()))
    for unit, size in SECONDS_PER:
        if seconds >= size:
            return f"{seconds // size}{unit}"
    return f"{seconds}s"


def filters_text(filters: Iterable[tuple[str, str]] | None) -> str:
    """The signed filters (``(name, value)`` pairs) as ``from=..., to=...``: the four known names
    in that order, then any other name sorted; every name and value goes through the sanitiser."""
    given = dict(filters or {})
    names = [name for name in FILTER_ORDER if name in given]
    names += sorted(name for name in given if name not in FILTER_ORDER)
    key = caller_key()
    return ", ".join(f"{shown(name, key)}={shown(given[name], key)}" for name in names)


def filtered_note(result: ExportVerification) -> str:
    """The stderr note on a filtered export: its signed bounds, and what that means."""
    return FILTERED_NOTE.format(bounds=filters_text(result.filters))


def proof_line(result: HeadVerification, expected_org: str | None = None) -> str:
    """One line on success: what the check proved (with the age of ``signed_at``) and what not.

    With ``expected_org`` the line also says that the signed head names that org. For a
    filtered export the line names its bounds and says that it is not the complete log, for a
    head marked unfiltered it names the marker, and for a head with neither marker it says that
    completeness is not known.
    """
    signed = f"the Ed25519 signature (signed {age_text(result.signed_at)} ago)"
    if expected_org is not None:
        signed += f" and the signed head's org ({result.org_id})"
    if not isinstance(result, ExportVerification):
        return f"verified: {signed} only (--head-only); {NOT_PROVEN}"
    parts = [signed]
    if result.content_bound:
        parts.append("the SHA-256, count and first row of the exported lines")
    parts.append("each row's org and the last row")
    if not result.filtered:
        parts.append("the linkage between neighbouring rows")
    if result.unfiltered:
        parts.append(UNFILTERED_PROVEN)
    if result.new_rows is not None:
        parts.append(f"the earlier export as a prefix ({result.new_rows} new rows)")
    if result.since_ok:
        parts.append("the saved head's row, with its hash, in this export (--since-head)")
    unproven = NOT_PROVEN
    if result.filtered:
        unproven += (
            f", and completeness: the export is filtered ({filters_text(result.filters)}), "
            f"so it is {NOT_COMPLETE}"
        )
    elif not result.unfiltered:
        unproven += f", {COMPLETENESS_UNKNOWN}"
    return f"verified: {', '.join(parts)}; {unproven}"

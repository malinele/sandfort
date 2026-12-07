"""Round 117 (lane F): the client documentation catches up with rounds 115 and 116.

Each pinned string is one whole sentence. The text is flattened first, so a re-wrapped line does
not break a test, but a reworded sentence does: reword it here in the same change.
Sources: B81 and B161 (the key status filter takes `expired`), B85 and B164 (the pilot guide
describes `key rotate`), B55 (the issue report commands), B162 (the `issues` route of
`audit.read`).

The pilot guide is private and the public export leaves it out, so every test that reads it is
skipped when the file is absent.
"""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
GUIDE = DOCS / "connect-guide.md"
OPERATIONS = DOCS / "operations.md"
GOVERNANCE = DOCS / "governance.md"
PILOT_GUIDE = ROOT / "marketing" / "pilot" / "beta-connect-guide.md"

needs_private_guide = pytest.mark.skipif(
    not PILOT_GUIDE.is_file(),
    reason="private pilot guide not present in public tree",
)
GUIDES = [GUIDE, pytest.param(PILOT_GUIDE, marks=needs_private_guide, id="pilot")]


def _flat(path: Path) -> str:
    return re.sub(r"\s+", " ", path.read_text(encoding="utf-8"))


STATUS_HTTP = (
    "`GET /v1/api-keys?status=active` returns only the keys that are neither revoked nor expired, "
    "`?status=expired` only the keys past their `expires_at` that are not revoked, and "
    "`?status=revoked` only the revoked ones (a revoked key that has also expired counts as "
    "revoked)."
)
STATUS_SDK_LIST = (
    'pass `status="active"`, `status="expired"` or `status="revoked"` to have the server filter'
)
STATUS_SDK_CODE = (
    'so expired and revoked keys can be listed from code too (`status="expired"` or '
    '`status="revoked"`).'
)
STATUS_CLI = (
    "`key list --status active|expired|revoked` asks the server for that subset and overrides the "
    "default hiding."
)
STATUS_CLI_LINE = "sandfort key list --status expired"
STATUS_OPERATIONS = (
    "`?status=active` keeps the keys that are neither revoked nor expired, `?status=expired` "
    "keeps the keys past their `expires_at` that are not revoked, and `?status=revoked` lists "
    "only revoked keys (a revoked key that has also expired counts as revoked), and any other "
    "value answers 422."
)
ROTATE_HEAD = (
    "**Rotate with one command.** `sandfort key rotate key_...` reads `GET /v1/auth/whoami`"
)
ROTATE_LIMITS = (
    "It refuses to rotate the key that makes the call, a revoked or expired key and a "
    "platform-admin key, before anything is written, and it needs `api_keys:admin`."
)
ROTATE_FAILURE = (
    "If the revoke fails after the mint, the command prints the new secret anyway, exits 1 and "
    "names the new key id, so you can revoke the old key again."
)
ROTATE_SDK = '`client.apiKeys.rotate("key_...", { name, expiresInMs, noExpiry })` in TypeScript.'
ROTATE_OLD_CLI = (
    "If your `sandfort` CLI or SDK has no rotate command or call, it predates it, and the steps "
    "by hand below do the same."
)
# The text is flattened, so the runs of spaces that align the comments in the code block are one.
ROTATE_CLI_LINE = "sandfort key rotate key_... # mint the replacement, then revoke the old key"
KEY_HELPERS = (
    "The Python SDK has API key helpers (`create_api_key`, `list_api_keys`, `revoke_api_key` and "
    "`rotate_api_key`) and the CLI has `sandfort key create`, `key list`, `key revoke` and `key "
    "rotate`."
)
ISSUES_HEADING = "### Issue reports from a sandbox"
ISSUES_INTRO = (
    "A sandbox can report a problem it found in its own isolation (an escape, a network policy "
    "gap, an exposed credential, a resource limit, an audit gap or something else)."
)
ISSUES_CLI = (
    'sandfort sandbox report-issue sbx_... --category network_policy --summary "egress is open" '
    "\\ --detail-file evidence.txt"
)
ISSUES_LIST_CLI = "sandfort sandbox issues sbx_..."
ISSUES_SCOPES = (
    "Filing a report needs `sandboxes:write` and listing the reports of a sandbox needs "
    "`sandboxes:read`, and a key with `sandbox_labels` gets 404 for a sandbox outside its labels."
)
ISSUES_LIMITS = (
    "A sandbox may file 10 reports and a key 30 in a rolling hour, and the next one answers 429 "
    "`RATE_LIMITED`."
)
ISSUES_DUPLICATE = (
    "A report identical to one filed for the same sandbox in the last 24 hours answers 200 with "
    "that earlier report and writes nothing."
)
ISSUES_REDACTION = (
    "The server replaces secrets it recognises with `[redacted]` on a best-effort basis, so a "
    "secret of another form is stored as written."
)
ISSUES_UNTRUSTED = (
    "The text of a listed report came from code in the sandbox, so treat it as untrusted."
)
ISSUES_SECRETS = (
    "Evidence that holds a secret goes through `--detail-file PATH` (`-` reads stdin), not "
    "through an argument, because arguments stay in shell history and in the process list."
)
ISSUES_SHOWN = "The command sends a report once and shows a 429 at once, with no retry."

GOV_ROUTE = (
    "A listing of the issue reports of a sandbox (`GET /v1/sandboxes/{sandbox_id}/issues`) "
    "writes the same row with `route` `issues`."
)
GOV_ROUTE_SCOPE = (
    "The row is per key and hour across all sandboxes, so it does not name the sandbox."
)
GOV_ROUTE_READ = (
    "Issue reports are readable with `sandboxes:read`, and by a key with `sandbox_labels` for the "
    "sandboxes inside its labels."
)
GOV_TABLE = (
    "| `audit.read` | a list or verify of the audit log, or a listing of the issue reports of a "
    "sandbox, at most one per key and route per hour. `route` (`list`, `verify` or `issues`) "
    "names which, `reads_coalesced` counts the calls suppressed since the last row. The `issues` "
    "row does not name the sandbox |"
)


@pytest.mark.parametrize("guide", GUIDES)
def test_status_filter_names_expired(guide: Path) -> None:
    text = _flat(guide)
    assert STATUS_HTTP in text
    assert STATUS_SDK_LIST in text
    assert STATUS_SDK_CODE in text
    assert STATUS_CLI in text
    assert STATUS_CLI_LINE in text


@pytest.mark.parametrize("guide", GUIDES)
def test_status_filter_no_longer_says_active_and_revoked_only(guide: Path) -> None:
    text = _flat(guide)
    assert "`?status=revoked` only the revoked ones; without" not in text
    assert "`key list --status active|revoked`" not in text
    assert 'pass `status="active"` or `status="revoked"`' not in text
    assert "so revoked keys can be listed from code too" not in text


def test_operations_runbook_names_expired() -> None:
    text = _flat(OPERATIONS)
    assert STATUS_OPERATIONS in text
    assert "`?status=revoked` lists only revoked keys, and any other value" not in text


@pytest.mark.parametrize("guide", GUIDES)
def test_guides_describe_rotate_with_its_limits(guide: Path) -> None:
    text = _flat(guide)
    assert ROTATE_HEAD in text
    assert ROTATE_LIMITS in text
    assert ROTATE_FAILURE in text
    assert ROTATE_SDK in text
    assert "`KeyRotationError`" in text
    assert ROTATE_OLD_CLI in text
    assert ROTATE_CLI_LINE in text
    assert KEY_HELPERS in text


@pytest.mark.parametrize("guide", GUIDES)
def test_guides_no_longer_say_there_is_no_rotate_call(guide: Path) -> None:
    text = _flat(guide)
    assert "There is no rotate call" not in text
    assert "`create_api_key`, `list_api_keys`, `revoke_api_key`) and the CLI has" not in text


@pytest.mark.parametrize("guide", GUIDES)
def test_guides_document_the_issue_report_commands(guide: Path) -> None:
    text = _flat(guide)
    for pinned in (
        ISSUES_HEADING,
        ISSUES_INTRO,
        ISSUES_CLI,
        ISSUES_LIST_CLI,
        ISSUES_SCOPES,
        ISSUES_LIMITS,
        ISSUES_DUPLICATE,
        ISSUES_REDACTION,
        ISSUES_UNTRUSTED,
        ISSUES_SECRETS,
        ISSUES_SHOWN,
    ):
        assert pinned in text


def test_governance_names_the_issues_route_of_audit_read() -> None:
    text = _flat(GOVERNANCE)
    assert GOV_ROUTE in text
    assert GOV_ROUTE_SCOPE in text
    assert GOV_ROUTE_READ in text
    assert GOV_TABLE in text
    assert "`route` (`list` or `verify`)" not in text

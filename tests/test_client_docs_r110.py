"""Round 110: the client-report documentation fixes are written down and stay written down.

Each pinned string is one whole sentence. The text is flattened first, so a re-wrapped line
does not break a test, but a reworded sentence does: reword it here in the same change.
Sources: B70 (webhooks are org-wide), B73 (the six emitted event types and the 422 on a
dead filter), B78 (replacing a webhook secret), B80 (a working key next to the admin key),
B83 (one volume, several sandboxes), B85 (rotating and revoking a key), B91 (contained, not
hidden).
"""

import re
from pathlib import Path

import pytest

from sandfort.api.schemas.sandboxes import VolumeMountSpec
from sandfort.domain.events import EventType
from sandfort.services.emitted_events import EMITTED_EVENT_TYPES

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
GOVERNANCE = DOCS / "governance.md"
ARCHITECTURE = DOCS / "architecture.md"
AUDIT_REVIEWERS = DOCS / "audit-for-reviewers.md"
ISOLATION = DOCS / "isolation-tiers.md"
GUIDE = DOCS / "connect-guide.md"
PILOT_GUIDE = ROOT / "marketing" / "pilot" / "beta-connect-guide.md"

needs_private_guide = pytest.mark.skipif(
    not PILOT_GUIDE.is_file(),
    reason="private pilot guide not present in public tree",
)
GUIDES = [GUIDE, pytest.param(PILOT_GUIDE, marks=needs_private_guide, id="pilot")]

EMITTED = set(EMITTED_EVENT_TYPES)
NOT_EMITTED = {t.value for t in EventType} - EMITTED
TYPE_RE = re.compile(r"`([a-z_]+\.[a-z_]+)`")

GOV_EMITTED = (
    "Emitted event types: the server emits 6 types today, all for sandboxes: `sandbox.created`, "
    "`sandbox.started`, `sandbox.stopped`, `sandbox.deleted`, `sandbox.error` and "
    "`sandbox.issue_reported` (`src/sandfort/services/emitted_events.py`)."
)
GOV_NOT_EMITTED = (
    "Not emitted yet: the catalog in `src/sandfort/domain/events.py` also names "
    "`sandbox.auto_stopped`, `snapshot.created`, `snapshot.active`, `snapshot.error`, "
    "`snapshot.deleted`, `volume.created`, `volume.deleted` and `quota.exceeded`, but no code "
    "path sends them."
)
GOV_FILTER = (
    "A filter entry for one of them is refused: `POST /v1/webhooks` and `PATCH /v1/webhooks/{id}` "
    "answer 422 `VALIDATION_ERROR` on `event_types`, and the message names every entry that "
    "matches no emitted type."
)
GOV_FILTER_RULE = (
    "An entry is valid when it matches at least one emitted type: `*`, `sandbox.*` and each of "
    "the six exact names are valid, and so is an empty list."
)
GOV_FILTER_STORED = (
    "An endpoint stored before the check keeps its filter and keeps working, and a `PATCH` that "
    "does not send `event_types` is not checked."
)
GOV_AUTO_STOP = "An auto stop arrives as `sandbox.stopped` with `stop_cause` `auto_stop`."
GOV_AUTO_STOP_AUDIT = "`sandbox.auto_stopped` is an audit action, not a webhook event."
GOV_PAYLOAD = (
    "Payload: the signed body is a JSON object with `id` (the `webhook-id`), `type`, "
    "`created_at` and `data`.",
    "For the five lifecycle types `data` holds `sandbox_id`, `state`, `reason`, `error_code` and "
    "`stop_cause` and nothing else.",
    "An endpoint whose filter is `*` or empty receives these events for every sandbox in the "
    "organization.",
)
GOV_ISSUE_EVENT = (
    '`sandbox.issue_reported` is sent once for each new issue report (see "Issue reports"), and '
    "its `data` holds `sandbox_id`, `report_id`, `category`, `redacted` and `state` and nothing "
    "else, never the summary or the detail.",
    "An endpoint whose filter is empty, `*`, `sandbox.*` or `sandbox.issue_reported` receives it.",
)
GOV_LABEL = (
    "Webhook endpoints are org-wide as well: every `/v1/webhooks` route answers 403 to a key "
    "with `sandbox_labels`, even when it holds `webhooks:write`, and the refusal is audited as "
    "`request.denied`.",
    "An endpoint receives the events of every sandbox in the organization that its filter "
    "admits, so a label scope cannot narrow what it receives "
    "(`src/sandfort/api/routes/webhooks.py`, `src/sandfort/workers/webhook_dispatcher.py`).",
)
GOV_SECRET = (
    "On a server that does not have the rotate route yet, or when the old and the new secret must "
    "be told apart by endpoint, replace a secret with two endpoints.",
    'Create a second endpoint with the same `url` and `event_types` and with `"enabled": '
    "false`, so that it receives nothing before the receiver knows its secret.",
    'Once it does, enable the new endpoint with `PATCH /v1/webhooks/{new}` and `"enabled": true`.',
    "An endpoint is disabled after 50 failed attempts in a row, so an enabled endpoint with an "
    "unknown secret can end up disabled.",
    "Before you delete the old endpoint, wait until `GET "
    "/v1/webhooks/{old}/deliveries?state=pending` returns no delivery.",
    "Read every page, not only the first. The server scans at most 1000 rows per request, so "
    "when the endpoint has many older deliveries a page can be empty while a pending one exists "
    "further on.",
    "Repeat the request with `cursor` set to the `meta.next_cursor` of the previous answer, with "
    "the same `state` filter, until `meta.next_cursor` is `null`.",
    "The 8 minutes are the usual wait with no backlog and not an upper bound, because an "
    "endpoint sends one delivery at a time and a backlog delays its retries.",
    "Create does not refuse a URL that another endpoint already uses.",
    "Each event is now delivered once per endpoint with the same `webhook-id`, so deduplicate "
    "on `webhook-id`.",
    "Deleting an endpoint also deletes its deliveries, so a retry still due on it would be lost.",
    "The create and the delete are audited as `webhook.endpoint_created` and "
    "`webhook.endpoint_deleted`.",
)
ARCH_EVENTS = (
    "The server emits six types. Five come from the sandbox repository wrapper in "
    "`services/events.py`: `sandbox.created` on insert, and `sandbox.started`, `sandbox.stopped`, "
    "`sandbox.deleted` and `sandbox.error` when a sandbox enters `started`, `stopped`, "
    "`destroyed` or `error`. The sixth, `sandbox.issue_reported`, is published by "
    "`services/issue_reports.py` for each new issue report."
)
ARCH_FILTER = (
    "A webhook filter entry that matches none of the six is refused with 422 at create and at "
    "`PATCH` (`api/schemas/webhooks.py`, `services/emitted_events.py`)."
)
REVIEWERS_EVENTS = (
    "Webhook events are about sandboxes only, and the server emits six types: "
    "`sandbox.created`, `sandbox.started`, `sandbox.stopped`, `sandbox.deleted`, "
    "`sandbox.error` and `sandbox.issue_reported`. The other eight types in the catalog are not "
    "emitted yet."
)
REVIEWERS_ISSUE = (
    "A problem report filed for a sandbox is an audit row with the action "
    '`sandbox.issue_reported`, and its text is untrusted (see "Issue reports" in the '
    "governance page)."
)
GUIDE_WEBHOOK = (
    "the server emits six event types, all for sandboxes: `sandbox.created`, "
    "`sandbox.started`, `sandbox.stopped`, `sandbox.deleted`, `sandbox.error` and "
    "`sandbox.issue_reported`.",
    "Snapshot, volume and quota events and `sandbox.auto_stopped` are not emitted yet, and a "
    "filter entry for one of them is refused: create and `PATCH` answer 422 `VALIDATION_ERROR` "
    "on `event_types`.",
    "`*`, `sandbox.*` and the six exact names stay valid, and an endpoint stored before the "
    "check keeps working.",
    "An auto stop arrives as `sandbox.stopped` with `stop_cause` `auto_stop`.",
)
GUIDE_WEBHOOK_ROW = (
    "| `webhooks:write` | All `/v1/webhooks` routes, including list, deliveries and redeliver. "
    "An org-wide key only, a key with `sandbox_labels` gets 403 |"
)
WORKING = (
    "The key from your one-time link is your organization's admin key.",
    "The working key cannot mint keys, read audit events or manage webhooks.",
    "A plain revoke of the admin key leaves the working key valid, and a revoke with cascade "
    'revokes it too (see "A leaked key").',
)
WORKING_SCOPES = {
    "sandboxes:read",
    "sandboxes:write",
    "toolbox:use",
    "snapshots:read",
    "snapshots:write",
    "volumes:read",
    "volumes:write",
    "org:read",
    "usage:read",
}
ROTATE = (
    "Mint the replacement with an admin key that is not the old key, such as the key from your "
    "one-time link.",
    "A revoke with cascade revokes every key that the revoked key minted, even when the revoked "
    "key was revoked earlier, so a replacement minted by the old key dies if anyone later runs "
    "`sandfort key revoke <old id> --cascade`.",
)
LEAK = (
    "Revoke a leaked key with cascade, so every key it minted is revoked in the same call:",
    "In REST it is `DELETE /v1/api-keys/{id}?cascade=true`.",
    "Without cascade the keys it minted keep working, and the answer lists them under "
    "`dependants`.",
    "A cascade revokes API keys only, so go through the audit events of the leaked key and undo "
    "what they show.",
    "A webhook endpoint it created (`webhook.endpoint_created`) keeps receiving the events of "
    "every sandbox in the organization until you delete it.",
    "A preview token it minted (`sandbox.preview_token_created`) cannot be revoked and lasts up "
    "to 7 days, so stop the sandbox it names or delete the sandbox.",
    "Reverse any member change and any SCIM token it made as well.",
)
VOLUMES = (
    "Any number of sandboxes can mount the same volume at the same time, and each of those "
    "mounts can be read-write.",
    "Every mount points at the same Docker volume, so there is no copy per sandbox, no "
    "copy-on-write and no locking.",
    "A key without `sandbox_labels` can mount any volume of the organization read-write, into "
    "sandboxes of any label scope.",
    "A file written in one sandbox can be read in the others, and two sandboxes that write the "
    "same file race.",
    "A test checks this on the `container` tier, and how soon a write shows up under `gvisor` "
    "and `microvm` is not measured.",
)
SPEC_DOC = "Several sandboxes may mount the same volume at once, read-write in each."
SPEC_READ_ONLY = (
    "Other sandboxes can mount the same volume at the same time, and a read-write mount "
    "changes the files they see, with no locking."
)
TIER_LINK = "https://docs.sandfort.dev/isolation-tiers.html#contained-not-hidden"
TIERS = (
    "The tiers contain the code but do not hide the sandbox from it: a sandbox shows traces "
    "of its tier, such as the kernel version, and on `gvisor` a `/.dockerenv` file and a "
    "`/dev/fuse` node whose `mount` call is refused.",
    f"The full list is in [Contained, not hidden]({TIER_LINK}) on the isolation tiers page.",
)


def flat(text: str) -> str:
    """The text with every run of whitespace, line breaks included, as one space."""
    return re.sub(r"\s+", " ", text)


def read(path: Path) -> str:
    return flat(path.read_text(encoding="utf-8"))


def section(path: Path, heading: str) -> str:
    """Flattened text from the line equal to ``heading`` to the next heading of its level or up.

    Lines inside code fences are kept in the text but never count as headings.
    """
    level = len(heading) - len(heading.lstrip("#"))
    taken: list[str] = []
    inside = False
    fenced = False
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.lstrip().startswith("```"):
            fenced = not fenced
        found = None if fenced else re.match(r"(#+)\s", line)
        if inside and found and len(found.group(1)) <= level:
            break
        if not inside and not fenced and line.rstrip() == heading:
            inside = True
        if inside:
            taken.append(line)
    if not inside:
        raise AssertionError(f"{path.name} has no line {heading!r}")
    return flat("\n".join(taken))


def test_code_emits_exactly_the_six_sandbox_types() -> None:
    assert EMITTED == {
        "sandbox.created",
        "sandbox.started",
        "sandbox.stopped",
        "sandbox.deleted",
        "sandbox.error",
        "sandbox.issue_reported",
    }


def test_governance_webhooks_names_exactly_the_emitted_types() -> None:
    text = section(GOVERNANCE, "## Webhooks")
    assert GOV_EMITTED in text
    assert set(TYPE_RE.findall(GOV_EMITTED)) == EMITTED


def test_governance_webhooks_names_the_types_never_emitted() -> None:
    text = section(GOVERNANCE, "## Webhooks")
    assert GOV_NOT_EMITTED in text
    assert set(TYPE_RE.findall(GOV_NOT_EMITTED)) == NOT_EMITTED


@pytest.mark.parametrize(
    "sentence",
    [
        GOV_FILTER,
        GOV_FILTER_RULE,
        GOV_FILTER_STORED,
        GOV_AUTO_STOP,
        GOV_AUTO_STOP_AUDIT,
        *GOV_PAYLOAD,
        *GOV_ISSUE_EVENT,
    ],
)
def test_governance_webhooks_carries_the_sentence(sentence: str) -> None:
    assert sentence in section(GOVERNANCE, "## Webhooks")


def test_architecture_lists_the_emitted_types() -> None:
    assert ARCH_EVENTS in read(ARCHITECTURE)
    assert ARCH_FILTER in read(ARCHITECTURE)


def test_audit_reviewers_names_the_emitted_types() -> None:
    assert REVIEWERS_EVENTS in read(AUDIT_REVIEWERS)
    assert REVIEWERS_ISSUE in read(AUDIT_REVIEWERS)


STALE = [
    (GOVERNANCE, "13 event types"),
    (GOVERNANCE, "accepted and matches nothing"),
    (ARCHITECTURE, "The server emits five types"),
    (AUDIT_REVIEWERS, "lifecycle only"),
    (GUIDE, "accepted but matches nothing"),
    pytest.param(PILOT_GUIDE, "accepted but matches nothing", marks=needs_private_guide),
    (ARCHITECTURE, "`sandbox.{created,started,stopped,deleted,error,auto_stopped}`"),
    (ARCHITECTURE, "test event"),
    (ARCHITECTURE, "`auto_stopped` event"),
    (AUDIT_REVIEWERS, "The 13 webhook event types"),
    (GUIDE, "`snapshot.created` and `quota.exceeded`"),
    (GUIDE, "events such as `sandbox.created`"),
    pytest.param(PILOT_GUIDE, "`snapshot.created` and `quota.exceeded`", marks=needs_private_guide),
    pytest.param(PILOT_GUIDE, "events such as `sandbox.created`", marks=needs_private_guide),
]


@pytest.mark.parametrize(("path", "stale"), STALE)
def test_stale_event_wording_is_gone(path: Path, stale: str) -> None:
    assert stale not in read(path)


@pytest.mark.parametrize("guide", GUIDES)
@pytest.mark.parametrize("sentence", GUIDE_WEBHOOK)
def test_connect_guide_webhooks_lists_the_emitted_types(guide: Path, sentence: str) -> None:
    assert sentence in read(guide)


def test_governance_label_scoped_keys_refuse_webhooks() -> None:
    text = section(GOVERNANCE, "### Label-scoped keys")
    for sentence in GOV_LABEL:
        assert sentence in text


@pytest.mark.parametrize("guide", GUIDES)
def test_guide_scope_row_says_webhooks_is_org_wide(guide: Path) -> None:
    assert GUIDE_WEBHOOK_ROW in guide.read_text(encoding="utf-8").splitlines()


def test_governance_documents_the_two_endpoint_secret_replacement() -> None:
    text = section(GOVERNANCE, "### Replacing a webhook secret")
    for sentence in GOV_SECRET:
        assert sentence in text


@pytest.mark.parametrize("guide", GUIDES)
@pytest.mark.parametrize("sentence", VOLUMES)
def test_volumes_section_names_shared_read_write_mounts(guide: Path, sentence: str) -> None:
    assert sentence in section(guide, "### Volumes")


def test_volume_mount_spec_description_names_several_sandboxes() -> None:
    schema = VolumeMountSpec.model_json_schema()
    assert SPEC_DOC in flat(schema["description"])
    assert SPEC_READ_ONLY in flat(schema["properties"]["read_only"]["description"])


@pytest.mark.parametrize("guide", GUIDES)
def test_guide_leaked_key_section_uses_cascade(guide: Path) -> None:
    text = section(guide, "#### A leaked key")
    assert "sandfort key revoke key_... --cascade" in text
    assert "cascade=True" in text
    for sentence in LEAK:
        assert sentence in text


@pytest.mark.parametrize("guide", GUIDES)
def test_guide_rotation_section_mints_from_another_admin_key(guide: Path) -> None:
    text = section(guide, "#### Rotating a key")
    for sentence in ROTATE:
        assert sentence in text


@pytest.mark.parametrize("guide", GUIDES)
def test_guide_working_key_section_names_the_scopes(guide: Path) -> None:
    text = section(guide, "### Mint a working key first")
    for sentence in WORKING:
        assert sentence in text
    command = text[text.index("sandfort key create agent") :]
    command = command[: command.index("```")]
    assert set(re.findall(r"-s ([a-z_]+:[a-z]+)", command)) == WORKING_SCOPES


@pytest.mark.parametrize("guide", GUIDES)
def test_isolation_tier_section_points_to_contained_not_hidden(guide: Path) -> None:
    text = section(guide, "### Choosing an isolation tier")
    assert TIER_LINK in text
    for sentence in TIERS:
        assert sentence in text


def test_the_isolation_tiers_page_has_the_contained_not_hidden_heading() -> None:
    lines = ISOLATION.read_text(encoding="utf-8").splitlines()
    assert "## Contained, not hidden" in lines

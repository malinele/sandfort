"""Round 109: the client-report documentation fixes are written down and stay written down.

Each pinned string is one whole sentence. The text is flattened first, so a re-wrapped line
does not break a test, but a reworded sentence does: reword it here in the same change.
Sources: B14 (gvisor process cap), B37 (preview over https), B59 (export trailer), B61 (snapshot
name fallback), B65 (Cache-Control), B67 (status fields).
"""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ISOLATION = ROOT / "docs" / "isolation-tiers.md"
GUIDE = ROOT / "docs" / "connect-guide.md"
OPERATIONS = ROOT / "docs" / "operations.md"
PILOT_GUIDE = ROOT / "marketing" / "pilot" / "beta-connect-guide.md"

needs_private_guide = pytest.mark.skipif(
    not PILOT_GUIDE.is_file(),
    reason="private pilot guide not present in public tree",
)

GVISOR_ROW_CELL = "`/sys/fs/cgroup/pids/pids.max` reads `max`, `ulimit -u` reads 512"

ISOLATION_SENTENCES = (
    "On `gvisor` the cgroup file `/sys/fs/cgroup/pids/pids.max` reads `max`, because `runsc` "
    "applies the pids limit to the host cgroup of the Sentry and not to a cgroup the guest can "
    "see.",
    "The guest cap is the `nproc` rlimit of 512 per uid, so verify it with `ulimit -u` and a "
    "fork loop, not with `pids.max`.",
    "`nproc` counts threads.",
    "Children that are full bash or python copies usually reach the 512 MiB memory default "
    "first, so the fork fails with `ENOMEM` or the sandbox stops (inference from the memory "
    "default, not measured).",
    "Raise `memory_mib` for fork-heavy work.",
    "While the cap is full the exec helper also gets `EAGAIN`. "
    "Recover with stop and start, or with reset.",
)

GVISOR_BULLET = (
    "Exceeding the memory limit usually stops the whole sandbox, not just one process (the "
    "limits count gVisor's own host processes).",
    "The process limit works differently: the guest cap is an `nproc` limit of 512 per uid, "
    "which `ulimit -u` shows.",
    "In one measurement on the hosted beta (2026-11-27) a fork loop of light children failed "
    "with `EAGAIN` near 509 children and the sandbox kept running.",
    "A fork loop of full bash or python copies can fail with `ENOMEM`, or the sandbox can stop, "
    "before 512 processes.",
    "What stops it first is not measured yet: it may be the 512 MiB memory default or the host "
    "process limit.",
    "A larger `memory_mib` may help for fork-heavy work, but its effect on this is not measured.",
    "While the cap is full, exec calls can also fail with `EAGAIN`. "
    "Recover with stop and start, or with reset.",
    "The cgroup file `/sys/fs/cgroup/pids/pids.max` reads `max` inside the sandbox, so read the "
    "limit with `ulimit -u` instead.",
)

# Each trailer body is pinned together with the type it describes: swapping the two sentences
# would invert what a reader trusts, so the type name is part of the pinned span.
AUDIT_HEAD_BULLET = (
    "- `audit_head`: a signed head over the last row (`org_id`, `row_id`, `hash`, `hmac`; with an "
    "Ed25519 signing key also `alg`, `public_key`, `signature` and `signed_at`). "
    "It appears whenever the server has a chain key and the export holds at least one row. "
    "Any of `from`, `to`, `request_id` or `outcome` adds `filtered: true` and `filters` to the "
    "head, and a reader then checks the content binding but not the linkage of the rows. "
    "A head with no filter carries a signed `unfiltered: true` instead, and `--require-complete` "
    "(Python SDK `require_unfiltered`, TypeScript SDK `requireUnfiltered`) accepts only that."
)
EXPORT_SUMMARY_BULLET = (
    "- `export_summary`: the row count (`rows`) and the filter names (`filters`). "
    "It appears only for an empty export or a server without a chain key. "
    "It names no row and is not signed."
)
TRAILER = (AUDIT_HEAD_BULLET, EXPORT_SUMMARY_BULLET)

PREVIEW = (
    "Send a preview token only over https, because a token sent over plain http has already "
    "crossed the network in clear.",
    "On the hosted beta the edge answers plain http with a redirect to https that keeps the "
    "query, so the token of `url` comes back in the `Location` header.",
)
PREVIEW_BROWSER = (
    "Open `browser_url` in a browser, because a browser never sends its fragment to a server."
)

SNAPSHOT_PULLED = (
    "A value that matches no visible snapshot, a deleted one included, is pulled as an image "
    "reference, and the create fails in the job as `image_not_found` when no such image exists."
)
SNAPSHOT_FALLBACK = (
    "A mistyped or deleted snapshot name that is also the name of a public repository can "
    "therefore pull and run that image when its registry is allowed."
)
REGISTRIES = (
    "Operators limit which registries a server pulls from with `SANDFORT_ALLOWED_REGISTRIES`. "
    "An empty list or the single entry `*` allows any registry except one named by an IP address "
    "or a loopback name (`localhost`, a name ending in `.localhost`, `ip6-localhost`, "
    "`ip6-loopback`, `localhost.localdomain`, `localhost4`, `localhost6`, "
    "`localhost4.localdomain4`, `localhost6.localdomain6`), which the operator must list by name, "
    "and a `prod` server does not start with an empty list."
)
REGISTRIES_STALE = "and an empty list allows any registry."
SNAPSHOT = (SNAPSHOT_PULLED, REGISTRIES, SNAPSHOT_FALLBACK)
# Round 127 integration copied the guide to the pilot guide, so both carry the registry sentence.
PILOT_SNAPSHOT = SNAPSHOT

HEADERS = (
    "JSON and empty answers also carry `Cache-Control: no-store` unless the route sets its own "
    "value.",
)

STATUS_PUBLIC = (
    "The endpoint is public by design: deploy checks, the CLI login probe, operator notices "
    "and audit key pinning need to read it without an API key."
)

EXPORT_MARK = (
    "An export given any of `from`, `to`, `request_id` or `outcome` is marked `filtered: true`, "
    "and the check then skips the linkage of adjacent rows."
)

COMPLETE_LOG = (
    "A filtered export is not the complete log, and `verify-head` exits 0 on it unless you ask "
    "otherwise.",
    "Add `--require-complete` (Python SDK `require_unfiltered=True`, TypeScript SDK "
    "`requireUnfiltered: true`) to fail it with the reason `filtered_export`.",
    "A server older than the round 109 build (`v0.1.0-beta.91` and older) marked only `request_id` "
    "and `outcome` exports, so a head without `filtered` from such a server does not prove that "
    "the export had no `from` or `to`.",
    "Take a fresh export from an updated server when you need the complete log.",
    "| `filtered_export` | Only with `--require-complete`: the head is marked `filtered`, so the "
    "file is not the complete log (checked last) |",
)

OPERATIONS_FILTER = (
    "with any of `from`, `to`, `request_id` or `outcome` it is marked `filtered: true`, and the "
    "file is not the complete log.",
    "one cut by any of `from`, `to`, `request_id` or `outcome` is marked `filtered`, "
    "`verify-head` then skips the neighbour-linkage check, and the file is not the complete log.",
    "A server older than the round 109 build (`v0.1.0-beta.91` and older) marked only "
    "`request_id` and `outcome` exports, so take a fresh export when you need the complete log.",
)

GUIDE_SENTENCES = (
    EXPORT_MARK,
    *COMPLETE_LOG,
    *GVISOR_BULLET,
    *TRAILER,
    *PREVIEW,
    PREVIEW_BROWSER,
    *SNAPSHOT,
    *HEADERS,
)
# The pilot guide copies these sections. It has no `browser_url` text, so nothing about it is added.
PILOT_SENTENCES = (
    EXPORT_MARK,
    *COMPLETE_LOG,
    *GVISOR_BULLET,
    *TRAILER,
    *PREVIEW,
    *PILOT_SNAPSHOT,
    *HEADERS,
)

STALE_PILOT = (
    "Exceeding the memory or process limit usually stops the whole sandbox",
    "(fork errors such as ENOMEM) without stopping anything",
    "the export is unfiltered and unbounded",
    "It appears in every other case: a filtered export",
    "An export cut by `request_id` or `outcome` is marked",
    "Children that are full bash or python copies usually run out of the 512 MiB memory",
    REGISTRIES_STALE,
)
STALE_GUIDE = STALE_PILOT

STALE_OPERATIONS = (
    "with a `request_id` or `outcome` filter it is marked `filtered: true`",
    "one cut by `request_id` or `outcome` is marked `filtered`",
)


def flat(text: str) -> str:
    """The text with every run of whitespace, line breaks included, as one space."""
    return re.sub(r"\s+", " ", text)


def read(path: Path) -> str:
    return flat(path.read_text(encoding="utf-8"))


def gvisor_row_cells(path: Path) -> list[str]:
    for line in path.read_text(encoding="utf-8").splitlines():
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if cells and cells[0] == "gvisor (runsc)" and len(cells) == 3 and "ulimit" in cells[1]:
            return cells
    raise AssertionError("no gvisor (runsc) row in the process limits table")


def test_isolation_table_names_the_v1_path_and_ulimit_for_gvisor() -> None:
    cells = gvisor_row_cells(ISOLATION)

    assert cells[1] == GVISOR_ROW_CELL
    assert "not visible" not in cells[1]


@pytest.mark.parametrize("sentence", ISOLATION_SENTENCES)
def test_isolation_tiers_explains_the_gvisor_process_cap(sentence: str) -> None:
    assert sentence in read(ISOLATION)


@pytest.mark.parametrize("sentence", GUIDE_SENTENCES)
def test_connect_guide_carries_the_sentence(sentence: str) -> None:
    assert sentence in read(GUIDE)


@pytest.mark.parametrize("stale", STALE_GUIDE)
def test_connect_guide_drops_the_stale_wording(stale: str) -> None:
    assert stale not in read(GUIDE)


@needs_private_guide
@pytest.mark.parametrize("sentence", PILOT_SENTENCES)
def test_pilot_guide_mirrors_the_sections_it_copies(sentence: str) -> None:
    assert sentence in read(PILOT_GUIDE)


@needs_private_guide
@pytest.mark.parametrize("stale", STALE_PILOT)
def test_pilot_guide_drops_the_stale_wording(stale: str) -> None:
    assert stale not in read(PILOT_GUIDE)


def test_connect_guide_keeps_the_fork_bomb_line_that_waits_for_a_live_measurement() -> None:
    text = read(GUIDE)

    assert (
        "The classic bash fork bomb `:(){ :|:& };:` usually returns exit 0 within about 1 s" in text
    )


def test_operations_status_section_says_the_endpoint_is_public_by_design() -> None:
    assert STATUS_PUBLIC in read(OPERATIONS)


@pytest.mark.parametrize("sentence", OPERATIONS_FILTER)
def test_operations_runbook_names_every_filter_that_marks_an_export(sentence: str) -> None:
    assert sentence in read(OPERATIONS)


@pytest.mark.parametrize("stale", STALE_OPERATIONS)
def test_operations_runbook_drops_the_stale_filter_wording(stale: str) -> None:
    assert stale not in read(OPERATIONS)

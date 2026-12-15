"""B157: the console page never shows browser-supplied error text.

A rejected fetch and a body that is not JSON show one fixed text each. A failure the page
built itself, an HTTP status, keeps its ``<path> -> HTTP <status>`` text. The script runs in
node against the stub dom of ``tests/test_console_assets_b153.py``.
"""

import json
import shutil
import subprocess
from typing import Any

import pytest
from tests.test_console_assets_b153 import HARNESS, needs_node, page_ids, page_script

from sandfort.api.console_audit import AUDIT_RULES_JS, AUDIT_VIEW_JS

SENTINEL = "SENTINEL-browser-text-7f3a"
NETWORK_TEXT = "request failed (network error)"
PARSE_TEXT = "response was not valid JSON"
UNEXPECTED_TEXT = "unexpected response"
BROWSER_WORDS = ("TypeError", "Cannot", "null", "reading", "undefined", "map")

# The b153 harness up to its own scenario block, so the stub dom and fetch wiring are reused.
SHARED = HARNESS.split("(async () => {")[0]

SCENARIO = (
    r"""
const NOT_JSON = {ok: true, status: 200,
  json: async () => { throw new SyntaxError("__SENTINEL__"); }};
async function run(handler) {
  const env = makeEnv(handler);
  env.connect("sf_a");
  await tick();
  env.els["verify-button"].listeners.click();
  await tick();
  return {
    sandboxes: env.els["sandboxes-status"].textContent,
    nodes: env.els["nodes-status"].textContent,
    audit: env.els["audit-status"].textContent,
    verify: env.els["verify-status"].textContent,
    verifyClass: env.els["verify-status"].className,
    status: env.els["status"].textContent,
    timers: env.timers.size,
  };
}
(async () => {
  const out = {};
  out.network = await run(() => { throw new TypeError("__SENTINEL__"); });
  out.notJson = await run(() => NOT_JSON);
  out.http500 = await run(() => resp(500, {}));
  out.http403 = await run((path) =>
    path.startsWith("/v1/nodes") || path.endsWith("/verify") ? resp(403, {}) : resp(200, {}));
  out.mixed = await run((path) => path.startsWith("/v1/nodes") ? resp(500, {}) : NOT_JSON);
  out.nullBody = await run(() => ({ok: true, status: 200, json: async () => null}));
  out.badFindings = await run((path) =>
    path.endsWith("/verify") ? resp(200, {data: {ok: false, findings: 5}}) : resp(200, {data: []}));
  console.log(JSON.stringify(out));
})().catch((e) => { console.error(e); process.exit(1); });
""".replace("__SENTINEL__", SENTINEL)
)


@pytest.fixture(scope="module")
def outcome(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    if shutil.which("node") is None:
        pytest.skip("node not installed")
    folder = tmp_path_factory.mktemp("console_b157")
    script = folder / "page.js"
    harness = folder / "harness.js"
    script.write_text(page_script(), encoding="utf-8")
    harness.write_text(SHARED + SCENARIO, encoding="utf-8")
    node = shutil.which("node")
    assert node is not None
    done = subprocess.run(
        [node, str(harness), str(script), json.dumps(page_ids())],
        capture_output=True, text=True, check=True, timeout=60,
    )
    result: dict[str, Any] = json.loads(done.stdout.strip().splitlines()[-1])
    return result


def test_the_served_script_never_reads_message_from_an_error() -> None:
    assert "err.message" not in page_script()
    assert "err.message" not in AUDIT_VIEW_JS
    assert "err.message" not in AUDIT_RULES_JS
    assert ".message" not in page_script()


@needs_node
def test_a_rejected_fetch_shows_the_fixed_network_text_everywhere(
    outcome: dict[str, Any],
) -> None:
    run = outcome["network"]
    for field in ("sandboxes", "nodes", "audit", "verify"):
        assert run[field] == NETWORK_TEXT
    assert run["verifyClass"] == "error"
    assert run["timers"] == 1
    assert SENTINEL not in json.dumps(run)


@needs_node
def test_a_body_that_is_not_json_shows_the_fixed_parse_text_everywhere(
    outcome: dict[str, Any],
) -> None:
    run = outcome["notJson"]
    for field in ("sandboxes", "nodes", "audit", "verify"):
        assert run[field] == PARSE_TEXT
    assert SENTINEL not in json.dumps(run)


@needs_node
def test_an_http_failure_keeps_the_text_the_page_built(outcome: dict[str, Any]) -> None:
    run = outcome["http500"]
    assert run["sandboxes"] == "/v1/sandboxes -> HTTP 500"
    assert run["nodes"] == "/v1/nodes -> HTTP 500"
    assert run["audit"].startswith("/v1/audit-events?")
    assert run["audit"].endswith("-> HTTP 500")
    assert run["verify"] == "/v1/audit-events/verify -> HTTP 500"
    assert run["verifyClass"] == "error"


@needs_node
def test_a_403_still_says_the_key_lacks_the_scope(outcome: dict[str, Any]) -> None:
    run = outcome["http403"]
    assert run["nodes"] == "refused: this key lacks the scope (HTTP 403)"
    assert run["verify"] == "/v1/audit-events/verify -> HTTP 403"


@needs_node
def test_each_panel_picks_its_own_failure_class(outcome: dict[str, Any]) -> None:
    run = outcome["mixed"]
    assert run["nodes"] == "/v1/nodes -> HTTP 500"
    assert run["sandboxes"] == PARSE_TEXT
    assert run["audit"] == PARSE_TEXT


@needs_node
def test_a_null_body_shows_the_fixed_unexpected_text_not_a_network_fault(
    outcome: dict[str, Any],
) -> None:
    run = outcome["nullBody"]
    for field in ("sandboxes", "nodes", "audit", "verify"):
        assert run[field] == UNEXPECTED_TEXT
    assert run["verifyClass"] == "error"
    for word in BROWSER_WORDS:
        assert word not in json.dumps(run)


@needs_node
def test_a_verify_answer_with_findings_that_is_not_a_list_shows_the_unexpected_text(
    outcome: dict[str, Any],
) -> None:
    run = outcome["badFindings"]
    assert run["verify"] == UNEXPECTED_TEXT
    assert run["verifyClass"] == "error"
    assert run["sandboxes"] == ""
    assert run["nodes"] == ""
    assert run["audit"] == ""
    for word in BROWSER_WORDS:
        assert word not in json.dumps(run)


def test_the_unexpected_text_is_a_fixed_constant_of_the_page() -> None:
    assert f'"{UNEXPECTED_TEXT}"' in page_script()

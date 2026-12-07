"""The console page script in node: stop on refusal, no stale answers, panels apart, disconnect.

B153: after a 401 or a 403 the page stops polling and drops the key. B154: an answer for a
previous key never lands in the tables. B155: one refused panel does not blank the others.
B156: a Disconnect control clears the key, the tables and the timer. The script runs against
a stub dom with a scripted fetch, the way ``tests/test_console_verify_dom.py`` does.
"""

import json
import re
import shutil
import subprocess
from typing import Any

import pytest

from sandfort.api.console_assets import NONCE_TOKEN, PAGE

needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")

HARNESS = r"""
const fs = require("fs");
const src = fs.readFileSync(process.argv[2], "utf8");
const KNOWN_IDS = new Set(JSON.parse(process.argv[3]));
function el(id) {
  return {id, children: [], className: "", textContent: "", disabled: false, value: "",
    listeners: {},
    replaceChildren() { this.children = []; },
    insertRow() {
      const r = {className: "", cells: [],
        insertCell() { const c = {textContent: ""}; this.cells.push(c); return c; },
        appendChild(c) { this.cells.push(c); }};
      this.children.push(r);
      return r;
    },
    addEventListener(t, f) { this.listeners[t] = f; }};
}
const resp = (status, body) => ({ok: status < 400, status, json: async () => body});
const tick = () => new Promise((r) => setTimeout(r, 10));
const BOX = (id) => ({data: [{id, name: "n", state: "started", node_id: "node_1"}]});
const NODE = {data: [{id: "node_1", state: "ready", running_sandboxes: 1, stale: false}]};
const EVENT = {data: [{action: "sandbox.create", outcome: "success", occurred_at: "t",
  details: {}}]};

function makeEnv(handler) {
  const els = {};
  const log = [];
  const timers = new Map();
  let next = 1;
  const document = {hidden: false, listeners: {},
    getElementById(id) {
      if (!KNOWN_IDS.has(id)) { return null; }
      return els[id] || (els[id] = el(id));
    },
    createElement() { return {textContent: ""}; },
    addEventListener(t, f) { this.listeners[t] = f; }};
  for (const id of KNOWN_IDS) { document.getElementById(id); }
  async function fetch(path, opts) {
    const key = (opts.headers.Authorization || "").replace("Bearer ", "");
    log.push({path, key});
    return handler(path, key);
  }
  const setInterval = (f) => { const id = next++; timers.set(id, f); return id; };
  const clearInterval = (id) => { timers.delete(id); };
  new Function("document", "fetch", "setInterval", "clearInterval", src)(
    document, fetch, setInterval, clearInterval);
  const env = {els, log, timers, document};
  env.connect = (key) => {
    document.getElementById("key").value = key;
    els["keyform"].listeners.submit({preventDefault() {}});
  };
  env.fire = async () => { for (const f of [...timers.values()]) { f(); } await tick(); };
  env.rows = (id) => els[id].children.length;
  env.text = (id) => els[id].children.slice(1).map((r) => r.cells.map((c) => c.textContent));
  env.count = (path) => log.filter((l) => l.path.startsWith(path)).length;
  return env;
}
function route(map) {
  return (path, key) => {
    for (const [prefix, answer] of Object.entries(map)) {
      if (path.startsWith(prefix)) { return typeof answer === "function" ? answer(key) : answer; }
    }
    return resp(404, {});
  };
}
function summary(env) {
  return {
    timers: env.timers.size, requests: env.log.length,
    status: env.els["status"].textContent, statusClass: env.els["status"].className,
    sandboxRows: env.rows("sandboxes"), nodeRows: env.rows("nodes"), auditRows: env.rows("audit"),
    sandboxStatus: env.els["sandboxes-status"].textContent,
    nodesStatus: env.els["nodes-status"].textContent,
    nodesStatusClass: env.els["nodes-status"].className,
    auditStatus: env.els["audit-status"].textContent,
    keyField: env.els["key"].value,
  };
}

(async () => {
  const out = {};

  const connected = makeEnv(route({
    "/v1/sandboxes": resp(200, BOX("sbx_ok")), "/v1/nodes": resp(200, NODE),
    "/v1/audit-events": resp(200, EVENT)}));
  connected.connect("sf_a");
  await tick();
  out.connected = summary(connected);

  const all401 = makeEnv(route({"/v1/": resp(401, {})}));
  all401.connect("sf_a");
  await tick();
  out.all401 = summary(all401);
  const before401 = all401.log.length;
  await all401.fire();
  all401.document.listeners.visibilitychange();
  await tick();
  out.all401Later = {extra: all401.log.length - before401};

  const all403 = makeEnv(route({"/v1/": resp(403, {})}));
  all403.connect("sf_a");
  await tick();
  out.all403 = summary(all403);
  const before403 = all403.log.length;
  await all403.fire();
  out.all403Later = {extra: all403.log.length - before403};

  const one401 = makeEnv(route({
    "/v1/sandboxes": resp(200, BOX("sbx_ok")), "/v1/nodes": resp(401, {}),
    "/v1/audit-events": resp(200, EVENT)}));
  one401.connect("sf_a");
  await tick();
  out.one401 = summary(one401);

  const partial = makeEnv(route({
    "/v1/sandboxes": resp(200, BOX("sbx_ok")), "/v1/nodes": resp(403, {}),
    "/v1/audit-events": resp(403, {})}));
  partial.connect("sf_a");
  await tick();
  out.partial = summary(partial);
  out.partialBoxes = partial.text("sandboxes");
  await partial.fire();
  out.partialLater = {sandboxes: partial.count("/v1/sandboxes"), nodes: partial.count("/v1/nodes"),
    audit: partial.count("/v1/audit-events"), timers: partial.timers.size};

  const flaky = makeEnv(route({
    "/v1/sandboxes": resp(200, BOX("sbx_ok")), "/v1/nodes": resp(500, {}),
    "/v1/audit-events": resp(200, EVENT)}));
  flaky.connect("sf_a");
  await tick();
  out.flaky = summary(flaky);
  await flaky.fire();
  out.flakyLater = {nodes: flaky.count("/v1/nodes"), timers: flaky.timers.size};

  let release = null;
  const stale = makeEnv(route({
    "/v1/sandboxes": async (key) => {
      if (key === "sf_a") {
        await new Promise((r) => { release = r; });
        return resp(200, BOX("sbx_old"));
      }
      return resp(200, BOX("sbx_new"));
    },
    "/v1/nodes": resp(200, NODE), "/v1/audit-events": resp(200, EVENT)}));
  stale.connect("sf_a");
  await tick();
  stale.connect("sf_b");
  await tick();
  out.staleBefore = {boxes: stale.text("sandboxes")};
  release();
  await tick();
  out.staleAfter = {boxes: stale.text("sandboxes"), status: stale.els["status"].textContent};

  const cleared = makeEnv(route({
    "/v1/sandboxes": async (key) => {
      if (key === "sf_a") { return resp(200, BOX("sbx_a")); }
      await new Promise((r) => { release = r; });
      return resp(200, BOX("sbx_b"));
    },
    "/v1/nodes": resp(200, NODE), "/v1/audit-events": resp(200, EVENT)}));
  cleared.connect("sf_a");
  await tick();
  out.clearedHad = cleared.rows("sandboxes");
  cleared.connect("sf_b");
  await tick();
  out.clearedOnConnect = {sandboxes: cleared.rows("sandboxes"), nodes: cleared.rows("nodes"),
    audit: cleared.rows("audit")};
  release();
  await tick();

  const held = makeEnv(route({
    "/v1/sandboxes": async () => {
      if (held.holdNow) { await new Promise((r) => { release = r; }); }
      return resp(200, BOX("sbx_x"));
    },
    "/v1/nodes": resp(200, NODE), "/v1/audit-events": resp(200, EVENT)}));
  held.connect("sf_a");
  await tick();
  out.heldBefore = {sandboxes: held.rows("sandboxes"), nodes: held.rows("nodes"),
    audit: held.rows("audit"), timers: held.timers.size};
  held.holdNow = true;
  await held.fire();
  const disconnect = held.els["disconnect"].listeners.click;
  if (disconnect) { disconnect(); }
  out.disconnected = summary(held);
  const beforeLate = held.log.length;
  release();
  await tick();
  out.disconnectedLate = {sandboxes: held.rows("sandboxes"), extra: held.log.length - beforeLate};
  await held.fire();
  held.document.listeners.visibilitychange();
  await tick();
  out.disconnectedTimer = {extra: held.log.length - beforeLate, timers: held.timers.size};
  console.log(JSON.stringify(out));
})().catch((e) => { console.error(e); process.exit(1); });
"""


def page_script() -> str:
    match = re.search(rf'<script nonce="{NONCE_TOKEN}">(.*?)</script>', PAGE, re.S)
    assert match is not None
    return match.group(1)


def page_ids() -> list[str]:
    """Every element id the served page has, so the stub dom returns null for any other id."""
    return sorted(set(re.findall(r'id="([^"]+)"', PAGE)))


@pytest.fixture(scope="module")
def outcome(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    if shutil.which("node") is None:
        pytest.skip("node not installed")
    folder = tmp_path_factory.mktemp("console_b153")
    script = folder / "page.js"
    harness = folder / "harness.js"
    script.write_text(page_script(), encoding="utf-8")
    harness.write_text(HARNESS, encoding="utf-8")
    node = shutil.which("node")
    assert node is not None
    done = subprocess.run(
        [node, str(harness), str(script), json.dumps(page_ids())],
        capture_output=True, text=True, check=True, timeout=60
    )
    result: dict[str, Any] = json.loads(done.stdout.strip().splitlines()[-1])
    return result


@needs_node
def test_a_401_on_every_panel_stops_polling_and_says_so(outcome: dict[str, Any]) -> None:
    run = outcome["all401"]
    assert run["timers"] == 0
    assert run["statusClass"] == "error"
    assert "401" in run["status"]
    assert "disconnected" in run["status"]
    assert run["keyField"] == ""


@needs_node
def test_after_a_401_neither_the_timer_nor_the_tab_sends_a_request(
    outcome: dict[str, Any],
) -> None:
    assert outcome["all401Later"]["extra"] == 0


@needs_node
def test_a_403_on_every_panel_stops_polling_and_says_so(outcome: dict[str, Any]) -> None:
    run = outcome["all403"]
    assert run["timers"] == 0
    assert run["statusClass"] == "error"
    assert "403" in run["status"]
    assert outcome["all403Later"]["extra"] == 0


@needs_node
def test_a_401_on_one_panel_drops_the_key_for_all(outcome: dict[str, Any]) -> None:
    run = outcome["one401"]
    assert run["timers"] == 0
    assert "401" in run["status"]
    assert run["sandboxRows"] == 0


@needs_node
def test_a_refused_panel_does_not_blank_the_others(outcome: dict[str, Any]) -> None:
    run = outcome["partial"]
    assert outcome["partialBoxes"] == [["sbx_ok", "n", "started", "node_1"]]
    assert run["nodeRows"] == 0
    assert run["auditRows"] == 0
    assert "403" in run["nodesStatus"]
    assert "error" in run["nodesStatusClass"].split()
    assert "403" in run["auditStatus"]
    assert run["sandboxStatus"] == ""


@needs_node
def test_a_refused_panel_is_not_requested_again_but_the_others_are(
    outcome: dict[str, Any],
) -> None:
    later = outcome["partialLater"]
    assert later["timers"] == 1
    assert later["sandboxes"] == 2
    assert later["nodes"] == 1
    assert later["audit"] == 1


@needs_node
def test_a_failing_panel_shows_its_error_and_leaves_the_others(outcome: dict[str, Any]) -> None:
    run = outcome["flaky"]
    assert run["sandboxRows"] == 2
    assert run["auditRows"] == 2
    assert "500" in run["nodesStatus"]
    assert outcome["flakyLater"]["timers"] == 1
    assert outcome["flakyLater"]["nodes"] == 2


@needs_node
def test_connecting_with_a_new_key_empties_the_tables_at_once(outcome: dict[str, Any]) -> None:
    assert outcome["clearedHad"] == 2
    assert outcome["clearedOnConnect"] == {"sandboxes": 0, "nodes": 0, "audit": 0}


@needs_node
def test_an_answer_for_a_previous_key_is_dropped(outcome: dict[str, Any]) -> None:
    assert outcome["staleBefore"]["boxes"] == [["sbx_new", "n", "started", "node_1"]]
    assert outcome["staleAfter"]["boxes"] == [["sbx_new", "n", "started", "node_1"]]


@needs_node
def test_disconnect_clears_the_key_the_tables_and_the_timer(outcome: dict[str, Any]) -> None:
    assert outcome["heldBefore"] == {"sandboxes": 2, "nodes": 2, "audit": 2, "timers": 1}
    run = outcome["disconnected"]
    assert run["timers"] == 0
    assert run["sandboxRows"] == 0
    assert run["nodeRows"] == 0
    assert run["auditRows"] == 0
    assert run["keyField"] == ""
    assert run["status"] == "disconnected"
    assert run["statusClass"] == ""


@needs_node
def test_an_answer_that_lands_after_disconnect_is_dropped(outcome: dict[str, Any]) -> None:
    assert outcome["disconnectedLate"]["sandboxes"] == 0
    assert outcome["disconnectedTimer"] == {"extra": 0, "timers": 0}


def test_the_page_has_a_disconnect_button_outside_the_submit_path() -> None:
    assert re.search(r'<button id="disconnect" type="button">Disconnect</button>', PAGE)


def test_the_page_script_no_longer_couples_the_panels() -> None:
    script = page_script()
    assert "Promise.all(" not in script
    assert "Promise.allSettled(" in script


def test_every_panel_has_a_status_element_in_the_served_page() -> None:
    names = re.findall(r'\{name: "([a-z]+)"', page_script())
    assert names == ["sandboxes", "nodes", "audit"]
    ids = page_ids()
    for name in names:
        assert name in ids
        assert f"{name}-status" in ids


@needs_node
def test_connect_sends_requests_and_starts_the_timer_against_a_strict_dom(
    outcome: dict[str, Any],
) -> None:
    run = outcome["connected"]
    assert run["requests"] == 3
    assert run["timers"] == 1
    assert run["keyField"] == ""
    assert run["status"].startswith("updated")

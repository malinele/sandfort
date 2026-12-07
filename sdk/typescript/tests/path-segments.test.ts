import { describe, expect, it } from "vitest";
import { ValidationError, type Sandbox, type SandfortClient } from "../src/index.js";
import { clientFor, ok, sandboxPayload } from "./helpers.js";

// Ids that would retarget a request: blank ones collapse the path, '.' and '..' are dot
// segments that the URL parser removes ('/v1/sandboxes/..' becomes '/v1'), and a slash or
// backslash is percent-decoded by the server before it routes, so 'sbx_1/toolbox/pty/p1' would
// address a pty. Server ids never contain a separator.
const BAD_IDS = ["", "   ", ".", "..", " . ", " .. ", "a/b", "a/start", "../../healthz", "/", "a\\b"];

type Call = (client: SandfortClient, sandbox: Sandbox, bad: string) => unknown;

const GOOD = "x1";
const PTY_DIMENSIONS = [24, 80] as const;

const SANDBOX_ID_CALLS: Record<string, Call> = {
  getSandbox: (c, _s, bad) => c.getSandbox(bad),
  deleteSandbox: (c, _s, bad) => c.deleteSandbox(bad),
  startSandbox: (c, _s, bad) => c.startSandbox(bad),
  stopSandbox: (c, _s, bad) => c.stopSandbox(bad),
  updateSandbox: (c, _s, bad) => c.updateSandbox(bad, { autoStopMinutes: 5 }),
  resetSandbox: (c, _s, bad) => c.resetSandbox(bad),
  resizeSandbox: (c, _s, bad) => c.resizeSandbox(bad, { memoryMib: 512 }),
  mintPreviewToken: (c, _s, bad) => c.mintPreviewToken(bad, { port: 3000 }),
  statPath: (c, _s, bad) => c.statPath(bad, "/tmp"),
  followCommandLogs: (c, _s, bad) => c.followCommandLogs(bad, GOOD, GOOD),
  createPty: (c, _s, bad) => c.createPty(bad),
  connectPty: (c, _s, bad) => c.connectPty(bad),
  listPtys: (c, _s, bad) => c.listPtys(bad),
  getPty: (c, _s, bad) => c.getPty(bad, GOOD),
  resizePty: (c, _s, bad) => c.resizePty(bad, GOOD, ...PTY_DIMENSIONS),
  deletePty: (c, _s, bad) => c.deletePty(bad, GOOD),
  createCodeContext: (c, _s, bad) => c.createCodeContext(bad),
  listCodeContexts: (c, _s, bad) => c.listCodeContexts(bad),
  ensureCodeContext: (c, _s, bad) => c.ensureCodeContext(bad, "ctx"),
  runInCodeContext: (c, _s, bad) => c.runInCodeContext(bad, GOOD, "1"),
  streamCodeContextRun: (c, _s, bad) => c.streamCodeContextRun(bad, GOOD, "1"),
  interruptCodeContext: (c, _s, bad) => c.interruptCodeContext(bad, GOOD),
  deleteCodeContext: (c, _s, bad) => c.deleteCodeContext(bad, GOOD),
};

const OTHER_ID_CALLS: Record<string, Call> = {
  "volume get": (c, _s, bad) => c.getVolume(bad),
  "volume delete": (c, _s, bad) => c.deleteVolume(bad),
  "snapshot get": (c, _s, bad) => c.getSnapshot(bad),
  "snapshot delete": (c, _s, bad) => c.deleteSnapshot(bad),
  "snapshot export stream": (c, _s, bad) => c.exportSnapshotStream(bad),
  "snapshot export bytes": (c, _s, bad) => c.exportSnapshotBytes(bad),
  "image build logs": (c, _s, bad) => c.followBuildLogs(bad),
  "pty id get": (c, _s, bad) => c.getPty("sbx_1", bad),
  "pty id resize": (c, _s, bad) => c.resizePty("sbx_1", bad, ...PTY_DIMENSIONS),
  "pty id delete": (c, _s, bad) => c.deletePty("sbx_1", bad),
  "context id run": (c, _s, bad) => c.runInCodeContext("sbx_1", bad, "1"),
  "context id stream": (c, _s, bad) => c.streamCodeContextRun("sbx_1", bad, "1"),
  "context id interrupt": (c, _s, bad) => c.interruptCodeContext("sbx_1", bad),
  "context id delete": (c, _s, bad) => c.deleteCodeContext("sbx_1", bad),
  "webhook endpoint get": (c, _s, bad) => c.webhooks.get(bad),
  "webhook endpoint update": (c, _s, bad) => c.webhooks.update(bad, { enabled: false }),
  "webhook endpoint delete": (c, _s, bad) => c.webhooks.delete(bad),
  "webhook deliveries": (c, _s, bad) => c.webhooks.deliveries(bad),
  "webhook deliveries all": (c, _s, bad) => c.webhooks.deliveriesAll(bad),
  "webhook delivery get (endpoint)": (c, _s, bad) => c.webhooks.getDelivery(bad, GOOD),
  "webhook delivery get (delivery)": (c, _s, bad) => c.webhooks.getDelivery(GOOD, bad),
  "webhook redeliver (endpoint)": (c, _s, bad) => c.webhooks.redeliver(bad, GOOD),
  "webhook redeliver (delivery)": (c, _s, bad) => c.webhooks.redeliver(GOOD, bad),
  "api key revoke": (c, _s, bad) => c.apiKeys.revoke(bad),
  "session get": (_c, s, bad) => s.getSession(bad),
  "session run": (_c, s, bad) => s.runInSession(bad, "ls"),
  "session command start": (_c, s, bad) => s.startCommand(bad, "ls"),
  "command get (session)": (_c, s, bad) => s.getCommand(bad, GOOD),
  "command get (command)": (_c, s, bad) => s.getCommand(GOOD, bad),
  "command logs (session)": (_c, s, bad) => s.getCommandLogs(bad, GOOD),
  "command logs (command)": (_c, s, bad) => s.getCommandLogs(GOOD, bad),
  "command kill (session)": (_c, s, bad) => s.killCommand(bad, GOOD),
  "command kill (command)": (_c, s, bad) => s.killCommand(GOOD, bad),
  "command follow (session)": (_c, s, bad) => s.followCommandLogs(bad, GOOD),
  "command follow (command)": (_c, s, bad) => s.followCommandLogs(GOOD, bad),
};

// These return a generator and check their arguments when called, as their docs say.
const THROWS_WHEN_CALLED = new Set(["streamCodeContextRun", "context id stream"]);

async function drain(result: unknown): Promise<void> {
  const iterable = result as Partial<AsyncIterable<unknown>>;
  if (typeof iterable[Symbol.asyncIterator] === "function") {
    for await (const _ of result as AsyncIterable<unknown>) void _;
    return;
  }
  await result;
}

async function setUp(): Promise<{
  client: SandfortClient;
  sandbox: Sandbox;
  sent: () => number;
}> {
  const { client, requests } = clientFor([ok(sandboxPayload())]);
  const sandbox = await client.getSandbox("sbx_1");
  const before = requests.length;
  return { client, sandbox, sent: () => requests.length - before };
}

function table(calls: Record<string, Call>): [string, string, Call][] {
  return Object.entries(calls).flatMap(([name, call]) =>
    BAD_IDS.map((bad): [string, string, Call] => [name, bad, call]),
  );
}

/** The error a call ends with and whether it was thrown before a promise or generator came back. */
async function outcome(
  call: () => unknown,
): Promise<{ error: unknown; thrownWhenCalled: boolean }> {
  let result: unknown;
  try {
    result = call();
  } catch (error) {
    return { error, thrownWhenCalled: true };
  }
  try {
    await drain(result);
  } catch (error) {
    return { error, thrownWhenCalled: false };
  }
  return { error: undefined, thrownWhenCalled: false };
}

async function expectRefused(name: string, call: () => unknown, sent: () => number): Promise<void> {
  const { error, thrownWhenCalled } = await outcome(call);

  expect(error).toBeInstanceOf(ValidationError);
  expect(thrownWhenCalled).toBe(THROWS_WHEN_CALLED.has(name));
  expect(sent()).toBe(0);
}

describe("path segment ids", () => {
  it.each(table(SANDBOX_ID_CALLS))("%s refuses sandbox id %j before sending", async (name, bad, call) => {
    const { client, sandbox, sent } = await setUp();

    await expectRefused(name, () => call(client, sandbox, bad), sent);
  });

  it.each(table(OTHER_ID_CALLS))("%s refuses id %j before sending", async (name, bad, call) => {
    const { client, sandbox, sent } = await setUp();

    await expectRefused(name, () => call(client, sandbox, bad), sent);
  });

  it("names the argument and why the value is refused", async () => {
    const { client } = await setUp();

    await expect(client.getSandbox("..")).rejects.toThrow("sandboxId must not be '.' or '..'");
    await expect(client.getVolume("   ")).rejects.toThrow("volumeId must not be empty");
  });

  it("names a slash or backslash as the reason", async () => {
    const { client } = await setUp();

    await expect(client.deleteSandbox("sbx_1/toolbox/pty/p1")).rejects.toThrow(
      "sandboxId must not contain '/' or '\\'",
    );
    await expect(client.getVolume("a\\b")).rejects.toThrow("volumeId must not contain '/' or '\\'");
  });

  it("still sends an id with dots inside, percent-encoded", async () => {
    const { client, requests } = clientFor([ok(sandboxPayload())]);

    await client.getSandbox("a..b c");

    expect(requests[0]?.url).toContain("/v1/sandboxes/a..b%20c");
  });
});

describe("issues path", () => {
  it("sends reports and listings to the percent-encoded sandbox id", async () => {
    const report = {
      id: "aud_1",
      sandbox_id: "a..b c",
      category: "other",
      summary: "s",
      detail: "",
      redacted: false,
      sha256: "00",
      created_at: "2026-12-01T09:00:00+00:00",
    };
    const { client, requests } = clientFor([
      ok(sandboxPayload("started", { id: "a..b c" })),
      ok(report),
      ok([report]),
    ]);
    const sandbox = await client.getSandbox("a..b c");

    await sandbox.issues.report({ category: "other", summary: "s" });
    await sandbox.issues.list();

    expect(requests[1]?.url).toBe("http://sf.test/v1/sandboxes/a..b%20c/issues");
    expect(requests[2]?.url).toBe("http://sf.test/v1/sandboxes/a..b%20c/issues");
  });

  // Pins the constructor guard that predates sandbox.issues: no issues facade is built for such a record.
  it.each(["a/b", "..", "a\\b"])("the Sandbox constructor refuses a record with the id %j", async (bad) => {
    const { client, requests } = clientFor([ok(sandboxPayload("started", { id: bad }))]);

    await expect(client.getSandbox("sbx_1")).rejects.toBeInstanceOf(ValidationError);
    expect(requests).toHaveLength(1);
  });
});

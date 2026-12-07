import { describe, expect, it } from "vitest";
import {
  INSECURE_GIT_URL_WARNING,
  SCOPES,
  SandfortClient,
  ValidationError,
  type FetchLike,
  type Scope,
} from "../src/index.js";
import { ok } from "./helpers.js";

const GIT = "http://sf.test/v1/sandboxes/sbx_1/toolbox/git";
const TOKEN = "ghp_secret_token";
const INSECURE_URL = "http://git.example/r.git";
type Coded = Error & { code?: string };

interface Recorded {
  url: string;
  body: Record<string, unknown> | undefined;
}

async function setup() {
  const seen: Recorded[] = [];
  const fetch: FetchLike = async (input, init) => {
    const body = typeof init.body === "string" ? init.body : undefined;
    seen.push({ url: input, body: body === undefined ? undefined : JSON.parse(body) });
    if (input.endsWith("/sbx_1")) return ok({ id: "sbx_1", name: "box", state: "started" });
    return ok({ path: "/w/r", output: "done" });
  };
  const client = new SandfortClient({
    baseUrl: "http://sf.test",
    apiKey: "sf_key",
    fetch,
    allowInsecureHttp: true,
  });
  const sandbox = await client.getSandbox("sbx_1");
  seen.length = 0;
  return { git: sandbox.git, seen };
}

// process.emitWarning fires on process.nextTick, so wait one setImmediate before reading.
async function capture(run: () => Promise<unknown>): Promise<Coded[]> {
  const found: Coded[] = [];
  const listener = (warning: Error): void => {
    if (warning.name === INSECURE_GIT_URL_WARNING) found.push(warning as Coded);
  };
  process.on("warning", listener);
  try {
    await run();
    await new Promise<void>((resolve) => setImmediate(resolve));
  } finally {
    process.off("warning", listener);
  }
  return found;
}

type Git = Awaited<ReturnType<typeof setup>>["git"];
type Action = "clone" | "push" | "pull";
const ACTIONS: Action[] = ["clone", "push", "pull"];

function run(git: Git, action: Action, url: string, extra: Record<string, unknown> = {}) {
  if (action === "clone") return git.clone(url, "/w/r", extra);
  return git[action]("/w/r", { remoteUrl: url, branch: "main", ...extra });
}

const CRED = { username: "bot", token: TOKEN };

describe("insecure git url warning (B74)", () => {
  it("names the warning and the code", () => {
    expect(INSECURE_GIT_URL_WARNING).toBe("InsecureGitUrlWarning");
  });

  it.each(ACTIONS)("%s warns once, still calls fetch and sends no flag", async (action) => {
    const { git, seen } = await setup();
    const found = await capture(() => run(git, action, INSECURE_URL, { credential: CRED }));

    expect(found).toHaveLength(1);
    expect(found[0]?.code).toBe("SANDFORT_INSECURE_GIT_URL");
    expect(found[0]?.message).toContain("git.example");
    expect(found[0]?.message).toContain("allowInsecureHttp");
    expect(found[0]?.message).not.toContain(TOKEN);
    expect(seen).toHaveLength(1);
    expect(seen[0]?.url).toBe(`${GIT}/${action}`);
    expect(seen[0]?.body).not.toHaveProperty("allow_insecure_http");
  });

  it.each(ACTIONS)("%s with allowInsecureHttp sends the key and stays quiet", async (action) => {
    const { git, seen } = await setup();
    const found = await capture(() =>
      run(git, action, INSECURE_URL, { credential: CRED, allowInsecureHttp: true }),
    );
    expect(found).toEqual([]);
    expect(seen[0]?.body?.["allow_insecure_http"]).toBe(true);
  });

  it.each(ACTIONS)("%s with allowInsecureHttp false sends no key", async (action) => {
    const { git, seen } = await setup();
    const found = await capture(() =>
      run(git, action, INSECURE_URL, { credential: CRED, allowInsecureHttp: false }),
    );
    expect(found).toHaveLength(1);
    expect(seen[0]?.body).not.toHaveProperty("allow_insecure_http");
  });

  it.each([
    "https://git.example/r.git",
    "http://127.0.0.1/r.git",
    "http://localhost:3000/r.git",
    "http://[::1]/r.git",
  ])("is quiet for %s", async (url) => {
    const { git } = await setup();
    for (const action of ACTIONS) {
      expect(await capture(() => run(git, action, url, { credential: CRED }))).toEqual([]);
    }
  });

  it.each(ACTIONS)("%s without a credential is quiet", async (action) => {
    const { git, seen } = await setup();
    expect(await capture(() => run(git, action, INSECURE_URL))).toEqual([]);
    expect(seen[0]?.body).not.toHaveProperty("credential");
  });

  it("never names the userinfo", async () => {
    const { git } = await setup();
    const found = await capture(() =>
      run(git, "clone", "http://user@git.example/r.git", { credential: CRED }),
    );
    expect(found).toHaveLength(1);
    expect(found[0]?.message).not.toContain("user@");
  });
});

describe("allowedHost (B87)", () => {
  it.each(ACTIONS)("%s sends it lowercased", async (action) => {
    const { git, seen } = await setup();
    await run(git, action, "https://git.example.com/r.git", {
      credential: { ...CRED, allowedHost: "Git.Example.com:443" },
    });
    expect(seen[0]?.body?.["credential"]).toEqual({
      username: "bot",
      token: TOKEN,
      allowed_host: "git.example.com:443",
    });
  });

  it("sends no key when it is not set", async () => {
    const { git, seen } = await setup();
    await run(git, "push", "https://h/r.git", { credential: CRED });
    expect(seen[0]?.body?.["credential"]).toEqual({ username: "bot", token: TOKEN });
  });

  it.each(["git.example.com", "git.example.com:8443", "10.0.0.5:1", "h:65535"])(
    "accepts %s",
    async (value) => {
      const { git, seen } = await setup();
      await run(git, "push", "https://h/r.git", { credential: { ...CRED, allowedHost: value } });
      expect(seen).toHaveLength(1);
    },
  );

  it.each(["user@host", "https://host", "host/x", "host:0", "host:65536", "host:", "", " host"])(
    "refuses %j before any request",
    async (value) => {
      const { git, seen } = await setup();
      await expect(
        run(git, "push", "https://h/r.git", { credential: { ...CRED, allowedHost: value } }),
      ).rejects.toBeInstanceOf(ValidationError);
      expect(seen).toHaveLength(0);
    },
  );
});

describe("allowedHost shape and cost (B87)", () => {
  const MATCH_BUDGET_MS = 200;
  const MAX_HOST_CHARS = 255;

  it.each([
    "a".repeat(40) + ".example.com/org",
    "gitlab.engineering.internal.example.com/acme",
    "a".repeat(5000) + "/",
    "ab-".repeat(300) + "/",
    "a".repeat(64) + "!",
    "h".repeat(256),
    "a.".repeat(128) + "a",
    "a".repeat(64) + ".example.com",
    "a".repeat(64),
  ])("refuses a malformed value quickly (%#)", async (value) => {
    const { git, seen } = await setup();
    const started = performance.now();
    await expect(
      run(git, "push", "https://h/r.git", { credential: { ...CRED, allowedHost: value } }),
    ).rejects.toBeInstanceOf(ValidationError);
    expect(performance.now() - started).toBeLessThan(MATCH_BUDGET_MS);
    expect(seen).toHaveLength(0);
  });

  it.each(["example.com.", "[::1]:8443", "a".repeat(63) + ".example.com", "a.b.c"])(
    "still accepts %s",
    async (value) => {
      const { git, seen } = await setup();
      await run(git, "push", "https://h/r.git", { credential: { ...CRED, allowedHost: value } });
      expect(seen).toHaveLength(1);
    },
  );

  it("accepts a value at the length limit", async () => {
    const value = Array.from({ length: 4 }, () => "a".repeat(63)).join(".");
    expect(value).toHaveLength(MAX_HOST_CHARS);
    const { git, seen } = await setup();
    await run(git, "push", "https://h/r.git", { credential: { ...CRED, allowedHost: value } });
    expect(seen).toHaveLength(1);
  });
});

describe("SCOPES (B82)", () => {
  it("lists the twelve server scopes", () => {
    const scope: Scope = SCOPES[0];
    expect(scope).toBe("org:read");
    expect(SCOPES).toHaveLength(12);
    expect(new Set(SCOPES).size).toBe(12);
  });
});

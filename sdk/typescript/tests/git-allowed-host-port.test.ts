import { describe, expect, it } from "vitest";
import { SandfortClient, ValidationError, type FetchLike } from "../src/index.js";
import { ok } from "./helpers.js";

// B150 (round 117): the port of `allowedHost` is at most five digits. `Number("065535")` reads
// as 65535, so a pattern that let a sixth digit through (`[0-9]{1,6}`, `[0-9]+`) would pass
// the range check and send a port the server pattern refuses. No case in git-b74-b87.test.ts
// sent a port with six digits that is in range once the leading zeros are dropped.

const CRED = { username: "bot", token: "ghp_secret_token" };

async function setup() {
  const seen: unknown[] = [];
  const fetch: FetchLike = async (input, init) => {
    seen.push(init.body);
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

const SIX_DIGIT_PORTS_IN_RANGE = ["host:065535", "host:000080", "host:000001", "[::1]:008080"];

describe("allowedHost port width (B150)", () => {
  it.each(SIX_DIGIT_PORTS_IN_RANGE)("refuses %j before any request", async (value) => {
    const { git, seen } = await setup();
    await expect(
      git.push("/w/r", { remoteUrl: "https://h/r.git", credential: { ...CRED, allowedHost: value } }),
    ).rejects.toBeInstanceOf(ValidationError);
    expect(seen).toHaveLength(0);
  });

  it("refuses a six digit port on every git call", async () => {
    const { git, seen } = await setup();
    const credential = { ...CRED, allowedHost: "host:065535" };
    await expect(git.clone("https://h/r.git", "/w/r", { credential })).rejects.toBeInstanceOf(
      ValidationError,
    );
    await expect(git.pull("/w/r", { credential })).rejects.toBeInstanceOf(ValidationError);
    expect(seen).toHaveLength(0);
  });

  it("still accepts the largest five digit port", async () => {
    const { git, seen } = await setup();
    await git.push("/w/r", {
      remoteUrl: "https://h/r.git",
      credential: { ...CRED, allowedHost: "host:65535" },
    });
    expect(seen).toHaveLength(1);
  });
});

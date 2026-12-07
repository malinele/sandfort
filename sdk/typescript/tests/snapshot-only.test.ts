import { describe, expect, it } from "vitest";
import { type CreateSandboxOptions } from "../src/index.js";
import { at, clientFor, ok, sandboxPayload } from "./helpers.js";

async function sentBody(options: CreateSandboxOptions): Promise<Record<string, unknown>> {
  const { client, requests } = clientFor([ok(sandboxPayload())]);
  await client.createSandbox(options);
  return JSON.parse(at(requests, 0).body ?? "null") as Record<string, unknown>;
}

describe("createSandbox snapshotOnly option (B61)", () => {
  it("maps snapshotOnly to snapshot_only", async () => {
    const body = await sentBody({ snapshot: "base", snapshotOnly: true });
    expect(body).toEqual({ snapshot: "base", snapshot_only: true });
  });

  it("omits an explicit false, as the Python SDK does, so an older server accepts it", async () => {
    const body = await sentBody({ snapshot: "base", snapshotOnly: false });
    expect(body).not.toHaveProperty("snapshot_only");
  });

  it("refuses a non-boolean value before a request is made", async () => {
    const { client, requests } = clientFor([ok(sandboxPayload())]);
    const options = { snapshot: "base", snapshotOnly: "true" } as unknown as CreateSandboxOptions;
    await expect(client.createSandbox(options)).rejects.toThrow(/snapshotOnly must be a boolean/);
    expect(requests).toHaveLength(0);
  });

  it("omits the key when the option is unset", async () => {
    const body = await sentBody({ snapshot: "base" });
    expect(body).not.toHaveProperty("snapshot_only");
  });
});

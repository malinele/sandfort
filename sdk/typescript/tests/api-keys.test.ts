import { afterEach, describe, expect, it, vi } from "vitest";
import {
  ApiError,
  Forbidden,
  InvalidResponseError,
  NotFound,
  ValidationError,
} from "../src/index.js";
import { KeyRotationError } from "../src/api-keys.js";
import { at, clientFor, failure, ok } from "./helpers.js";

const KEY = {
  id: "key_1",
  name: "ci",
  prefix: "sf_abc",
  scopes: ["sandboxes:read"],
  sandbox_labels: null,
  max_sandboxes: null,
  created_at: "2026-11-01T09:00:00+00:00",
  last_used_at: null,
  expires_at: null,
  revoked_at: null,
  created_by: "key_0",
  status: "active",
};

describe("apiKeys.create", () => {
  it("posts the body and returns the plaintext key once", async () => {
    const { client, requests } = clientFor([ok({ ...KEY, key: "sf_plaintext" })]);

    const created = await client.apiKeys.create("ci", ["sandboxes:read"], {
      sandboxLabels: { team: "a" },
      maxSandboxes: 3,
      expiresAt: new Date("2027-01-01T00:00:00Z"),
    });

    expect(at(requests, 0).method).toBe("POST");
    expect(at(requests, 0).url).toBe("http://sf.test/v1/api-keys");
    expect(JSON.parse(at(requests, 0).body ?? "")).toEqual({
      name: "ci",
      scopes: ["sandboxes:read"],
      sandbox_labels: { team: "a" },
      max_sandboxes: 3,
      expires_at: "2027-01-01T00:00:00.000Z",
    });
    expect(created.key).toBe("sf_plaintext");
    expect(created.id).toBe("key_1");
    expect(created.createdAt).toEqual(new Date("2026-11-01T09:00:00+00:00"));
    expect(created.status).toBe("active");
  });

  it("keeps the plaintext key out of JSON output", async () => {
    const { client } = clientFor([ok({ ...KEY, key: "sf_plaintext" })]);

    const created = await client.apiKeys.create("ci", ["a"]);

    expect(JSON.stringify(created)).not.toContain("sf_plaintext");
  });

  it("sends only name and scopes by default", async () => {
    const { client, requests } = clientFor([ok({ ...KEY, key: "k" })]);

    await client.apiKeys.create("ci", ["a"]);

    expect(JSON.parse(at(requests, 0).body ?? "")).toEqual({ name: "ci", scopes: ["a"] });
  });

  it("refuses bad arguments before sending", async () => {
    const { client, requests } = clientFor([]);
    const bad = [
      client.apiKeys.create(" ", ["a"]),
      client.apiKeys.create("ci", []),
      client.apiKeys.create("ci", ["a"], { maxSandboxes: 2 }),
      client.apiKeys.create("ci", ["a"], { sandboxLabels: { a: "b" }, maxSandboxes: 0 }),
      client.apiKeys.create("ci", ["a"], { expiresAt: new Date("nope") }),
      client.apiKeys.create("ci", [" "]),
    ];

    for (const call of bad) await expect(call).rejects.toBeInstanceOf(ValidationError);
    expect(requests).toHaveLength(0);
  });

  it("never resends a create after a 503 CAPACITY", async () => {
    const { client, requests } = clientFor([failure(503, "CAPACITY"), ok({ ...KEY, key: "k" })]);

    await expect(client.apiKeys.create("ci", ["a"])).rejects.toBeInstanceOf(ApiError);

    expect(requests).toHaveLength(1);
  });

  it("raises Forbidden for a key without the admin scope", async () => {
    const { client } = clientFor([failure(403, "FORBIDDEN")]);

    await expect(client.apiKeys.create("ci", ["a"])).rejects.toBeInstanceOf(Forbidden);
  });

  it("raises InvalidResponseError when the answer has no key", async () => {
    const { client } = clientFor([ok(KEY)]);

    await expect(client.apiKeys.create("ci", ["a"])).rejects.toBeInstanceOf(InvalidResponseError);
  });
});

describe("apiKeys.list", () => {
  it("lists keys without any secret and parses the optional fields", async () => {
    const full = {
      ...KEY,
      sandbox_labels: { team: "a" },
      max_sandboxes: 2,
      last_used_at: "2026-11-02T09:00:00+00:00",
      status: "expired",
    };
    const { client, requests } = clientFor([ok([KEY, full])]);

    const keys = await client.apiKeys.list();

    expect(at(requests, 0).method).toBe("GET");
    expect(new URL(at(requests, 0).url).search).toBe("");
    expect(keys).toHaveLength(2);
    expect(keys[1]?.sandboxLabels).toEqual({ team: "a" });
    expect(keys[1]?.maxSandboxes).toBe(2);
    expect(keys[1]?.lastUsedAt).toEqual(new Date("2026-11-02T09:00:00+00:00"));
    expect(keys[1]?.status).toBe("expired");
    expect(keys[0]?.sandboxLabels).toBeNull();
  });

  it("filters by status and defaults a missing status to active", async () => {
    const { status: _status, ...old } = KEY;
    const { client, requests } = clientFor([ok([old])]);

    const keys = await client.apiKeys.list({ status: "revoked" });

    expect(new URL(at(requests, 0).url).searchParams.get("status")).toBe("revoked");
    expect(keys[0]?.status).toBe("active");
  });

  it("sends status=expired (B81)", async () => {
    const { client, requests } = clientFor([ok([{ ...KEY, status: "expired" }])]);

    const keys = await client.apiKeys.list({ status: "expired" });

    expect(new URL(at(requests, 0).url).searchParams.get("status")).toBe("expired");
    expect(keys[0]?.status).toBe("expired");
  });

  it("parses platformAdmin and defaults it to false (B104)", async () => {
    const { client } = clientFor([ok([{ ...KEY, platform_admin: true }, KEY])]);

    const keys = await client.apiKeys.list();

    expect(keys[0]?.platformAdmin).toBe(true);
    expect(keys[1]?.platformAdmin).toBe(false);
  });

  it("reads platformAdmin as false unless the field is the boolean true (B104)", async () => {
    const { client } = clientFor([
      ok([
        { ...KEY, platform_admin: "true" },
        { ...KEY, platform_admin: 1 },
      ]),
    ]);

    const keys = await client.apiKeys.list();

    expect(keys[0]?.platformAdmin).toBe(false);
    expect(keys[1]?.platformAdmin).toBe(false);
  });

  it("refuses an unknown status", async () => {
    const { client } = clientFor([]);

    await expect(client.apiKeys.list({ status: "x" as never })).rejects.toBeInstanceOf(
      ValidationError,
    );
  });
});

describe("apiKeys.revoke", () => {
  const revoked = { ...KEY, status: "revoked", revoked_at: "2026-11-03T09:00:00+00:00" };

  it("deletes the key and reports the dependants", async () => {
    const dependant = { ...KEY, id: "key_2" };
    const { client, requests } = clientFor([
      ok({ ...revoked, cascade: false, dependants: [dependant] }),
    ]);

    const result = await client.apiKeys.revoke("key_1");

    expect(at(requests, 0).method).toBe("DELETE");
    expect(at(requests, 0).url).toBe("http://sf.test/v1/api-keys/key_1");
    expect(result.status).toBe("revoked");
    expect(result.cascade).toBe(false);
    expect(result.dependants.map((d) => d.id)).toEqual(["key_2"]);
  });

  it("passes cascade as a query flag", async () => {
    const { client, requests } = clientFor([ok({ ...revoked, cascade: true, dependants: [] })]);

    const result = await client.apiKeys.revoke("key_1", { cascade: true });

    expect(new URL(at(requests, 0).url).searchParams.get("cascade")).toBe("true");
    expect(result.cascade).toBe(true);
  });

  it("treats missing dependants as none and rejects a blank id", async () => {
    const { client } = clientFor([ok(revoked)]);

    expect((await client.apiKeys.revoke("key_1")).dependants).toEqual([]);
    await expect(client.apiKeys.revoke("")).rejects.toBeInstanceOf(ValidationError);
  });
});

describe("apiKeys.rotate (B85)", () => {
  afterEach(() => vi.restoreAllMocks());

  const OLD = {
    ...KEY,
    id: "key_old",
    scopes: ["sandboxes:read", "toolbox:use"],
    sandbox_labels: { team: "a" },
    max_sandboxes: 4,
    shared_volume_labels: { dataset: "class" },
  };
  const whoami = (id: string) => ok({ org_id: "org_1", key_id: id, scopes: ["api_keys:admin"] });
  const listing = () => ok([{ ...KEY, id: "key_admin" }, OLD]);
  const minted = () => ok({ ...OLD, id: "key_new", key: "sf_new_secret" });
  const revoked = (dependants: unknown[] = [], cascade = false) =>
    ok({
      ...OLD,
      status: "revoked",
      revoked_at: "2026-11-03T09:00:00+00:00",
      cascade,
      dependants,
    });
  // The insecure http test url also warns once per client, so look at the dependant warnings only.
  const dependantWarnings = (spy: { mock: { calls: unknown[][] } }): string[] =>
    spy.mock.calls.map((call) => String(call[0])).filter((text) => text.includes("dependant"));
  const steps = (requests: { method: string; url: string }[]) =>
    requests.map((r) => `${r.method} ${new URL(r.url).pathname}`);

  it("runs whoami, list, create and revoke in order and copies the old key", async () => {
    const { client, requests } = clientFor([whoami("key_admin"), listing(), minted(), revoked()]);

    const created = await client.apiKeys.rotate("key_old");

    expect(steps(requests)).toEqual([
      "GET /v1/auth/whoami",
      "GET /v1/api-keys",
      "POST /v1/api-keys",
      "DELETE /v1/api-keys/key_old",
    ]);
    expect(JSON.parse(at(requests, 2).body ?? "")).toEqual({
      name: "ci",
      scopes: ["sandboxes:read", "toolbox:use"],
      sandbox_labels: { team: "a" },
      max_sandboxes: 4,
      shared_volume_labels: { dataset: "class" },
    });
    expect(new URL(at(requests, 3).url).searchParams.has("cascade")).toBe(false);
    expect(created.id).toBe("key_new");
    expect(created.key).toBe("sf_new_secret");
  });

  it("takes a new name and an expiry from now", async () => {
    const { client, requests } = clientFor([whoami("key_admin"), listing(), minted(), revoked()]);
    const before = Date.now();

    await client.apiKeys.rotate("key_old", {
      name: "ci-2",
      expiresInMs: 86_400_000,
    });

    const body = JSON.parse(at(requests, 2).body ?? "");
    expect(body.name).toBe("ci-2");
    const expires = Date.parse(body.expires_at);
    expect(expires).toBeGreaterThanOrEqual(before + 86_400_000);
    expect(expires).toBeLessThanOrEqual(Date.now() + 86_400_000);
  });

  it("refuses the key making the call before any write", async () => {
    const { client, requests } = clientFor([whoami("key_old")]);

    await expect(client.apiKeys.rotate("key_old")).rejects.toThrow(ValidationError);
    expect(steps(requests)).toEqual(["GET /v1/auth/whoami"]);
  });

  it("rejects a non-positive expiry before any request", async () => {
    const { client, requests } = clientFor([]);

    await expect(client.apiKeys.rotate("key_old", { expiresInMs: 0 })).rejects.toThrow(
      ValidationError,
    );
    expect(requests).toEqual([]);
  });

  it("raises NotFound for an unknown key and refuses a revoked one before any write", async () => {
    const missing = clientFor([whoami("key_admin"), listing()]);
    await expect(missing.client.apiKeys.rotate("key_missing")).rejects.toBeInstanceOf(NotFound);
    expect(steps(missing.requests)).toEqual(["GET /v1/auth/whoami", "GET /v1/api-keys"]);

    const gone = clientFor([
      whoami("key_admin"),
      ok([{ ...OLD, revoked_at: "2026-11-03T09:00:00+00:00", status: "revoked" }]),
    ]);
    await expect(gone.client.apiKeys.rotate("key_old")).rejects.toThrow(/already revoked/);
    expect(steps(gone.requests)).toEqual(["GET /v1/auth/whoami", "GET /v1/api-keys"]);
  });

  it("names the new key when the revoke fails and keeps the plaintext out of the message", async () => {
    const { client } = clientFor([
      whoami("key_admin"),
      listing(),
      minted(),
      failure(500, "INTERNAL_ERROR"),
    ]);

    const error = await client.apiKeys.rotate("key_old").catch((e: unknown) => e);

    expect(error).toBeInstanceOf(KeyRotationError);
    const failed = error as KeyRotationError;
    expect(failed.message).toContain("key_new");
    expect(failed.message).toContain("key_old");
    expect(failed.message).not.toContain("sf_new_secret");
    expect(failed.newKeyId).toBe("key_new");
    expect(failed.newKey.key).toBe("sf_new_secret");
  });

  it("warns about live dependants on a revoke without cascade, in revoke and in rotate", async () => {
    const warn = vi.spyOn(process, "emitWarning").mockImplementation(() => undefined);
    const child = { ...KEY, id: "key_child" };

    const direct = clientFor([revoked([child])]);
    await direct.client.apiKeys.revoke("key_old");
    expect(dependantWarnings(warn)).toHaveLength(1);
    expect(dependantWarnings(warn)[0]).toContain("key_child");

    const rotated = clientFor([whoami("key_admin"), listing(), minted(), revoked([child])]);
    await rotated.client.apiKeys.rotate("key_old");
    expect(dependantWarnings(warn)).toHaveLength(2);
  });

  it("does not warn with cascade or without dependants", async () => {
    const warn = vi.spyOn(process, "emitWarning").mockImplementation(() => undefined);
    const child = { ...KEY, id: "key_child" };

    await clientFor([revoked([child], true)]).client.apiKeys.revoke("key_old", {
      cascade: true,
    });
    await clientFor([revoked()]).client.apiKeys.revoke("key_old");

    expect(dependantWarnings(warn)).toEqual([]);
  });

  const ADMIN_STEPS = ["GET /v1/auth/whoami", "GET /v1/api-keys"];
  const listOnly = (old: unknown) => [whoami("key_admin"), ok([old])];

  it("refuses a platform-admin key before any write", async () => {
    const { client, requests } = clientFor(listOnly({ ...OLD, platform_admin: true }));

    await expect(client.apiKeys.rotate("key_old")).rejects.toThrow(/platform-admin/);
    expect(steps(requests)).toEqual(ADMIN_STEPS);
  });

  it("refuses an expired key before any write", async () => {
    const byStatus = clientFor(listOnly({ ...OLD, status: "expired", expires_at: "2026-01-01T00:00:00Z" }));
    await expect(byStatus.client.apiKeys.rotate("key_old")).rejects.toThrow(/already expired/);
    expect(steps(byStatus.requests)).toEqual(ADMIN_STEPS);

    const byDate = clientFor(listOnly({ ...OLD, expires_at: "2026-01-01T00:00:00Z" }));
    await expect(byDate.client.apiKeys.rotate("key_old")).rejects.toThrow(/already expired/);
    expect(steps(byDate.requests)).toEqual(ADMIN_STEPS);
  });

  it("gives the replacement the old lifetime by default and none with noExpiry", async () => {
    const expiring = { ...OLD, expires_at: "2999-01-01T00:00:00+00:00" };
    const lifetime = Date.parse("2999-01-01T00:00:00Z") - Date.parse(OLD.created_at);
    const kept = clientFor([whoami("key_admin"), ok([expiring]), minted(), revoked()]);
    const before = Date.now();
    await kept.client.apiKeys.rotate("key_old");
    const expires = Date.parse(JSON.parse(at(kept.requests, 2).body ?? "").expires_at);
    expect(expires).toBeGreaterThanOrEqual(before + lifetime);
    expect(expires).toBeLessThanOrEqual(Date.now() + lifetime);

    const dropped = clientFor([whoami("key_admin"), ok([expiring]), minted(), revoked()]);
    await dropped.client.apiKeys.rotate("key_old", { noExpiry: true });
    expect(JSON.parse(at(dropped.requests, 2).body ?? "")).not.toHaveProperty("expires_at");
  });

  it("rejects noExpiry with expiresInMs and an expiry too large for a date before any request", async () => {
    const { client, requests } = clientFor([]);

    await expect(
      client.apiKeys.rotate("key_old", { expiresInMs: 1000, noExpiry: true }),
    ).rejects.toThrow(/noExpiry/);
    await expect(client.apiKeys.rotate("key_old", { expiresInMs: 1e20 })).rejects.toThrow(
      /too large/,
    );
    expect(requests).toEqual([]);
  });

  it("names the new key when the revoke ends with an error that is not an API error", async () => {
    const { client } = clientFor([whoami("key_admin"), listing(), minted()]);

    const error = await client.apiKeys.rotate("key_old").catch((e: unknown) => e);

    expect(error).toBeInstanceOf(KeyRotationError);
    expect((error as KeyRotationError).newKey.key).toBe("sf_new_secret");
    expect((error as KeyRotationError).message).not.toContain("sf_new_secret");
  });
});

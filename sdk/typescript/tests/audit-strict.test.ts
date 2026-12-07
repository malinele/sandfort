/**
 * Round 109 (B60): the offline audit verifiers stop failing open.
 *
 * The `client.audit` facade defaults the expected org to the caller's own (`GET
 * /v1/auth/whoami`, read once), `anyOrg: true` checks another org's file on purpose, the free
 * functions warn (`SANDFORT_UNBOUND_ORG`) without an org, and a signed, dated head without a
 * content binding fails `not_content_bound` unless `requireContentBound: false`.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { InvalidResponseError, ValidationError, verifyExport, verifyHead } from "../src/index.js";
import { chain, head, newSigner, text } from "./audit-trailer-helpers.js";
import { clientFor, ok } from "./helpers.js";
import { checkHead } from "../src/audit-head.js";

const WHOAMI = { org_id: "org_1", key_id: "key_1", scopes: ["audit:read"] };
const signer = newSigner();
const own = chain(3).lines;
const ownHead = head(own, signer);
const foreignLines = own.map((line) => line.replace('"org_id":"org_1"', '"org_id":"org_2"'));
const foreignHead = head(foreignLines, signer, { org_id: "org_2" });
const foreign = text(foreignLines, foreignHead);
const unbound = head(own, signer, {}, { bind: false });

function paths(requests: { url: string }[]): string[] {
  return requests.map((request) => new URL(request.url).pathname);
}

function unboundWarnings(spy: ReturnType<typeof vi.spyOn>): unknown[][] {
  return spy.mock.calls.filter((call) => {
    const options = call[1];
    return typeof options === "object" && options !== null && "code" in options
      ? (options as { code: string }).code === "SANDFORT_UNBOUND_ORG"
      : false;
  });
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("client.audit defaults the org to the caller's", () => {
  it("fails another org's genuine export and passes its own, reading whoami once", async () => {
    const { client, requests } = clientFor([ok(WHOAMI)]);

    const other = await client.audit.verifyExport(foreign, signer.publicKey);
    const mine = await client.audit.verifyExport(text(own, ownHead), signer.publicKey);
    const otherHead = await client.audit.verifyHead(foreignHead, signer.publicKey);

    expect(other).toMatchObject({ ok: false, reason: "expected_org_mismatch", orgId: "org_2" });
    expect(mine.ok).toBe(true);
    expect(otherHead.reason).toBe("expected_org_mismatch");
    expect(paths(requests)).toEqual(["/v1/auth/whoami"]);
  });

  it("anyOrg: true accepts the foreign file without asking the server", async () => {
    const { client, requests } = clientFor([]);

    const result = await client.audit.verifyExport(foreign, signer.publicKey, { anyOrg: true });
    const headResult = await client.audit.verifyHead(foreignHead, signer.publicKey, { anyOrg: true });

    expect(result).toMatchObject({ ok: true, orgId: "org_2" });
    expect(headResult.ok).toBe(true);
    expect(requests).toHaveLength(0);
  });

  it("an explicit expectedOrgId makes no whoami request", async () => {
    const { client, requests } = clientFor([]);

    const result = await client.audit.verifyExport(foreign, signer.publicKey, { expectedOrgId: "org_2" });

    expect(result.ok).toBe(true);
    expect(requests).toHaveLength(0);
  });

  it("anyOrg together with expectedOrgId is a ValidationError before any request", async () => {
    const { client, requests } = clientFor([]);

    await expect(
      client.audit.verifyExport(foreign, signer.publicKey, { anyOrg: true, expectedOrgId: "org_2" }),
    ).rejects.toBeInstanceOf(ValidationError);
    expect(() => verifyHead(foreignHead, signer.publicKey, { anyOrg: true, expectedOrgId: "org_2" })).toThrow(
      ValidationError,
    );
    expect(requests).toHaveLength(0);
  });

  it("a bad line fails before the whoami request", async () => {
    const { client, requests } = clientFor([]);

    await expect(client.audit.verifyHead("{nope", signer.publicKey)).rejects.toBeInstanceOf(ValidationError);
    expect(requests).toHaveLength(0);
  });

  it("a whoami answer without org_id is refused", async () => {
    const { client } = clientFor([ok({ key_id: "key_1" })]);

    const call = client.audit.verifyExport(foreign, signer.publicKey);
    await expect(call).rejects.toBeInstanceOf(InvalidResponseError);
    await expect(call).rejects.toThrow(/org_id/);
  });

  it("a whoami answer with an empty org_id is refused", async () => {
    const { client } = clientFor([ok({ key_id: "key_1", org_id: "" })]);

    await expect(client.audit.verifyExport(foreign, signer.publicKey)).rejects.toBeInstanceOf(
      InvalidResponseError,
    );
  });

  it("the facade does not warn", async () => {
    const spy = vi.spyOn(process, "emitWarning").mockImplementation(() => undefined);
    const { client } = clientFor([ok(WHOAMI)]);

    await client.audit.verifyExport(text(own, ownHead), signer.publicKey);

    expect(unboundWarnings(spy)).toHaveLength(0);
  });
});

describe("the free functions without an org", () => {
  it("keep the old result and emit SANDFORT_UNBOUND_ORG once per call", async () => {
    const spy = vi.spyOn(process, "emitWarning").mockImplementation(() => undefined);

    const result = await verifyExport(foreign, signer.publicKey);
    const headResult = verifyHead(foreignHead, signer.publicKey);

    expect(result).toMatchObject({ ok: true, orgId: "org_2" });
    expect(headResult.ok).toBe(true);
    const calls = unboundWarnings(spy);
    expect(calls).toHaveLength(2);
    expect(String(calls[0]?.[0])).toMatch(/later minor release/);
    expect(String(calls[0]?.[0])).toMatch(/expectedOrgId/);
  });

  it("do not warn with expectedOrgId or anyOrg", async () => {
    const spy = vi.spyOn(process, "emitWarning").mockImplementation(() => undefined);

    await verifyExport(foreign, signer.publicKey, { expectedOrgId: "org_2" });
    await verifyExport(foreign, signer.publicKey, { anyOrg: true });
    verifyHead(foreignHead, signer.publicKey, { anyOrg: true });

    expect(unboundWarnings(spy)).toHaveLength(0);
  });
});

describe("a head without a content binding", () => {
  it("fails not_content_bound by default, the signature and date holding", () => {
    const result = verifyHead(unbound, signer.publicKey, { expectedOrgId: "org_1" });

    expect(result).toMatchObject({ ok: false, reason: "not_content_bound" });
    expect(result.signedAt).not.toBeNull();
  });

  it("passes with requireContentBound: false", async () => {
    const lenient = verifyHead(unbound, signer.publicKey, { expectedOrgId: "org_1", requireContentBound: false });
    const exported = await verifyExport(text(own, unbound), signer.publicKey, {
      expectedOrgId: "org_1",
      requireContentBound: false,
    });

    expect(lenient.ok).toBe(true);
    expect(exported).toMatchObject({ ok: true, contentBound: false });
  });

  it("fails verifyExport at the head, before the file checks", async () => {
    const result = await verifyExport(text(own.slice(0, 2), unbound), signer.publicKey, { expectedOrgId: "org_1" });

    expect(result).toMatchObject({ ok: false, reason: "not_content_bound", contentBound: false });
  });

  it("an undated unbound head keeps undated, another org keeps expected_org_mismatch", () => {
    const undated = head(own, signer, { signed_at: undefined }, { bind: false });

    expect(verifyHead(undated, signer.publicKey, { expectedOrgId: "org_1" }).reason).toBe("undated");
    expect(verifyHead(unbound, signer.publicKey, { expectedOrgId: "org_2" }).reason).toBe("expected_org_mismatch");
  });

  it("the facade passes requireContentBound", async () => {
    const { client } = clientFor([ok(WHOAMI)]);

    const strict = await client.audit.verifyHead(unbound, signer.publicKey);
    const lenient = await client.audit.verifyExport(text(own, unbound), signer.publicKey, {
      requireContentBound: false,
    });

    expect(strict.reason).toBe("not_content_bound");
    expect(lenient.ok).toBe(true);
  });
});

describe("an org option outside the declared type fails closed", () => {
  // Plain JS callers, or `cfg.orgId ?? null` with a cast, can pass these. A null org must never
  // read as "any org": that would accept another org's genuine export without a check.
  const badOrgs: unknown[] = [null, 0, false, {}, ["org_1"]];
  const badAnyOrg: unknown[] = [1, "true", null, {}];

  it.each(badOrgs)("the facade throws ValidationError for expectedOrgId %j and makes no request", async (bad) => {
    const spy = vi.spyOn(process, "emitWarning").mockImplementation(() => undefined);
    const { client, requests } = clientFor([ok(WHOAMI)]);
    const options = { expectedOrgId: bad as never };

    await expect(client.audit.verifyExport(foreign, signer.publicKey, options)).rejects.toBeInstanceOf(
      ValidationError,
    );
    await expect(client.audit.verifyHead(foreignHead, signer.publicKey, options)).rejects.toBeInstanceOf(
      ValidationError,
    );
    expect(requests).toHaveLength(0);
    expect(unboundWarnings(spy)).toHaveLength(0);
  });

  it.each(badOrgs)("the free functions throw ValidationError for expectedOrgId %j", async (bad) => {
    const spy = vi.spyOn(process, "emitWarning").mockImplementation(() => undefined);
    const options = { expectedOrgId: bad as never };

    await expect(verifyExport(foreign, signer.publicKey, options)).rejects.toBeInstanceOf(ValidationError);
    expect(() => verifyHead(foreignHead, signer.publicKey, options)).toThrow(ValidationError);
    expect(unboundWarnings(spy)).toHaveLength(0);
  });

  it.each(badAnyOrg)("anyOrg %j is a ValidationError on the facade and the free functions", async (bad) => {
    const { client, requests } = clientFor([ok(WHOAMI)]);
    const options = { anyOrg: bad as never };

    await expect(client.audit.verifyExport(foreign, signer.publicKey, options)).rejects.toBeInstanceOf(
      ValidationError,
    );
    await expect(verifyExport(foreign, signer.publicKey, options)).rejects.toBeInstanceOf(ValidationError);
    expect(() => verifyHead(foreignHead, signer.publicKey, options)).toThrow(ValidationError);
    expect(requests).toHaveLength(0);
  });

  it("anyOrg: false still defaults to the caller's org", async () => {
    const { client, requests } = clientFor([ok(WHOAMI)]);

    const result = await client.audit.verifyExport(foreign, signer.publicKey, { anyOrg: false });

    expect(result).toMatchObject({ ok: false, reason: "expected_org_mismatch" });
    expect(paths(requests)).toEqual(["/v1/auth/whoami"]);
  });

  it("the internal head check refuses a null org instead of skipping the org check", () => {
    expect(() => checkHead(foreignHead, signer.publicKey, null as never, true)).toThrow(ValidationError);
  });
});

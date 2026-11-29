import { describe, expect, it } from "vitest";
import { ValidationError, verifyExport } from "../src/index.js";
import { parseHead } from "../src/audit-head.js";
import { clientFor } from "./helpers.js";
import { ORG, chain, head, newSigner, signedExport, text } from "./audit-trailer-helpers.js";

// B59 follow-up (round 109): a round 109 server marks a head over an export without a filter
// `unfiltered: true`, signed like `filtered`. requireUnfiltered accepts only that marker, so a
// head with neither marker (signed before round 109, also for a from or to export) fails closed
// with completeness_unknown instead of passing as complete.
const UNFILTERED = { unfiltered: true };

function completeExport() {
  const made = signedExport(3, UNFILTERED);
  return { ...made, body: text(made.lines, made.head) };
}

function unmarkedExport() {
  const made = signedExport(3);
  return { ...made, body: text(made.lines, made.head) };
}

describe("verifyExport and the unfiltered marker", () => {
  it("reports a head marked unfiltered", async () => {
    const { signer, body } = completeExport();

    const result = await verifyExport(body, signer.publicKey);

    expect(result).toMatchObject({ ok: true, unfiltered: true, filtered: false, filters: null });
  });

  it("accepts a head marked unfiltered with requireUnfiltered", async () => {
    const { signer, body } = completeExport();

    const result = await verifyExport(body, signer.publicKey, { requireUnfiltered: true });

    expect(result).toMatchObject({ ok: true, reason: null, unfiltered: true });
  });

  it("still verifies a head with neither marker without the option", async () => {
    const { signer, body } = unmarkedExport();

    const result = await verifyExport(body, signer.publicKey);

    expect(result).toMatchObject({ ok: true, unfiltered: false, filtered: false });
  });

  it("fails a head with neither marker as completeness_unknown with requireUnfiltered", async () => {
    const { signer, body } = unmarkedExport();

    const result = await verifyExport(body, signer.publicKey, { requireUnfiltered: true });

    expect(result).toMatchObject({ ok: false, reason: "completeness_unknown", unfiltered: false });
  });

  it("fails a legacy head as completeness_unknown with requireUnfiltered", async () => {
    const signer = newSigner();
    const { lines } = chain(3);
    const legacy = head(lines, signer, {}, { bind: false });

    // Round 109: an unbound head fails not_content_bound unless the escape is given.
    const result = await verifyExport(text(lines, legacy), signer.publicKey, {
      requireUnfiltered: true,
      requireContentBound: false,
      expectedOrgId: ORG,
    });

    expect(result).toMatchObject({ ok: false, reason: "completeness_unknown", contentBound: false });
  });

  it("checks completeness after the content", async () => {
    const { signer, lines, head: trailer } = unmarkedExport();

    const cut = await verifyExport(text(lines.slice(0, 2), trailer), signer.publicKey, {
      requireUnfiltered: true,
    });

    expect(cut.reason).toBe("count_mismatch");
  });

  it("breaks the signature when the marker is stripped", async () => {
    const { signer, lines, head: trailer } = completeExport();
    const record = JSON.parse(trailer) as Record<string, unknown>;
    delete record["unfiltered"];

    const result = await verifyExport(text(lines, JSON.stringify(record)), signer.publicKey);

    expect(result).toMatchObject({ ok: false, reason: "signature" });
  });

  it.each([
    [{ unfiltered: false }],
    [{ unfiltered: 1 }],
    [{ unfiltered: "true" }],
    [{ unfiltered: true, filtered: true, filters: { to: "2026-11-11T03:00:00+00:00" } }],
  ])("refuses a malformed unfiltered marker %j", (fields) => {
    const { head: trailer } = signedExport(3, fields);

    expect(() => parseHead(trailer)).toThrow(ValidationError);
    expect(() => parseHead(trailer)).toThrow(/unfiltered marker/);
  });

  it("refuses an unfiltered marker without the content binding", () => {
    const { lines } = chain(3);
    const legacy = head(lines, newSigner(), UNFILTERED, { bind: false });

    expect(() => parseHead(legacy)).toThrow(/unfiltered marker/);
  });

  it("turns a malformed marker in an export file into no_trailer", async () => {
    const { signer, lines, head: trailer } = signedExport(3, { unfiltered: false });

    const result = await verifyExport(text(lines, trailer), signer.publicKey);

    expect(result).toMatchObject({ ok: false, reason: "no_trailer" });
  });

  it("client.audit.verifyExport fails an unmarked head with requireUnfiltered", async () => {
    const { client } = clientFor([]);
    const unmarked = unmarkedExport();
    const complete = completeExport();

    const strict = await client.audit.verifyExport(unmarked.body, unmarked.signer.publicKey, {
      expectedOrgId: ORG,
      requireUnfiltered: true,
    });
    const passed = await client.audit.verifyExport(complete.body, complete.signer.publicKey, {
      expectedOrgId: ORG,
      requireUnfiltered: true,
    });

    expect(strict).toMatchObject({ ok: false, reason: "completeness_unknown" });
    expect(passed).toMatchObject({ ok: true, unfiltered: true });
  });
});

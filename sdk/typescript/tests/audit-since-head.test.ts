import { describe, expect, it } from "vitest";
import {
  ValidationError,
  verifyExport,
  verifyHead,
  type ExportVerification,
  type SinceHead,
} from "../src/index.js";
import {
  SinceWatch,
  sinceHeadFromJson,
  sinceHeadFromVerification,
  sinceHeadToJson,
  type SinceHeadJson,
} from "../src/audit-since-head.js";
import { TRAILER_TYPES } from "../src/audit-continuation.js";
import { ORG, compact, head, newSigner, text, type Signer } from "./audit-trailer-helpers.js";
import { clientFor, ok } from "./helpers.js";

const HOUR_MS = 3_600_000;

/** Rows 1..count; from `rewrite` on every hash (and the links to it) differ. */
function rows(count: number, rewrite: number | null = null): string[] {
  const hashOf = (n: number): string => `hash_${n}${rewrite !== null && n >= rewrite ? "_rewritten" : ""}`;
  const lines: string[] = [];
  for (let n = 1; n <= count; n += 1) {
    lines.push(
      `${compact({
        id: `evt_${n}`,
        occurred_at: "2026-11-11T04:00:00+00:00",
        org_id: ORG,
        action: "sandbox.create",
        prev_hash: n === 1 ? null : hashOf(n - 1),
        hash: hashOf(n),
      })}\n`,
    );
  }
  return lines;
}

function agoIso(ms: number): string {
  return new Date(Date.now() - ms).toISOString().replace(".000Z", "+00:00");
}

function body(signer: Signer, lines: string[], ageMs = 0): string {
  return text(lines, head(lines, signer, { signed_at: agoIso(ageMs) }));
}

async function saved(signer: Signer, count = 3, ageMs = HOUR_MS): Promise<SinceHead> {
  const first = await verifyExport(body(signer, rows(count), ageMs), signer.publicKey);
  expect(first.ok).toBe(true);
  return sinceHeadFromVerification(first);
}

describe("sinceHead", () => {
  it("passes on a longer export that still holds the saved head row", async () => {
    const signer = newSigner();
    const since = await saved(signer);

    const result = await verifyExport(body(signer, rows(5)), signer.publicKey, { sinceHead: since });

    expect(result.ok).toBe(true);
    expect(result.reason).toBeNull();
    expect(result.sinceOk).toBe(true);
  });

  it("passes on the export the head came from", async () => {
    const signer = newSigner();
    const export_ = body(signer, rows(3), HOUR_MS);
    const first = await verifyExport(export_, signer.publicKey);

    const again = await verifyExport(export_, signer.publicKey, {
      sinceHead: sinceHeadFromVerification(first),
    });

    expect(again.ok).toBe(true);
  });

  it("fails not_a_continuation when the head row was rewritten", async () => {
    const signer = newSigner();
    const since = await saved(signer);

    const result = await verifyExport(body(signer, rows(3, 3)), signer.publicKey, { sinceHead: since });

    expect(result.ok).toBe(false);
    expect(result.reason).toBe("not_a_continuation");
    expect(result.sinceOk).toBe(false);
  });

  it("fails not_a_continuation when a row below the head row was rewritten", async () => {
    const signer = newSigner();
    const since = await saved(signer);

    const result = await verifyExport(body(signer, rows(5, 2)), signer.publicKey, { sinceHead: since });

    expect(result.reason).toBe("not_a_continuation");
  });

  it("fails not_a_continuation for an older export without the head row", async () => {
    const signer = newSigner();
    const since = await saved(signer);

    const result = await verifyExport(body(signer, rows(2)), signer.publicKey, { sinceHead: since });

    expect(result.reason).toBe("not_a_continuation");
  });

  it("fails not_a_continuation for a head dated before the saved one", async () => {
    const signer = newSigner();
    const since = await saved(signer, 3, 10 * 60_000);

    const result = await verifyExport(body(signer, rows(5), 2 * HOUR_MS), signer.publicKey, {
      sinceHead: since,
    });

    expect(result.reason).toBe("not_a_continuation");
  });

  it("skips the date check for a saved head without a date", async () => {
    const signer = newSigner();
    const result = await verifyExport(body(signer, rows(5), 5 * HOUR_MS), signer.publicKey, {
      sinceHead: { rowId: "evt_3", entryHash: "hash_3", signedAt: null },
    });

    expect(result.ok).toBe(true);
  });

  it("keeps the content reasons ahead of the continuation", async () => {
    const signer = newSigner();
    const since = await saved(signer);
    const edited = body(signer, rows(5)).replace('"action":"sandbox.create"', '"action":"sandbox.delete"');

    const result = await verifyExport(edited, signer.publicKey, { sinceHead: since });

    expect(result.reason).toBe("content_mismatch");
  });

  it("works together with previous", async () => {
    const signer = newSigner();
    const earlier = body(signer, rows(3), HOUR_MS);
    const since = sinceHeadFromVerification(await verifyExport(earlier, signer.publicKey));

    const result = await verifyExport(body(signer, rows(5)), signer.publicKey, {
      previous: earlier,
      sinceHead: since,
    });

    expect(result.ok).toBe(true);
    expect(result.newRows).toBe(2);
  });

  it("reads an async stream of lines", async () => {
    const signer = newSigner();
    const since = await saved(signer);
    async function* stream(lines: string[]): AsyncGenerator<string> {
      for (const line of lines) yield line;
    }
    const all = body(signer, rows(5)).split("\n").map((line) => `${line}\n`);

    const result = await verifyExport(stream(all), signer.publicKey, { sinceHead: since });

    expect(result.ok).toBe(true);
  });

  it("accepts the saved head as an object, a tuple or the JSON of sinceHeadToJson", async () => {
    const signer = newSigner();
    const since = await saved(signer);
    const json = JSON.parse(JSON.stringify(sinceHeadToJson(since))) as SinceHeadJson;
    expect(Object.keys(json).sort()).toEqual(["entry_hash", "row_id", "signed_at"]);
    expect(sinceHeadFromJson(json)).toEqual(since);
    const export_ = body(signer, rows(5));

    for (const form of [
      since,
      [since.rowId, since.entryHash, since.signedAt] as const,
      { rowId: since.rowId, entryHash: since.entryHash, signedAt: since.signedAt?.toISOString() ?? null },
      json,
    ]) {
      const result = await verifyExport(export_, signer.publicKey, { sinceHead: form });
      expect(result.ok).toBe(true);
    }
  });

  it.each([
    ["empty row id", ["", "h", null]],
    ["empty hash", ["r", "", null]],
    ["too short", ["r", "h"]],
    ["bad date", ["r", "h", "not a date"]],
    ["no offset", ["r", "h", "2026-11-11T03:00:00"]],
    ["numbers", [1, "h", null]],
    ["missing fields", { row_id: "r" }],
    ["a text", "evt_1"],
    ["an invalid Date", ["r", "h", new Date(Number.NaN)]],
  ])("refuses a malformed sinceHead: %s", async (_name, bad) => {
    const signer = newSigner();
    await expect(
      verifyExport(body(signer, rows(3)), signer.publicKey, { sinceHead: bad as never }),
    ).rejects.toThrow(ValidationError);
  });

  it("builds a saved head only from a passing verification", async () => {
    const signer = newSigner();
    const bad: ExportVerification = await verifyExport(body(signer, rows(3)), newSigner().publicKey);
    expect(bad.ok).toBe(false);
    expect(() => sinceHeadFromVerification(bad)).toThrow(ValidationError);
  });
});

describe("a head that binds no content", () => {
  it("is never a continuation, even with requireContentBound: false", async () => {
    // The lines of a legacy head are unsigned: the saved row can be spliced into another history
    // (the next row's prev_hash fixed) and the file still verifies with the escape on.
    const signer = newSigner();
    const since = await saved(signer);
    const lines = rows(5, 2);
    lines[2] = lines[2]!.replace('"hash":"hash_3_rewritten"', '"hash":"hash_3"');
    lines[3] = lines[3]!.replace('"prev_hash":"hash_3_rewritten"', '"prev_hash":"hash_3"');
    const spliced = text(lines, head(lines, signer, { signed_at: agoIso(0) }, { bind: false }));
    const honest = text(rows(5), head(rows(5), signer, { signed_at: agoIso(0) }, { bind: false }));
    const legacy = { requireContentBound: false } as const;

    const plain = await verifyExport(spliced, signer.publicKey, legacy);
    expect(plain.ok).toBe(true); // without sinceHead the legacy export passes
    expect(plain.contentBound).toBe(false);

    for (const file of [spliced, honest]) {
      const result = await verifyExport(file, signer.publicKey, { ...legacy, sinceHead: since });
      expect(result.ok).toBe(false);
      expect(result.reason).toBe("not_a_continuation");
      expect(result.sinceOk).toBe(false);
    }
  });
});

describe("SinceWatch", () => {
  it("is not settled by a trailer line that names the row", () => {
    const watch = new SinceWatch({ rowId: "evt_3", entryHash: "hash_3", signedAt: null });
    expect(TRAILER_TYPES.length).toBeGreaterThan(0);
    for (const type of TRAILER_TYPES) {
      watch.feed(`${compact({ type, id: "evt_3", hash: "hash_3" })}\n`);
      expect(watch.matched).toBe(false);
    }
    watch.feed(`${compact({ id: "evt_3", hash: "other" })}\n`);
    expect(watch.matched).toBe(false);
    watch.feed(`${compact({ id: "evt_3", hash: "hash_3" })}\n`);
    expect(watch.matched).toBe(true);
  });
});

describe("verifyHead wrapper", () => {
  it("takes every option of the plain verifyHead", () => {
    const signer = newSigner();
    const lines = rows(3);
    const old = head(lines, signer, { signed_at: agoIso(2 * HOUR_MS) });
    const legacy = head(lines, signer, {}, { bind: false });

    expect(verifyHead(old, signer.publicKey, { anyOrg: true, maxAgeMs: 60_000 }).reason).toBe("stale_head");
    expect(verifyHead(old, signer.publicKey, { expectedOrgId: "org_2", maxAgeMs: 60_000 }).reason).toBe(
      "expected_org_mismatch",
    );
    expect(verifyHead(legacy, signer.publicKey, { expectedOrgId: ORG, maxAgeMs: 60_000 }).reason).toBe(
      "not_content_bound",
    );
    expect(
      verifyHead(legacy, signer.publicKey, { expectedOrgId: ORG, requireContentBound: false }).ok,
    ).toBe(true);
    expect(() => verifyHead(old, signer.publicKey, { expectedOrgId: "" })).toThrow(ValidationError);
    expect(() => verifyHead(old, signer.publicKey, { expectedOrgId: ORG, anyOrg: true })).toThrow(
      ValidationError,
    );
  });
});

describe("client.audit", () => {
  it("takes sinceHead and maxAgeMs and validates them before any request", async () => {
    const signer = newSigner();
    const since = await saved(signer);
    const status = {
      status: "ok",
      version: "0.1.0",
      started_at: "2026-11-11T08:00:00+00:00",
      audit_public_key: signer.publicKey,
    };
    const { client, requests } = clientFor([ok(status), ok(status), ok(status)]);

    const good = await client.audit.verifyExport(body(signer, rows(5)), "status", {
      expectedOrgId: ORG,
      sinceHead: since,
    });
    const bad = await client.audit.verifyExport(body(signer, rows(3, 3)), "status", {
      expectedOrgId: ORG,
      sinceHead: since,
    });
    const old = head(rows(3), signer, { signed_at: agoIso(2 * HOUR_MS) });
    const stale = await client.audit.verifyHead(old, "status", {
      expectedOrgId: ORG,
      maxAgeMs: 60_000,
    });

    expect(good.ok).toBe(true);
    expect(bad.reason).toBe("not_a_continuation");
    expect(stale.reason).toBe("stale_head");
    expect(requests).toHaveLength(3);
    await expect(
      client.audit.verifyExport(body(signer, rows(3)), "status", { maxAgeMs: 0 }),
    ).rejects.toThrow(ValidationError);
    await expect(
      client.audit.verifyHead(head(rows(3), signer), "status", { maxAgeMs: -1 }),
    ).rejects.toThrow(ValidationError);
    expect(requests).toHaveLength(3);
  });
});

describe("maxAgeMs", () => {
  it("fails an old head as stale_head, before the file checks", async () => {
    const signer = newSigner();
    const old = body(signer, rows(3), 2 * HOUR_MS);

    const stale = await verifyExport(old, signer.publicKey, { maxAgeMs: 60_000 });
    expect(stale.ok).toBe(false);
    expect(stale.reason).toBe("stale_head");
    expect(stale.signedAt).not.toBeNull();

    expect((await verifyExport(old, signer.publicKey, { maxAgeMs: 3 * HOUR_MS })).ok).toBe(true);
    expect((await verifyExport(old, signer.publicKey)).ok).toBe(true);

    const tampered = old.replace("sandbox.create", "sandbox.delete");
    expect((await verifyExport(tampered, signer.publicKey, { maxAgeMs: 60_000 })).reason).toBe(
      "stale_head",
    );
  });

  it("applies to verifyHead and keeps the other head reasons first", () => {
    const signer = newSigner();
    const lines = rows(3);
    const old = head(lines, signer, { signed_at: agoIso(2 * HOUR_MS) });
    const future = head(lines, signer, { signed_at: agoIso(-HOUR_MS) });

    expect(verifyHead(old, signer.publicKey, { maxAgeMs: 60_000 }).reason).toBe("stale_head");
    expect(verifyHead(old, signer.publicKey, { maxAgeMs: 24 * HOUR_MS }).ok).toBe(true);
    expect(verifyHead(old, signer.publicKey).ok).toBe(true);
    expect(verifyHead(future, signer.publicKey, { maxAgeMs: 60_000 }).reason).toBe(
      "future_signed_at",
    );
    expect(verifyHead(old, newSigner().publicKey, { maxAgeMs: 60_000 }).reason).toBe("key_mismatch");
  });

  it.each([0, -1, Number.NaN, Number.POSITIVE_INFINITY, "60", true])(
    "refuses maxAgeMs %s",
    async (bad) => {
      const signer = newSigner();
      const lines = rows(3);
      expect(() => verifyHead(head(lines, signer), signer.publicKey, { maxAgeMs: bad as never })).toThrow(
        ValidationError,
      );
      await expect(
        verifyExport(body(signer, lines), signer.publicKey, { maxAgeMs: bad as never }),
      ).rejects.toThrow(/maxAgeMs/);
    },
  );
});

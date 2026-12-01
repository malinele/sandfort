/**
 * Round 113 (B84), boundaries (TypeScript mirror of `tests/test_sdk_audit_since_head_bounds.py`):
 * the exact age limit with a pinned clock, the upper `maxAgeMs` limit, and the rules of the
 * `sinceHead` watch. Expected values come from the documented rules, not from running the code:
 * a head signed exactly `maxAgeMs` ago is fresh and one millisecond older is `stale_head`;
 * `maxAgeMs` is accepted up to 100 years and refused above; the saved row is found when an event
 * row with that id and that hash is in the file (a later row never undoes it, another id never
 * counts).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { ValidationError, verifyHead } from "../src/index.js";
import { SinceWatch, applyMaxAge, checkMaxAge, type SinceHead } from "../src/audit-since-head.js";
import { ORG, compact, head, newSigner } from "./audit-trailer-helpers.js";

/** The documented limit: 100 years of milliseconds (a limit past it is no limit). */
const MAX_AGE_LIMIT_MS = 100 * 365 * 86_400_000;
const SIGNED_AT = new Date("2026-01-01T12:00:00.000Z");
const ENTRY = "hash_3";

function headLine(signer = newSigner()): { line: string; key: string } {
  const lines = [`${compact({ id: "evt_1", org_id: ORG, prev_hash: null, hash: "hash_1" })}\n`];
  return {
    line: head(lines, signer, { signed_at: "2026-01-01T12:00:00+00:00" }),
    key: signer.publicKey,
  };
}

describe("maxAgeMs, the exact age boundary", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("keeps a head that is exactly maxAgeMs old and fails one millisecond more", () => {
    const { line, key } = headLine();
    const verified = verifyHead(line, key, { expectedOrgId: ORG });
    expect(verified.ok).toBe(true);
    expect(verified.signedAt?.getTime()).toBe(SIGNED_AT.getTime());

    const atLimit = applyMaxAge(verified, 60_000, SIGNED_AT.getTime() + 60_000);
    expect(atLimit.ok).toBe(true);
    expect(atLimit.reason).toBeNull();

    const past = applyMaxAge(verified, 60_000, SIGNED_AT.getTime() + 60_001);
    expect(past.ok).toBe(false);
    expect(past.reason).toBe("stale_head");
  });

  it("applies the same boundary through verifyHead with a pinned system clock", () => {
    const { line, key } = headLine();
    vi.useFakeTimers({ toFake: ["Date"] });

    vi.setSystemTime(new Date(SIGNED_AT.getTime() + 60_000));
    expect(verifyHead(line, key, { expectedOrgId: ORG, maxAgeMs: 60_000 }).ok).toBe(true);

    vi.setSystemTime(new Date(SIGNED_AT.getTime() + 60_001));
    const stale = verifyHead(line, key, { expectedOrgId: ORG, maxAgeMs: 60_000 });
    expect(stale.ok).toBe(false);
    expect(stale.reason).toBe("stale_head");
  });
});

describe("maxAgeMs, the upper limit", () => {
  it("accepts the limit itself", () => {
    expect(() => checkMaxAge(MAX_AGE_LIMIT_MS)).not.toThrow();
  });

  it.each([MAX_AGE_LIMIT_MS + 1, MAX_AGE_LIMIT_MS * 10, Number.MAX_SAFE_INTEGER])(
    "refuses %s",
    (over) => {
      expect(() => checkMaxAge(over)).toThrow(ValidationError);
    },
  );

  it("verifyHead takes the limit and refuses one above", () => {
    const { line, key } = headLine();

    expect(verifyHead(line, key, { expectedOrgId: ORG, maxAgeMs: MAX_AGE_LIMIT_MS }).ok).toBe(true);
    expect(() =>
      verifyHead(line, key, { expectedOrgId: ORG, maxAgeMs: MAX_AGE_LIMIT_MS + 1 }),
    ).toThrow(/maxAgeMs/);
  });
});

function row(id: string, hash: string, extra: Record<string, unknown> = {}): string {
  return `${compact({ id, hash, ...extra })}\n`;
}

describe("SinceWatch, which line settles the saved row", () => {
  const saved: SinceHead = { rowId: "evt_3", entryHash: ENTRY, signedAt: null };

  it("a later row with the same id and another hash does not undo the match", () => {
    const watch = new SinceWatch(saved);
    watch.feed(row("evt_3", ENTRY));
    expect(watch.matched).toBe(true);

    watch.feed(row("evt_3", "other_hash"));

    expect(watch.matched).toBe(true);
  });

  it("the same id with another hash first, then the right hash, matches", () => {
    const watch = new SinceWatch(saved);
    watch.feed(row("evt_3", "other_hash"));
    expect(watch.matched).toBe(false);

    watch.feed(row("evt_3", ENTRY));

    expect(watch.matched).toBe(true);
  });

  it("a row of another id that names the saved id does not match", () => {
    const watch = new SinceWatch(saved);

    watch.feed(row("evt_999", ENTRY, { details: { ref: "evt_3" } }));
    watch.feed(row("evt_999", ENTRY, { prev_hash: "evt_3" }));

    expect(watch.matched).toBe(false);
  });
});

describe("SinceWatch.continues, every input of the decision", () => {
  function matched(signedAt: Date | null): SinceWatch {
    const watch = new SinceWatch({ rowId: "evt_3", entryHash: ENTRY, signedAt });
    watch.feed(row("evt_3", ENTRY));
    expect(watch.matched).toBe(true);
    return watch;
  }

  it("needs the row and a content-bound head", () => {
    const unmatched = new SinceWatch({ rowId: "evt_3", entryHash: ENTRY, signedAt: SIGNED_AT });

    expect(unmatched.continues(SIGNED_AT, true)).toBe(false);
    expect(matched(SIGNED_AT).continues(SIGNED_AT, false)).toBe(false);
  });

  it("compares the dates with equal allowed", () => {
    const watch = matched(SIGNED_AT);

    expect(watch.continues(SIGNED_AT, true)).toBe(true);
    expect(watch.continues(new Date(SIGNED_AT.getTime() + 1), true)).toBe(true);
    expect(watch.continues(new Date(SIGNED_AT.getTime() - 1), true)).toBe(false);
  });

  it("skips the date check without a saved date, and an undated new head is not before it", () => {
    expect(matched(null).continues(new Date(SIGNED_AT.getTime() - 9e9), true)).toBe(true);
    expect(matched(null).continues(null, true)).toBe(true);
    expect(matched(SIGNED_AT).continues(null, true)).toBe(true);
  });
});

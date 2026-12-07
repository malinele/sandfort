import { createHmac } from "node:crypto";
import { describe, expect, it } from "vitest";
import * as sdk from "../src/index.js";
import { WebhookVerificationError, verifyWebhook } from "../src/index.js";
import vectors from "../../../tests/fixtures/webhook_vectors_b79.json";

interface Vector {
  name: string;
  message_id: string;
  timestamp: number;
  body: string;
  headers: Record<string, string>;
}

const SECRET: string = vectors.secret;
const NOW: number = vectors.now;
const VECTORS: Vector[] = vectors.vectors;
const OTHER_SECRET = "whsec_KCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4/QEFCQ0RFRkc=";

function first(): Vector {
  const vector = VECTORS[0];
  if (vector === undefined) throw new Error("fixture has no vectors");
  return vector;
}

function refusal(run: () => void): WebhookVerificationError {
  try {
    run();
  } catch (error) {
    expect(error).toBeInstanceOf(WebhookVerificationError);
    return error as WebhookVerificationError;
  }
  throw new Error("expected a WebhookVerificationError");
}

describe("verifyWebhook", () => {
  it("is exported with its error class", () => {
    expect(typeof sdk.verifyWebhook).toBe("function");
    expect(new sdk.WebhookVerificationError("x")).toBeInstanceOf(sdk.SandfortError);
  });

  it("accepts every shared vector, as text and as bytes", () => {
    for (const v of VECTORS) {
      expect(verifyWebhook(SECRET, v.headers, v.body, { now: NOW })).toBeUndefined();
      const bytes = new TextEncoder().encode(v.body);
      expect(verifyWebhook(SECRET, v.headers, bytes, { now: NOW })).toBeUndefined();
    }
  });

  it("accepts a Headers object and is case-insensitive for a plain record", () => {
    const v = first();
    verifyWebhook(SECRET, new Headers(v.headers), v.body, { now: NOW });
    const shouted = Object.fromEntries(
      Object.entries(v.headers).map(([k, value]) => [k.toUpperCase(), value]),
    );
    verifyWebhook(SECRET, shouted, v.body, { now: NOW });
  });

  it("accepts a header value given as an array", () => {
    const v = first();
    const arrays = Object.fromEntries(Object.entries(v.headers).map(([k, x]) => [k, [x]]));
    verifyWebhook(SECRET, arrays, v.body, { now: NOW });
  });

  it("accepts any one of several signature entries", () => {
    const v = first();
    const good = v.headers["webhook-signature"] ?? "";
    for (const signature of [`v1,AAAA ${good} v2,zzzz`, `${good} v1,AAAA`]) {
      verifyWebhook(SECRET, { ...v.headers, "webhook-signature": signature }, v.body, {
        now: NOW,
      });
    }
  });

  it("accepts a timestamp exactly at the tolerance and refuses one second more", () => {
    const edge = VECTORS[2];
    if (edge === undefined) throw new Error("fixture has no edge vector");
    expect(NOW - edge.timestamp).toBe(300);
    verifyWebhook(SECRET, edge.headers, edge.body, { now: NOW });
    refusal(() => verifyWebhook(SECRET, edge.headers, edge.body, { now: NOW + 1 }));
  });

  it("refuses a timestamp 301 seconds old or ahead", () => {
    const v = first();
    for (const now of [v.timestamp + 301, v.timestamp - 301]) {
      refusal(() => verifyWebhook(SECRET, v.headers, v.body, { now }));
    }
  });

  it("honours toleranceS", () => {
    const v = first();
    verifyWebhook(SECRET, v.headers, v.body, { now: NOW, toleranceS: 5 });
    refusal(() => verifyWebhook(SECRET, v.headers, v.body, { now: NOW, toleranceS: 4 }));
  });

  it("refuses a one byte body change, a wrong secret and a swapped id", () => {
    const v = first();
    const bytes = new TextEncoder().encode(v.body);
    bytes[0] = (bytes[0] ?? 0) ^ 1;
    refusal(() => verifyWebhook(SECRET, v.headers, bytes, { now: NOW }));
    refusal(() => verifyWebhook(OTHER_SECRET, v.headers, v.body, { now: NOW }));
    const swapped = { ...v.headers, "webhook-id": "msg_other" };
    refusal(() => verifyWebhook(SECRET, swapped, v.body, { now: NOW }));
  });

  it("refuses a missing header", () => {
    const v = first();
    for (const missing of ["webhook-id", "webhook-timestamp", "webhook-signature"]) {
      const headers = Object.fromEntries(
        Object.entries(v.headers).filter(([name]) => name !== missing),
      );
      refusal(() => verifyWebhook(SECRET, headers, v.body, { now: NOW }));
    }
  });

  it("refuses a malformed timestamp and an empty signature header", () => {
    const v = first();
    for (const stamp of ["", "abc", "1.5", "-1", "1_7", " 17", "١٢"]) {
      const headers = { ...v.headers, "webhook-timestamp": stamp };
      refusal(() => verifyWebhook(SECRET, headers, v.body, { now: NOW }));
    }
    for (const signature of ["", "   ", "v1,", "v1,éé"]) {
      const headers = { ...v.headers, "webhook-signature": signature };
      refusal(() => verifyWebhook(SECRET, headers, v.body, { now: NOW }));
    }
  });

  it("refuses the signed timestamp written in non-ASCII digits", () => {
    const v = first();
    const arabicIndic = v.headers["webhook-timestamp"]?.replace(/[0-9]/g, (digit) =>
      String.fromCharCode(0x0660 + Number(digit)),
    );
    const headers = { ...v.headers, "webhook-timestamp": arabicIndic ?? "" };
    refusal(() => verifyWebhook(SECRET, headers, v.body, { now: NOW }));
  });

  it("refuses an unusable secret and a negative tolerance", () => {
    const v = first();
    const bad = "whsec_not base64 !!";
    const error = refusal(() => verifyWebhook(bad, v.headers, v.body, { now: NOW }));
    expect(String(error)).not.toContain(bad);
    expect(() => verifyWebhook(SECRET, v.headers, v.body, { now: NOW, toleranceS: -1 })).toThrow(
      sdk.ValidationError,
    );
  });

  it("never puts the secret or the signature in an error", () => {
    const v = first();
    const signature = v.headers["webhook-signature"] ?? "";
    const digest = signature.split(",")[1] ?? "";
    const runs: Array<() => void> = [
      () => verifyWebhook(OTHER_SECRET, v.headers, v.body, { now: NOW }),
      () => verifyWebhook(SECRET, v.headers, "tampered", { now: NOW }),
      () => verifyWebhook(SECRET, v.headers, v.body, { now: v.timestamp + 10_000 }),
      () => verifyWebhook(SECRET, { ...v.headers, "webhook-id": "" }, v.body, { now: NOW }),
    ];
    for (const run of runs) {
      const error = refusal(run);
      const shown = `${error.message}${String(error)}${JSON.stringify(error)}`;
      for (const secret of [SECRET, OTHER_SECRET]) {
        expect(shown).not.toContain(secret);
        expect(shown).not.toContain(secret.slice("whsec_".length));
      }
      expect(shown).not.toContain(signature);
      expect(shown).not.toContain(digest);
    }
  });

  it("refuses an empty secret even when the delivery is signed with the empty key", () => {
    const body = '{"evil":1}';
    const mac = createHmac("sha256", Buffer.alloc(0)).update(`msg_x.${NOW}.${body}`);
    const headers = {
      "webhook-id": "msg_x",
      "webhook-timestamp": String(NOW),
      "webhook-signature": `v1,${mac.digest("base64")}`,
    };
    for (const secret of ["", "whsec_"]) {
      const error = refusal(() => verifyWebhook(secret, headers, body, { now: NOW }));
      expect(error.message).toContain("empty");
    }
  });

  it("treats a non-finite now as a caller error instead of skipping the freshness check", () => {
    const v = first();
    for (const now of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      expect(() => verifyWebhook(SECRET, v.headers, v.body, { now })).toThrow(sdk.ValidationError);
    }
  });
});

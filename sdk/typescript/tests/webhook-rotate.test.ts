import { createHmac } from "node:crypto";
import { inspect } from "node:util";
import { describe, expect, it } from "vitest";
import {
  InvalidResponseError,
  RequestAbortedError,
  type RotatedWebhookSecret,
  type RotateWebhookSecretOptions,
  ValidationError,
  WebhookVerificationError,
  verifyWebhook,
} from "../src/index.js";
import { at, clientFor, ok } from "./helpers.js";

const SECRET = "whsec_QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU=";
const OLD = "whsec_KCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4/QEFCQ0RFRkc=";
const STRANGER = "whsec_c3RyYW5nZXItc2VjcmV0LXZhbHVlLTEyMzQ1Njc4OTA=";
const EXPIRES = "2026-12-03T12:00:00+00:00";

const ENDPOINT = {
  id: "whk_1",
  url: "https://hooks.test/in",
  enabled: true,
  event_types: ["sandbox.*"],
  failure_count: 0,
  created_at: "2026-11-01T09:00:00+00:00",
};

const ROTATED = { ...ENDPOINT, secret: SECRET, previous_secret_expires_at: EXPIRES };

function entry(secret: string, id: string, timestamp: number, body: string): string {
  const key = Buffer.from(secret.slice("whsec_".length), "base64");
  const mac = createHmac("sha256", key).update(`${id}.${timestamp}.${body}`).digest("base64");
  return `v1,${mac}`;
}

describe("webhooks.rotateSecret", () => {
  it("posts an empty body and returns the new secret and the window end", async () => {
    const { client, requests } = clientFor([ok(ROTATED)]);

    const rotated = await client.webhooks.rotateSecret("whk_1");

    expect(at(requests, 0).method).toBe("POST");
    expect(at(requests, 0).url).toBe("http://sf.test/v1/webhooks/whk_1/rotate-secret");
    expect(JSON.parse(at(requests, 0).body ?? "")).toEqual({});
    expect(rotated.endpoint.id).toBe("whk_1");
    expect(rotated.endpoint.secret).toBe(SECRET);
    expect(rotated.previousSecretExpiresAt).toEqual(new Date(EXPIRES));
  });

  it("keeps the secret out of JSON and of the object keys", async () => {
    const { client } = clientFor([ok(ROTATED)]);

    const rotated = await client.webhooks.rotateSecret("whk_1");

    expect(JSON.stringify(rotated)).not.toContain(SECRET);
    expect(inspect(rotated, { depth: 5 })).not.toContain(SECRET);
    expect(Object.keys(rotated)).not.toContain("secret");
    expect(Object.keys(rotated.endpoint)).not.toContain("secret");
  });

  it("types the new secret as a string on the result and on its endpoint", async () => {
    const { client } = clientFor([ok(ROTATED)]);

    const rotated: RotatedWebhookSecret = await client.webhooks.rotateSecret("whk_1");
    const fromResult: string = rotated.secret;
    const fromEndpoint: string = rotated.endpoint.secret;

    expect(fromResult).toBe(SECRET);
    expect(fromEndpoint).toBe(SECRET);
  });

  it("forwards the per-call options: an aborted signal sends nothing", async () => {
    const { client, requests } = clientFor([ok(ROTATED)]);
    const controller = new AbortController();
    controller.abort();
    const options: RotateWebhookSecretOptions = { signal: controller.signal, expiresInS: 60 };

    const failure = client.webhooks.rotateSecret("whk_1", options);

    await expect(failure).rejects.toBeInstanceOf(RequestAbortedError);
    expect(requests).toHaveLength(0);
  });

  it.each([0, 3600, 604800])("sends expires_in_s %i", async (seconds) => {
    const { client, requests } = clientFor([ok({ ...ROTATED, previous_secret_expires_at: null })]);

    const rotated = await client.webhooks.rotateSecret("whk_1", { expiresInS: seconds });

    expect(JSON.parse(at(requests, 0).body ?? "")).toEqual({ expires_in_s: seconds });
    expect(rotated.previousSecretExpiresAt).toBeNull();
  });

  it.each([-1, 604801, 1.5, Number.NaN])("refuses expiresInS %s before any request", async (bad) => {
    const { client, requests } = clientFor([ok(ROTATED)]);

    await expect(client.webhooks.rotateSecret("whk_1", { expiresInS: bad })).rejects.toBeInstanceOf(
      ValidationError,
    );
    expect(requests).toHaveLength(0);
  });

  it("treats an answer without a secret as invalid", async () => {
    const { client } = clientFor([ok({ ...ENDPOINT, previous_secret_expires_at: EXPIRES })]);

    const failure = client.webhooks.rotateSecret("whk_1");

    await expect(failure).rejects.toBeInstanceOf(InvalidResponseError);
    await expect(failure).rejects.toThrow(/rotate/);
  });

  it("encodes the endpoint id as one path segment", async () => {
    const { client, requests } = clientFor([ok(ROTATED)]);

    await client.webhooks.rotateSecret("a b");

    expect(at(requests, 0).url).toBe("http://sf.test/v1/webhooks/a%20b/rotate-secret");
  });
});

describe("verifyWebhook during a rotation window", () => {
  const id = "evt_1";
  const timestamp = 1764676800;
  const body = '{"id":"evt_1","type":"sandbox.started"}';
  const headers = {
    "webhook-id": id,
    "webhook-timestamp": String(timestamp),
    "webhook-signature": `${entry(SECRET, id, timestamp, body)} ${entry(OLD, id, timestamp, body)}`,
  };

  it("accepts the delivery with the new and with the old secret", () => {
    expect(() => verifyWebhook(SECRET, headers, body, { now: timestamp })).not.toThrow();
    expect(() => verifyWebhook(OLD, headers, body, { now: timestamp })).not.toThrow();
  });

  it("refuses another secret and a changed body", () => {
    expect(() => verifyWebhook(STRANGER, headers, body, { now: timestamp })).toThrow(
      WebhookVerificationError,
    );
    expect(() => verifyWebhook(OLD, headers, `${body} `, { now: timestamp })).toThrow(
      WebhookVerificationError,
    );
  });
});

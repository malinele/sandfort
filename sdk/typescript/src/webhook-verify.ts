/**
 * Verify a webhook delivery the way the server signs it (Standard Webhooks, `v1`), mirroring
 * `sandfort_sdk.webhook_verify`. Call `verifyWebhook` with the endpoint secret, the request
 * headers and the raw request body before you parse or trust anything in the body.
 *
 * The three headers are `webhook-id`, `webhook-timestamp` (unix seconds) and `webhook-signature`
 * (one or more space separated `v1,<base64 hmac-sha256>` entries). The signed content is
 * `<id>.<timestamp>.<body>` and the key is the base64 part of the `whsec_` secret. Any one entry
 * may match. A timestamp further than `toleranceS` seconds from now is refused. Error messages
 * never contain the secret or a signature.
 */

import { createHmac, timingSafeEqual } from "node:crypto";

import { SandfortError, ValidationError } from "./errors.js";

const SECRET_PREFIX = "whsec_";
const ID_HEADER = "webhook-id";
const TIMESTAMP_HEADER = "webhook-timestamp";
const SIGNATURE_HEADER = "webhook-signature";
const SIGNATURE_VERSION = "v1";
const DEFAULT_WEBHOOK_TOLERANCE_S = 300;
const BASE64 = /^[A-Za-z0-9+/]*={0,2}$/;
const UNIX_SECONDS = /^[0-9]+$/;

/** A webhook delivery did not verify: do not trust or process it. */
export class WebhookVerificationError extends SandfortError {}

export type WebhookHeaders =
  | Headers
  | Readonly<Record<string, string | readonly string[] | undefined>>;

export interface VerifyWebhookOptions {
  /** Allowed clock distance in seconds (default 300). */
  toleranceS?: number;
  /** Unix seconds; defaults to the current time. */
  now?: number;
}

function headerValue(headers: WebhookHeaders, name: string): string {
  let value: string | readonly string[] | null | undefined;
  if (headers instanceof Headers) {
    value = headers.get(name);
  } else {
    const key = Object.keys(headers).find((candidate) => candidate.toLowerCase() === name);
    value = key === undefined ? undefined : headers[key];
  }
  const text = typeof value === "string" ? value : Array.isArray(value) ? value.join(" ") : "";
  if (text.trim() === "") throw new WebhookVerificationError(`missing ${name} header`);
  return text;
}

function secretKey(secret: string): Buffer {
  const body = secret.startsWith(SECRET_PREFIX) ? secret.slice(SECRET_PREFIX.length) : secret;
  if (body.length % 4 !== 0 || !BASE64.test(body)) {
    throw new WebhookVerificationError("the webhook secret is not valid base64");
  }
  const key = Buffer.from(body, "base64");
  if (key.length === 0) throw new WebhookVerificationError("the webhook secret is empty");
  return key;
}

function timestampOf(raw: string): number {
  const seconds = Number(raw);
  if (!UNIX_SECONDS.test(raw) || !Number.isSafeInteger(seconds)) {
    throw new WebhookVerificationError("the webhook-timestamp header is not unix seconds");
  }
  return seconds;
}

/**
 * Returns nothing when the delivery is authentic and fresh, else throws
 * `WebhookVerificationError`. `headers` is a `Headers` object or a plain record (names match
 * case-insensitively). `body` is the raw request body: bytes as received, or text taken as UTF-8.
 * A negative or non-finite `toleranceS` or a non-finite `now` is a caller error and throws
 * `ValidationError`. An empty secret throws `WebhookVerificationError`.
 */
export function verifyWebhook(
  secret: string,
  headers: WebhookHeaders,
  body: string | Uint8Array,
  options: VerifyWebhookOptions = {},
): void {
  const toleranceS = options.toleranceS ?? DEFAULT_WEBHOOK_TOLERANCE_S;
  if (!Number.isFinite(toleranceS) || toleranceS < 0) {
    throw new ValidationError("toleranceS must be zero or more seconds");
  }
  const messageId = headerValue(headers, ID_HEADER);
  const timestamp = timestampOf(headerValue(headers, TIMESTAMP_HEADER));
  const supplied = headerValue(headers, SIGNATURE_HEADER).split(/\s+/).filter((e) => e !== "");
  const now = options.now ?? Date.now() / 1000;
  if (!Number.isFinite(now)) throw new ValidationError("now must be finite unix seconds");
  if (Math.abs(now - timestamp) > toleranceS) {
    throw new WebhookVerificationError("the webhook timestamp is outside the tolerance");
  }
  const mac = createHmac("sha256", secretKey(secret));
  mac.update(`${messageId}.${timestamp}.`);
  mac.update(typeof body === "string" ? Buffer.from(body, "utf8") : body);
  const expected = Buffer.from(`${SIGNATURE_VERSION},${mac.digest("base64")}`, "utf8");
  let matched = false;
  for (const entry of supplied) {
    const candidate = Buffer.from(entry, "utf8");
    // Every entry is compared; the length check is on public data (the signature format).
    if (candidate.length === expected.length && timingSafeEqual(candidate, expected)) {
      matched = true;
    }
  }
  if (!matched) throw new WebhookVerificationError("no webhook signature matches");
}

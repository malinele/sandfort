/** Client-side argument checks; every failure is a `ValidationError` and nothing is sent. */

import { ValidationError } from "./errors.js";

export const MIN_EXEC_TIMEOUT_S = 1;
export const MAX_EXEC_TIMEOUT_S = 3600;

export function fail(message: string): never {
  throw new ValidationError(message);
}

function describeType(value: unknown): string {
  return value === null ? "null" : typeof value;
}

/**
 * The characters Python's `str.strip()` removes. JS `trim()` differs (it strips U+FEFF and keeps
 * U+001C-U+001F and U+0085), so the key is trimmed with this set to match the Python SDK.
 */
const SURROUNDING_SPACE =
  /^[\t-\r\x1c-\x20\x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+|[\t-\r\x1c-\x20\x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+$/g;

/**
 * The api key for an `Authorization` header: surrounding whitespace is trimmed (the set Python's
 * `str.strip()` removes), then anything but printable ASCII is refused. The text is fixed and
 * never echoes the key.
 */
export function checkedApiKey(raw: string): string {
  if (typeof raw !== "string") fail(`apiKey must be a string, got ${describeType(raw)}`);
  const key = raw.replace(SURROUNDING_SPACE, "");
  if (key === "") fail("apiKey must not be empty");
  if (/[^\x21-\x7e]/.test(key)) {
    fail("apiKey is malformed: it contains whitespace, control or non-ASCII characters");
  }
  return key;
}

export function requireNonBlank(value: string, label: string): void {
  if (typeof value !== "string") fail(`${label} must be a string, got ${describeType(value)}`);
  if (value.trim() === "") fail(`${label} must not be empty`);
}

const DOT_SEGMENTS: ReadonlySet<string> = new Set([".", ".."]);

/**
 * An id that goes into a url path, returned percent-encoded as one segment. Refused: blank
 * values, `.` and `..` (the URL parser would drop them as dot segments, so '/v1/sandboxes/..'
 * becomes '/v1'), and any id with a `/` or a backslash. The server percent-decodes the path before it
 * routes, so an encoded slash would still address another route of the API ('sbx_1/toolbox/pty/p1'
 * as a sandbox id reaches a pty). Server ids never contain these characters.
 */
export function requirePathSegment(value: string, label: string): string {
  requireNonBlank(value, label);
  if (DOT_SEGMENTS.has(value.trim())) fail(`${label} must not be '.' or '..'`);
  if (value.includes("/") || value.includes("\\")) {
    fail(`${label} must not contain '/' or '\\'`);
  }
  return encodeURIComponent(value);
}

/** An integer in `[min, max]`; `label` names the option in the message. */
export function requireInteger(value: number, label: string, min: number, max: number): void {
  if (!Number.isInteger(value)) fail(`${label} must be a whole number, got ${String(value)}`);
  if (value < min || value > max) fail(`${label} must be between ${min} and ${max}`);
}

/** A server-side exec limit: whole seconds, as the API schema requires. */
export function requireTimeoutS(value: number, label = "timeoutS"): void {
  requireInteger(value, label, MIN_EXEC_TIMEOUT_S, MAX_EXEC_TIMEOUT_S);
}

/** A positive, finite number (seconds, usually); `label` names the option in the message. */
export function requirePositiveFinite(value: number, label: string): void {
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
    fail(`${label} must be a positive finite number, got ${String(value)}`);
  }
}

/** Characters Docker's bind syntax (`src:dst:mode,opt`) reads as separators, as the server does. */
const BIND_SYNTAX_CHARACTERS: Readonly<Record<string, string>> = {
  ":": "colon",
  ",": "comma",
  "\\": "backslash",
};

/**
 * The server's mount path character and absolute-path rules; the directory lists stay with the
 * server. The offending character is named and shown escaped, never raw.
 */
export function requireMountPath(path: string, label: string): void {
  for (const char of path) {
    const name = BIND_SYNTAX_CHARACTERS[char];
    if (name !== undefined) {
      fail(`${label} must not contain a ${name} (${JSON.stringify(char)}; docker bind syntax)`);
    }
  }
  if (!path.startsWith("/")) fail(`${label} must be an absolute path (start with '/')`);
}

/** An optional text filter: when given it must be a non-blank string. */
export function requireOptionalNonBlank(value: string | undefined, label: string): void {
  if (value !== undefined) requireNonBlank(value, label);
}

/** A point in time as ISO 8601 UTC (what the API's `from`/`to`/`expires_at` take). */
export function momentIso(value: Date, label: string): string {
  if (!(value instanceof Date) || Number.isNaN(value.getTime())) {
    fail(`${label} must be a valid Date`);
  }
  return value.toISOString();
}

/** The `limit` of a list call: a whole number from 1 to 100 when given. */
export function requireListLimit(value: number | undefined): void {
  if (value !== undefined) requireInteger(value, "limit", 1, 100);
}

/** Every entry of `values` must be a non-blank string; a lone string is refused. */
export function requireStringList(values: readonly string[], label: string): void {
  if (!Array.isArray(values)) fail(`${label} must be an array of strings`);
  for (const value of values) requireNonBlank(value, `${label} entry`);
}

/**
 * Issue reports of one sandbox (`sandbox.issues`): code in a sandbox reports a problem it found
 * in its own isolation, and the operator reads the reports back. Mirrors the server routes
 * `POST` and `GET /v1/sandboxes/{id}/issues`.
 *
 * The text is untrusted: it comes from code running in the sandbox, and the server redacts it
 * on a best-effort basis. A report records a problem for the operator and does not fix it.
 * Bad input is refused here with a `ValidationError` before anything is sent, by the rules the
 * server applies (NFC text, 200 and 2000 characters, no control, bidi or invisible characters).
 * No message of this module quotes the text or the rejected category.
 */

import { fail } from "./validation.js";
import { asArray, asRecord, requiredBoolean, requiredString, requiredTimestamp } from "./models.js";
import { callArgs, type CallOptions } from "./resilience.js";
import type { Transport } from "./transport.js";

export const ISSUE_CATEGORIES = [
  "isolation_escape",
  "network_policy",
  "credential_exposure",
  "resource_limit",
  "audit_gap",
  "other",
] as const;
export type IssueCategory = (typeof ISSUE_CATEGORIES)[number];

export const MAX_SUMMARY_CHARS = 200;
export const MAX_DETAIL_CHARS = 2000;
const LIMITS = { summary: MAX_SUMMARY_CHARS, detail: MAX_DETAIL_CHARS } as const;
type TextField = keyof typeof LIMITS;

export interface ReportIssueOptions extends CallOptions {
  category: IssueCategory;
  /** One line, 1 to 200 characters after NFC. */
  summary: string;
  /** Steps and evidence, up to 2000 characters after NFC (default empty). */
  detail?: string;
}

/** One report as the server stored it (the text is the redacted one). */
export interface IssueReport {
  /** The id of the audit row that holds the report. */
  id: string;
  sandboxId: string;
  category: IssueCategory | (string & {});
  summary: string;
  detail: string;
  /** True when the server replaced at least one secret in the summary or detail. */
  redacted: boolean;
  /** Hex sha256 over the category, the redacted summary and the redacted detail. */
  sha256: string;
  createdAt: Date;
  /**
   * `report` only: true when the server answered 200 because an identical report was filed for
   * the sandbox in the last 24 hours (that report is returned, nothing new is written). Always
   * false in a list.
   */
  duplicate: boolean;
}

// Characters the server refuses in free text: C0 and C1 controls other than newline and tab,
// lone surrogates, bidi controls, line and paragraph separators, and the invisible characters
// that hide a whole string (zero width space, word joiner and invisible operators, byte order
// mark, the tag block). Zero width joiners and variation selectors stay accepted.
const CONTROL_OR_SURROGATE = /^[\p{Cc}\p{Cs}]$/u;
const SPECIAL_REFUSED: ReadonlySet<number> = new Set([
  0x061c, 0x200e, 0x200f, 0x2028, 0x2029, 0x200b, 0xfeff,
]);
const REFUSED_RANGES: ReadonlyArray<readonly [number, number]> = [
  [0x202a, 0x202e],
  [0x2066, 0x2069],
  [0x2060, 0x2064],
  [0xe0000, 0xe007f],
];

function refused(char: string): boolean {
  if (char === "\n" || char === "\t") return false;
  if (CONTROL_OR_SURROGATE.test(char)) return true;
  const code = char.codePointAt(0) ?? 0;
  if (SPECIAL_REFUSED.has(code)) return true;
  return REFUSED_RANGES.some(([low, high]) => code >= low && code <= high);
}

function hex(code: number): string {
  return code.toString(16).toUpperCase().padStart(4, "0");
}

/** The text in NFC, checked like the server does; the message names the field, never the text. */
function cleanText(value: unknown, field: TextField): string {
  if (typeof value !== "string") fail(`${field} must be a string, got ${typeof value}`);
  const composed = value.normalize("NFC");
  let length = 0;
  for (const char of composed) {
    if (refused(char)) {
      fail(`${field} contains a refused character (U+${hex(char.codePointAt(0) ?? 0)})`);
    }
    length += 1;
  }
  if (length > LIMITS[field]) fail(`${field} must be at most ${LIMITS[field]} characters`);
  return composed;
}

/**
 * The request body of a report; throws `ValidationError` for bad input. A summary that is empty
 * or only white space is refused here (the Python SDK does the same), although the server only
 * checks that the summary is not an empty string.
 */
export function reportBody(options: ReportIssueOptions): Record<string, string> {
  const category: unknown = options.category;
  if (typeof category !== "string" || !(ISSUE_CATEGORIES as readonly string[]).includes(category)) {
    fail(`category must be one of ${ISSUE_CATEGORIES.join(", ")}`);
  }
  const summary = cleanText(options.summary, "summary");
  if (summary.trim() === "") fail("summary must not be empty");
  const detail = cleanText(options.detail ?? "", "detail");
  return { category, summary, detail };
}

export function issueFromPayload(data: unknown, duplicate: boolean): IssueReport {
  const what = "issue report";
  const raw = asRecord(data, what);
  return {
    id: requiredString(raw, "id", what),
    sandboxId: requiredString(raw, "sandbox_id", what),
    category: requiredString(raw, "category", what),
    summary: requiredString(raw, "summary", what),
    detail: requiredString(raw, "detail", what),
    redacted: requiredBoolean(raw, "redacted", what),
    sha256: requiredString(raw, "sha256", what),
    createdAt: requiredTimestamp(raw["created_at"], what),
    duplicate,
  };
}

const SUCCESS_DUPLICATE = 200;

/** `sandbox.issues`: report a problem and list the reports of the sandbox. */
export class Issues {
  readonly #transport: Transport;
  readonly #path: string;

  constructor(transport: Transport, sandboxPath: string) {
    this.#transport = transport;
    this.#path = `${sandboxPath}/issues`;
  }

  /**
   * File one report. Resolves with the stored report: `duplicate` is true when an identical
   * report was filed in the last 24 hours (the server answers 200 with that report and counts
   * nothing). A sandbox may file 10 reports and a key 30 in a rolling hour: the next one raises
   * `RateLimited` with `retryAfterS`. A destroyed sandbox raises `NotFound`. The request is
   * sent once, whatever `retries` says.
   */
  async report(options: ReportIssueOptions): Promise<IssueReport> {
    const json = reportBody(options);
    const reply = await this.#transport.requestEnvelope("POST", this.#path, {
      json,
      ...callArgs(options),
    });
    return issueFromPayload(reply.data, reply.status === SUCCESS_DUPLICATE);
  }

  /** The newest 200 reports of the sandbox, newest first. Untrusted text: do not execute it. */
  async list(call: CallOptions = {}): Promise<readonly IssueReport[]> {
    const data = await this.#transport.request("GET", this.#path, { ...callArgs(call) });
    return asArray(data, "issue reports").map((item) => issueFromPayload(item, false));
  }
}

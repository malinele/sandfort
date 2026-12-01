/**
 * `sinceHead` and `maxAgeMs`: continuity with a saved head, and a freshness limit, mirroring
 * `sandfort_sdk.audit_since_head`.
 *
 * An auditor who verified an export keeps its head (`SinceHead`: the head row's id, its entry
 * hash and `signedAt`). Later it passes that head as `sinceHead` to `verifyExport`: a later export
 * of the same org continues it when an event row with that id and that hash is still in the file
 * and the new head is not dated before the saved one. Anything else is reason
 * `"not_a_continuation"`. It is a lighter form of `previous`: it needs the three saved values,
 * not the whole earlier file, and it pins only the literal `id` and `hash` of that one row. It
 * does not bind the bytes of the earlier rows the way `previous` does, so `previous` stays the
 * stronger evidence. It also needs a head that binds the export's content: for a legacy head
 * (`requireContentBound: false`) the event lines are unsigned, so the saved row could have been
 * spliced in, and it fails with `"not_a_continuation"`. It does not prove the keyed row hashes,
 * like the rest of the client-side check.
 *
 * `maxAgeMs` fails a head signed longer than that many milliseconds ago as `"stale_head"`, so a
 * genuine but old export cannot pass as a fresh one. The age is read from the signed `signed_at`
 * against this machine's clock.
 */

import { MAX_EXPORT_LINE_CHARS } from "./audit-export.js";
import { TRAILER_TYPES, linesOf, withoutSuffix, type LineSource } from "./audit-continuation.js";
import {
  verifyHead as verifyHeadSignature,
  type HeadReason as SignatureReason,
  type HeadRecord,
  type HeadVerification as SignatureVerification,
  type VerifyHeadOptions as SignatureOptions,
} from "./audit-head.js";
import { ValidationError } from "./errors.js";

/** Why a head did not verify: the signature reasons, and `"stale_head"` with `maxAgeMs`. */
export type HeadReason = SignatureReason | "stale_head";

/** The outcome of `verifyHead`; see `HeadReason`. */
export interface HeadVerification extends Omit<SignatureVerification, "reason"> {
  reason: HeadReason | null;
}

export interface VerifyHeadOptions extends SignatureOptions {
  /**
   * Fail a head signed longer than this many milliseconds ago as `"stale_head"` (checked after
   * the other head reasons). A positive finite number, else `ValidationError`.
   */
  maxAgeMs?: number;
}

/** What an auditor keeps of a verified head to check a later export against it. */
export interface SinceHead {
  rowId: string;
  entryHash: string;
  /** The head's date, or `null` to skip the date check. */
  signedAt: Date | null;
}

/** A saved head in the forms `verifyExport` accepts for `sinceHead`. */
export type SinceHeadLike =
  | SinceHead
  | readonly [string, string, Date | string | null]
  | { rowId: string; entryHash: string; signedAt?: Date | string | null }
  | { row_id: string; entry_hash: string; signed_at?: Date | string | null };

/** The JSON form of a saved head (the same keys as the Python SDK and the CLI state file). */
export interface SinceHeadJson {
  row_id: string;
  entry_hash: string;
  signed_at: string | null;
}

export const NOT_A_CONTINUATION = "not_a_continuation";
export const STALE_HEAD = "stale_head";
/** A limit past this is no limit; it would overflow a `Date`. */
const MAX_AGE_LIMIT_MS = 100 * 365 * 86_400_000;
const MAX_AGE_ERROR = "maxAgeMs must be a positive finite number of milliseconds";
const SINCE_ERROR =
  "sinceHead must be a SinceHead, a [rowId, entryHash, signedAt] tuple or an object with those " +
  "fields: rowId and entryHash non-empty text, signedAt a Date or an RFC 3339 text with a UTC " +
  "offset, or null";
const NOT_VERIFIED = "a sinceHead can only be taken from a verification that passed (ok is true)";
const OFFSET = /(Z|[+-]\d{2}:?\d{2})$/i;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function signedAtValue(value: unknown): Date | null {
  if (value === null || value === undefined) return null;
  if (value instanceof Date) {
    if (Number.isNaN(value.getTime())) {
      throw new ValidationError(`${SINCE_ERROR} (signedAt is invalid)`);
    }
    return value;
  }
  if (typeof value === "string" && OFFSET.test(value)) {
    const moment = new Date(value);
    if (!Number.isNaN(moment.getTime())) return moment;
  }
  throw new ValidationError(`${SINCE_ERROR} (signedAt needs a date with a UTC offset)`);
}

function makeSinceHead(rowId: unknown, entryHash: unknown, signedAt: unknown): SinceHead {
  if (typeof rowId !== "string" || rowId === "") {
    throw new ValidationError(`${SINCE_ERROR} (rowId is empty or not text)`);
  }
  if (typeof entryHash !== "string" || entryHash === "") {
    throw new ValidationError(`${SINCE_ERROR} (entryHash is empty or not text)`);
  }
  return { rowId, entryHash, signedAt: signedAtValue(signedAt) };
}

/** The head of a verification that passed; `ValidationError` when `result.ok` is false. */
export function sinceHeadFromVerification(result: {
  ok: boolean;
  rowId: string;
  entryHash: string;
  signedAt: Date | null;
}): SinceHead {
  if (!result.ok) throw new ValidationError(NOT_VERIFIED);
  return makeSinceHead(result.rowId, result.entryHash, result.signedAt);
}

/** The saved head as JSON-ready fields (`row_id`, `entry_hash`, `signed_at` ISO 8601 or null). */
export function sinceHeadToJson(since: SinceHead): SinceHeadJson {
  return {
    row_id: since.rowId,
    entry_hash: since.entryHash,
    signed_at: since.signedAt === null ? null : since.signedAt.toISOString(),
  };
}

/** The head saved by `sinceHeadToJson`; `ValidationError` for anything else. */
export function sinceHeadFromJson(data: unknown): SinceHead {
  if (!isRecord(data)) throw new ValidationError(SINCE_ERROR);
  return makeSinceHead(data["row_id"], data["entry_hash"], data["signed_at"]);
}

/** A `SinceHead` from any accepted form; `ValidationError` otherwise. */
export function coerceSinceHead(value: unknown): SinceHead {
  if (Array.isArray(value)) {
    if (value.length !== 3) throw new ValidationError(SINCE_ERROR);
    return makeSinceHead(value[0], value[1], value[2]);
  }
  if (!isRecord(value)) throw new ValidationError(SINCE_ERROR);
  if ("rowId" in value || "entryHash" in value) {
    return makeSinceHead(value["rowId"], value["entryHash"], value["signedAt"]);
  }
  return sinceHeadFromJson(value);
}

/** `ValidationError` unless `maxAgeMs` is `undefined` or a positive, finite number. */
export function checkMaxAge(maxAgeMs: unknown): void {
  if (maxAgeMs === undefined) return;
  if (
    typeof maxAgeMs !== "number" ||
    !Number.isFinite(maxAgeMs) ||
    maxAgeMs <= 0 ||
    maxAgeMs > MAX_AGE_LIMIT_MS
  ) {
    throw new ValidationError(MAX_AGE_ERROR);
  }
}

/**
 * `result` as `ok: false` with reason `"stale_head"` when its head is older than `maxAgeMs`;
 * unchanged without a limit, when it already failed, or when fresh.
 */
export function applyMaxAge<T extends { ok: boolean; signedAt: Date | null }>(
  result: T,
  maxAgeMs: number | undefined,
  now: number = Date.now(),
): T {
  checkMaxAge(maxAgeMs);
  if (maxAgeMs === undefined || !result.ok || result.signedAt === null) return result;
  if (now - result.signedAt.getTime() <= maxAgeMs) return result;
  const cleared: Record<string, unknown> = { ok: false, reason: STALE_HEAD };
  for (const name of ["previousRows", "newRows", "sinceOk"]) {
    if (name in result) cleared[name] = null;
  }
  return { ...result, ...cleared };
}

/**
 * `verifyHead` of `audit-head.ts` with a freshness limit. It takes every option of that function
 * (`expectedOrgId`, `anyOrg`, `requireContentBound`, with the same warning when no org is named)
 * and adds `maxAgeMs`: a head whose signature, org and `signed_at` are fine but that was signed
 * longer ago is `"stale_head"`. The other reasons keep their place: an unsigned, forged,
 * other-org, undated, future-dated or not content-bound head reports that, not its age.
 */
export function verifyHead(
  headLine: string | HeadRecord,
  publicKey: string | Uint8Array,
  options: VerifyHeadOptions = {},
): HeadVerification {
  checkMaxAge(options.maxAgeMs);
  const { maxAgeMs, ...signatureOptions } = options;
  return applyMaxAge(verifyHeadSignature(headLine, publicKey, signatureOptions), maxAgeMs);
}

/**
 * Looks for the saved head's row while an export is read, without keeping the rows. A line
 * counts when it is an event row (not a trailer) whose `id` is the saved `rowId` and whose
 * `hash` is the saved hash.
 */
export class SinceWatch {
  readonly since: SinceHead;
  matched = false;

  constructor(since: SinceHead) {
    this.since = since;
  }

  feed(raw: string): void {
    if (this.matched || raw.length > MAX_EXPORT_LINE_CHARS + 1) return;
    if (!raw.includes(this.since.rowId)) return;
    let record: unknown;
    try {
      record = JSON.parse(withoutSuffix(withoutSuffix(raw, "\n"), "\r"));
    } catch {
      return;
    }
    if (
      isRecord(record) &&
      !TRAILER_TYPES.includes(record["type"] as string) &&
      record["id"] === this.since.rowId
    ) {
      this.matched = record["hash"] === this.since.entryHash;
    }
  }

  /** `source` passed through line by line, each line fed first. */
  async *watch(source: LineSource): AsyncGenerator<string, void, undefined> {
    for await (const raw of linesOf(source)) {
      this.feed(raw);
      yield raw;
    }
  }

  /**
   * Whether the row was found, the new head binds the content and is not dated before the saved
   * one. Without a content binding the lines are unsigned, so nothing is a continuation.
   */
  continues(headSignedAt: Date | null, contentBound: boolean): boolean {
    if (!this.matched || !contentBound) return false;
    const saved = this.since.signedAt;
    return saved === null || headSignedAt === null || headSignedAt.getTime() >= saved.getTime();
  }
}

/**
 * Which org an offline audit check expects, mirroring `sandfort_sdk.audit_org`.
 *
 * The server signs every org's heads with one platform-wide key, so a genuine export of org B
 * verifies under that key as well as org A's. Only the org named in the signed head tells them
 * apart, and a check that names no org accepts either. `anyOrg: true` says that on purpose. Without
 * either, the free functions keep the old result for now and emit a process warning with code
 * `SANDFORT_UNBOUND_ORG`: a later minor release will require one of them. The `client.audit` facade
 * defaults to the caller's org instead (`GET /v1/auth/whoami`).
 */

import { InvalidResponseError, ValidationError } from "./errors.js";
import { asRecord } from "./models.js";

export const WHOAMI_PATH = "/v1/auth/whoami";
export const UNBOUND_ORG_CODE = "SANDFORT_UNBOUND_ORG";
const EXPECTED_ORG_EMPTY = "expectedOrgId must be a non-empty text";
const ANY_ORG_NOT_BOOLEAN = "anyOrg must be true or false";
const BOTH_GIVEN = "pass expectedOrgId or anyOrg: true, not both";

/**
 * Internal marker for "no org check" (`anyOrg: true`). It is a symbol and not `null`, so a stray
 * `null` from a plain JS caller can never turn the org check off. Not exported from the package.
 */
export const ANY_ORG_CHECK: unique symbol = Symbol("sandfort.anyOrgCheck");

/** The org an internal check compares the head with, or `ANY_ORG_CHECK` for none. */
export type OrgCheck = string | typeof ANY_ORG_CHECK;

/** The org options shared by `verifyHead` and `verifyExport`. */
export interface OrgOptions {
  /**
   * The org the head must name. A signed head that names another org, or none, gives `ok: false`
   * with reason `"expected_org_mismatch"`. Must be a non-empty text. Not to be confused with
   * `"org_mismatch"` of `verifyExport`, where a row's org differs from the head's. On the
   * `client.audit` facade it defaults to the caller's own org.
   */
  expectedOrgId?: string;
  /**
   * Accept a signed head of any org on purpose: no org check and no warning. Cannot be combined
   * with `expectedOrgId`.
   */
  anyOrg?: boolean;
}

/**
 * `ValidationError` for an `expectedOrgId` that is given but is not a non-empty text (this
 * includes `null`), for an `anyOrg` that is given but is not a boolean, and for `expectedOrgId`
 * with `anyOrg: true`. These checks run before any request, so a value outside the declared type
 * fails closed instead of skipping the org check.
 */
export function checkOrgOptions(options: OrgOptions): void {
  const { expectedOrgId, anyOrg } = options as { expectedOrgId?: unknown; anyOrg?: unknown };
  if (expectedOrgId !== undefined && !isOrgId(expectedOrgId)) throw new ValidationError(EXPECTED_ORG_EMPTY);
  if (anyOrg !== undefined && typeof anyOrg !== "boolean") throw new ValidationError(ANY_ORG_NOT_BOOLEAN);
  if (expectedOrgId !== undefined && anyOrg === true) throw new ValidationError(BOTH_GIVEN);
}

/** `ValidationError` unless `org` is `ANY_ORG_CHECK` or a non-empty text. */
export function checkOrgCheck(org: unknown): asserts org is OrgCheck {
  if (org !== ANY_ORG_CHECK && !isOrgId(org)) throw new ValidationError(EXPECTED_ORG_EMPTY);
}

function isOrgId(value: unknown): value is string {
  return typeof value === "string" && value !== "";
}

/**
 * The org a free function checks: `expectedOrgId`, or `ANY_ORG_CHECK` (no org check) for
 * `anyOrg: true`, and `ANY_ORG_CHECK` with a `SANDFORT_UNBOUND_ORG` process warning when neither
 * is given.
 */
export function orgOrWarn(options: OrgOptions, name: string): OrgCheck {
  checkOrgOptions(options);
  if (typeof options.expectedOrgId === "string") return options.expectedOrgId;
  if (options.anyOrg !== true) {
    process.emitWarning(
      `${name} was called without expectedOrgId, so a genuine export of any org signed by this key ` +
        "verifies; pass the org id, or anyOrg: true for a deliberate check of another org. " +
        "a later minor release of @sandfort/sdk will require one of them",
      { type: "DeprecationWarning", code: UNBOUND_ORG_CODE },
    );
  }
  return ANY_ORG_CHECK;
}

/** `org_id` of a `GET /v1/auth/whoami` document; `InvalidResponseError` without a non-empty one. */
export function orgFromWhoami(data: unknown): string {
  const orgId = asRecord(data, "whoami")["org_id"];
  if (typeof orgId !== "string" || orgId === "") {
    throw new InvalidResponseError("whoami returned no org_id; pass expectedOrgId or anyOrg: true");
  }
  return orgId;
}

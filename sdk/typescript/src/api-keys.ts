/**
 * API key administration (`client.apiKeys`), mirroring `sandfort_sdk.api_keys`. Every call
 * needs the `api_keys:admin` scope. The plaintext key is in the answer of `create` and nowhere
 * else; a key can only grant scopes its creator holds.
 */

import { WHOAMI_PATH } from "./audit-org.js";
import { InvalidResponseError, NotFound, SandfortError, ValidationError } from "./errors.js";
import {
  asArray,
  asRecord,
  requiredString,
  requiredTimestamp,
  stringOrNull,
  timestampOrNull,
} from "./models.js";
import { callArgs, type CallOptions } from "./resilience.js";
import { withHiddenSecret } from "./secret.js";
import type { Transport } from "./transport.js";
import {
  momentIso,
  requireInteger,
  requireNonBlank,
  requirePathSegment,
  requirePositiveFinite,
  requireStringList,
} from "./validation.js";

export const API_KEYS_PATH = "/v1/api-keys";
export const API_KEY_LIST_STATUSES = ["active", "expired", "revoked"] as const;
export type ApiKeyListStatus = (typeof API_KEY_LIST_STATUSES)[number];

/** Bounds of `CreateApiKeyRequest` in the OpenAPI spec. */
const MAX_KEY_LABELS = 8;
const MAX_KEY_SANDBOXES = 1000;
const DEFAULT_STATUS = "active"; // an older server omits the field
const KEY_MISSING =
  "the api key create answer has no 'key': the key was created; list and revoke it";

/** API key metadata; the secret and its hash are never part of it. */
export interface ApiKeyInfo {
  id: string;
  name: string;
  prefix: string;
  scopes: readonly string[];
  sandboxLabels: Record<string, string> | null;
  maxSandboxes: number | null;
  createdAt: Date;
  lastUsedAt: Date | null;
  expiresAt: Date | null;
  revokedAt: Date | null;
  createdBy: string | null;
  /** Volume labels the key may list, get and mount read-only; null when it has none. */
  sharedVolumeLabels: Record<string, string> | null;
  /**
   * `revoked` once `revokedAt` is set, else `expired` once `expiresAt` has passed, else
   * `active`. A plain string so that a value a newer server adds still loads as sent; a server
   * that predates the field leaves it at `active`.
   */
  status: string;
  /**
   * True for a platform-admin key, which only the host operator can mint. False for every key
   * created through the API, and against a server that predates the field.
   */
  platformAdmin: boolean;
}

/** The create answer: the metadata plus the plaintext `key` (shown this once). */
export interface CreatedApiKey extends ApiKeyInfo {
  /** Not enumerable: it stays out of `JSON.stringify`, `Object.keys` and `console.log`. */
  readonly key: string;
}

/**
 * The revoke answer. `dependants` are the key's live descendants: with `cascade` true they
 * were just revoked, otherwise they are still alive and only a later revoke ends each one.
 */
export interface RevokedApiKey extends ApiKeyInfo {
  cascade: boolean;
  dependants: readonly ApiKeyInfo[];
}

export interface CreateApiKeyOptions extends CallOptions {
  /** Limits the key to sandboxes carrying all of these labels (at most 8). */
  sandboxLabels?: Record<string, string>;
  /** Caps the key's live sandboxes (1 to 1000); needs non-empty `sandboxLabels`. */
  maxSandboxes?: number;
  /** Also lets the key list, get and mount read-only the volumes with these labels. */
  sharedVolumeLabels?: Record<string, string>;
  expiresAt?: Date;
}

export interface RotateApiKeyOptions extends CallOptions {
  /** Name of the new key; default: the old key's name. */
  name?: string;
  /**
   * The new key expires this many milliseconds from now. Default: the old key's lifetime
   * (`expiresAt - createdAt`), or never when the old key never expired.
   */
  expiresInMs?: number;
  /** The new key never expires, even if the old key did; not together with `expiresInMs`. */
  noExpiry?: boolean;
}

/**
 * The replacement key was created, but revoking the old key failed or its outcome is unknown.
 * `newKey` is the replacement (its `key` is still readable, and the message never carries it):
 * store it, then check `oldKeyId` and revoke it again if it still works. `cause` is the
 * failure.
 */
export class KeyRotationError extends SandfortError {
  readonly newKey: CreatedApiKey;
  readonly newKeyId: string;
  readonly oldKeyId: string;

  constructor(message: string, newKey: CreatedApiKey, oldKeyId: string, cause: unknown) {
    super(message, { cause });
    this.newKey = newKey;
    this.newKeyId = newKey.id;
    this.oldKeyId = oldKeyId;
  }
}

export interface ListApiKeysOptions extends CallOptions {
  /** Only `active` (neither revoked nor expired), `expired` or `revoked` keys; default: all. */
  status?: ApiKeyListStatus;
}

export interface RevokeApiKeyOptions extends CallOptions {
  /** Also revoke the key's live descendants (default false). */
  cascade?: boolean;
}

function labelsOrNull(value: unknown): Record<string, string> | null {
  if (value === undefined || value === null) return null;
  const raw = asRecord(value, "api key sandbox_labels");
  return Object.fromEntries(Object.entries(raw).map(([key, item]) => [key, String(item)]));
}

export function apiKeyFromPayload(data: unknown): ApiKeyInfo {
  const what = "api key";
  const raw = asRecord(data, what);
  const maxSandboxes = raw["max_sandboxes"];
  const status = raw["status"];
  return {
    id: requiredString(raw, "id", what),
    name: requiredString(raw, "name", what),
    prefix: requiredString(raw, "prefix", what),
    scopes: asArray(raw["scopes"], "api key scopes").map(String),
    sandboxLabels: labelsOrNull(raw["sandbox_labels"]),
    maxSandboxes: typeof maxSandboxes === "number" ? maxSandboxes : null,
    createdAt: requiredTimestamp(raw["created_at"], what),
    lastUsedAt: timestampOrNull(raw["last_used_at"], what),
    expiresAt: timestampOrNull(raw["expires_at"], what),
    revokedAt: timestampOrNull(raw["revoked_at"], what),
    createdBy: stringOrNull(raw["created_by"]),
    sharedVolumeLabels: labelsOrNull(raw["shared_volume_labels"]),
    status: typeof status === "string" ? status : DEFAULT_STATUS,
    platformAdmin: raw["platform_admin"] === true,
  };
}

export function createdKeyFromPayload(data: unknown): CreatedApiKey {
  const raw = asRecord(data, "api key");
  if (typeof raw["key"] !== "string" || raw["key"] === "") {
    throw new InvalidResponseError(KEY_MISSING);
  }
  const key = raw["key"];
  return withHiddenSecret(apiKeyFromPayload(data), "key", key) as CreatedApiKey;
}

export function revokedKeyFromPayload(data: unknown): RevokedApiKey {
  const raw = asRecord(data, "api key");
  const dependants = raw["dependants"];
  return {
    ...apiKeyFromPayload(data),
    cascade: raw["cascade"] === true,
    dependants:
      dependants === undefined || dependants === null
        ? []
        : asArray(dependants, "api key dependants").map(apiKeyFromPayload),
  };
}

/** Wire body for `POST /v1/api-keys`; unset options are left out. */
export function apiKeyCreateBody(
  name: string,
  scopes: readonly string[],
  options: CreateApiKeyOptions,
): Record<string, unknown> {
  requireNonBlank(name, "name");
  requireStringList(scopes, "scopes");
  if (scopes.length === 0) throw new ValidationError("'scopes' must not be empty");
  const labels = options.sandboxLabels ?? {};
  const labelCount = Object.keys(labels).length;
  if (labelCount > MAX_KEY_LABELS) {
    throw new ValidationError(`sandboxLabels allows at most ${MAX_KEY_LABELS} entries`);
  }
  for (const [name, value] of Object.entries(labels)) {
    if (typeof value !== "string") {
      throw new ValidationError(`sandboxLabels '${name}' value must be a string`);
    }
  }
  const { maxSandboxes } = options;
  if (maxSandboxes !== undefined) {
    requireInteger(maxSandboxes, "maxSandboxes", 1, MAX_KEY_SANDBOXES);
    if (labelCount === 0) {
      throw new ValidationError("'maxSandboxes' needs a non-empty 'sandboxLabels'");
    }
  }
  const shared = options.sharedVolumeLabels ?? {};
  for (const [label, value] of Object.entries(shared)) {
    if (typeof value !== "string") {
      throw new ValidationError(`sharedVolumeLabels '${label}' value must be a string`);
    }
  }
  const sharedCount = Object.keys(shared).length;
  if (sharedCount > 0 && labelCount === 0) {
    throw new ValidationError("'sharedVolumeLabels' needs a non-empty 'sandboxLabels'");
  }
  return {
    name,
    scopes: [...scopes],
    ...(labelCount === 0 ? {} : { sandbox_labels: { ...labels } }),
    ...(sharedCount === 0 ? {} : { shared_volume_labels: { ...shared } }),
    ...(maxSandboxes === undefined ? {} : { max_sandboxes: maxSandboxes }),
    ...(options.expiresAt === undefined
      ? {}
      : { expires_at: momentIso(options.expiresAt, "expiresAt") }),
  };
}

function keyPath(keyId: string): string {
  return `${API_KEYS_PATH}/${requirePathSegment(keyId, "keyId")}`;
}

/** Warn when a revoke without cascade left live keys that the revoked key minted. */
function warnDependants(revoked: RevokedApiKey): void {
  if (revoked.cascade || revoked.dependants.length === 0) return;
  const ids = revoked.dependants.map((key) => key.id).join(", ");
  process.emitWarning(
    `api key ${revoked.id} was revoked, but ${revoked.dependants.length} live dependant key(s) ` +
      `it minted still work: ${ids}. Revoke them too, or revoke with cascade: true.`,
    { type: "DependantKeysWarning", code: "SANDFORT_DEPENDANT_KEYS" },
  );
}

/** `ValidationError` when `GET /v1/auth/whoami` says the caller's key is `oldId`. */
function refuseOwnKey(whoami: unknown, oldId: string): void {
  const caller = asRecord(whoami, "whoami")["key_id"];
  if (typeof caller !== "string" || caller === "") {
    throw new InvalidResponseError("whoami returned no key_id");
  }
  if (caller === oldId) {
    throw new ValidationError(
      `cannot rotate the key making the call (${oldId}): rotate it with another admin key`,
    );
  }
}

/** `ValidationError` for a key that is revoked, expired or a platform admin. */
function checkRotatable(old: ApiKeyInfo, now: number): void {
  if (old.revokedAt !== null) throw new ValidationError(`api key ${old.id} is already revoked`);
  const lapsed = old.expiresAt !== null && old.expiresAt.getTime() <= now;
  if (old.status === "expired" || lapsed) {
    throw new ValidationError(`api key ${old.id} is already expired: mint a new key with create`);
  }
  if (old.platformAdmin) {
    throw new ValidationError(
      `api key ${old.id} is a platform-admin key and the API cannot mint one: rotate it on the ` +
        "host with create-key --platform-admin and revoke-key",
    );
  }
}

/** Milliseconds until the replacement expires: given, none when asked, else the old lifetime. */
function newLifetimeMs(old: ApiKeyInfo, options: RotateApiKeyOptions): number | undefined {
  if (options.expiresInMs !== undefined) return options.expiresInMs;
  if (options.noExpiry === true || old.expiresAt === null) return undefined;
  return old.expiresAt.getTime() - old.createdAt.getTime();
}

/** The create body of the replacement: the old key's scopes, limits and lifetime. */
function rotationBody(
  keys: readonly ApiKeyInfo[],
  oldId: string,
  options: RotateApiKeyOptions,
): Record<string, unknown> {
  const old = keys.find((key) => key.id === oldId);
  if (old === undefined)
    throw new NotFound(`api key ${oldId} is not in the key list`, { status: 404 });
  const now = Date.now();
  checkRotatable(old, now);
  const lifetimeMs = newLifetimeMs(old, options);
  return apiKeyCreateBody(options.name ?? old.name, old.scopes, {
    ...(old.sandboxLabels === null ? {} : { sandboxLabels: old.sandboxLabels }),
    ...(old.maxSandboxes === null ? {} : { maxSandboxes: old.maxSandboxes }),
    ...(old.sharedVolumeLabels === null ? {} : { sharedVolumeLabels: old.sharedVolumeLabels }),
    ...(lifetimeMs === undefined ? {} : { expiresAt: new Date(now + lifetimeMs) }),
  });
}

/** Refuse bad local options before any request. */
function checkRotateOptions(oldId: string, options: RotateApiKeyOptions): void {
  keyPath(oldId);
  const { expiresInMs } = options;
  if (expiresInMs === undefined) return;
  if (options.noExpiry === true) {
    throw new ValidationError("'expiresInMs' and 'noExpiry' cannot be used together");
  }
  requirePositiveFinite(expiresInMs, "expiresInMs");
  if (Number.isNaN(new Date(Date.now() + expiresInMs).getTime())) {
    throw new ValidationError("'expiresInMs' is too large");
  }
}

export class ApiKeys {
  readonly #transport: Transport;

  constructor(transport: Transport) {
    this.#transport = transport;
  }

  /**
   * Create a key; the plaintext is in `key` of the answer and cannot be read back. A create
   * is never resent after a failure, so a lost answer may leave a key you did not see: list
   * the keys before trying again.
   */
  async create(
    name: string,
    scopes: readonly string[],
    options: CreateApiKeyOptions = {},
  ): Promise<CreatedApiKey> {
    const reply = await this.#transport.request("POST", API_KEYS_PATH, {
      json: apiKeyCreateBody(name, scopes, options),
      ...callArgs(options),
    });
    return createdKeyFromPayload(reply);
  }

  async list(options: ListApiKeysOptions = {}): Promise<readonly ApiKeyInfo[]> {
    const { status } = options;
    if (status !== undefined && !API_KEY_LIST_STATUSES.includes(status)) {
      throw new ValidationError(
        `status must be one of ${API_KEY_LIST_STATUSES.join(", ")}; got ${JSON.stringify(status)}`,
      );
    }
    const reply = await this.#transport.request("GET", API_KEYS_PATH, {
      query: { status },
      ...callArgs(options),
    });
    return asArray(reply, "api keys").map(apiKeyFromPayload);
  }

  /** Revoke a key; repeating it answers the already revoked key. */
  async revoke(keyId: string, options: RevokeApiKeyOptions = {}): Promise<RevokedApiKey> {
    const path = keyPath(keyId);
    const reply = await this.#transport.request("DELETE", path, {
      query: { cascade: options.cascade === true ? true : undefined },
      ...callArgs(options),
    });
    const revoked = revokedKeyFromPayload(reply);
    warnDependants(revoked);
    return revoked;
  }

  /**
   * Mint a replacement for `oldId` with its scopes and limits, then revoke `oldId` without
   * cascade. Reads `GET /v1/auth/whoami` first and throws `ValidationError` before any write
   * when the caller's own key is `oldId`, or when the old key is revoked, expired or a
   * platform admin. The replacement keeps the old name unless `name` is given, copies
   * `sandboxLabels`, `maxSandboxes` and `sharedVolumeLabels`, and expires after `expiresInMs`
   * when given, never with `noExpiry`, and otherwise after the old key's lifetime (a
   * never-expiring key gets a never-expiring replacement). Keys the old key minted stay alive
   * and a warning lists them. If the revoke fails or its outcome is unknown after the mint,
   * `KeyRotationError` carries the new key.
   */
  async rotate(oldId: string, options: RotateApiKeyOptions = {}): Promise<CreatedApiKey> {
    checkRotateOptions(oldId, options);
    const call = callArgs(options);
    refuseOwnKey(await this.#transport.request("GET", WHOAMI_PATH, call), oldId);
    const listed = await this.#transport.request("GET", API_KEYS_PATH, call);
    const body = rotationBody(asArray(listed, "api keys").map(apiKeyFromPayload), oldId, options);
    const minted = await this.#transport.request("POST", API_KEYS_PATH, { json: body, ...call });
    const created = createdKeyFromPayload(minted);
    try {
      await this.revoke(oldId, call);
    } catch (error) {
      const detail =
        error instanceof SandfortError
          ? `failed (${error.message}): the old key still works, so revoke ${oldId} again`
          : `ended with an unexpected error (${String(error)}): the old key may still work, so ` +
            `check ${oldId} and revoke it again if it does`;
      const message = `the new key ${created.id} was created, but revoking ${oldId} ${detail}`;
      throw new KeyRotationError(message, created, oldId, error);
    }
    return created;
  }
}

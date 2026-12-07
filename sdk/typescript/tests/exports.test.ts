import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import * as sdk from "../src/index.js";
import { KeyRotationError } from "../src/index.js";
import type { CreatedApiKey, RotateApiKeyOptions } from "../src/index.js";
import * as apiKeys from "../src/api-keys.js";

describe("key rotation exports (B163)", () => {
  it("exports KeyRotationError from the package entry as the api-keys class", () => {
    expect(typeof KeyRotationError).toBe("function");
    expect(sdk.KeyRotationError).toBe(apiKeys.KeyRotationError);
  });

  it("builds a KeyRotationError that keeps the new key and the old key id", () => {
    const created = { id: "key_new", key: "sf_secret" } as unknown as CreatedApiKey;
    const cause = new Error("revoke failed");
    const error = new KeyRotationError("rotation incomplete", created, "key_old", cause);
    expect(error).toBeInstanceOf(sdk.SandfortError);
    expect(error.newKey).toBe(created);
    expect(error.newKeyId).toBe("key_new");
    expect(error.oldKeyId).toBe("key_old");
    expect(error.cause).toBe(cause);
  });

  it("exports the RotateApiKeyOptions type from the package entry", () => {
    // Compile-time guard only: vitest strips types, so `tsc --noEmit` (deploy/release-ts-sdk.sh) enforces it.
    const options: RotateApiKeyOptions = { name: "rotated", noExpiry: true };
    expect(options.name).toBe("rotated");
  });

  it("lists RotateApiKeyOptions in the api-keys type export block of the package entry (runtime check)", () => {
    const entry = readFileSync(new URL("../src/index.ts", import.meta.url), "utf8");
    const block = /export type \{([^}]*)\} from "\.\/api-keys\.js";/.exec(entry);
    expect(block).not.toBeNull();
    const names = (block?.[1] ?? "").split(",").map((name) => name.trim());
    expect(names).toContain("RotateApiKeyOptions");
  });
});

import { describe, expect, it } from "vitest";
import { InvalidResponseError, KeyRotationError, ValidationError } from "../src/index.js";
import { withHiddenSecret, withMaskedUrls } from "../src/secret.js";
import { clientFor, ok } from "./helpers.js";

const KEY_ANSWER = {
  id: "key_1",
  name: "ci",
  prefix: "sf_abc",
  scopes: ["sandboxes:read"],
  created_at: "2026-11-01T00:00:00Z",
  key: "sf_SECRET_PLAINTEXT",
};
const HOOK_ANSWER = {
  id: "wh_1",
  url: "https://hooks.example/in",
  event_types: ["*"],
  secret: "whsec_SECRET",
};
const PREVIEW_ANSWER = {
  token: "pv_SECRET_TOKEN",
  url: "https://p.example/x",
  port: 3000,
  expires_at: "2026-11-01T00:10:00Z",
};

type Holder = Record<string, unknown>;
type Inspect = (value: unknown, options?: { depth?: number; showHidden?: boolean }) => string;

// The package has no @types/node; `util.inspect` is what `console.log` prints with.
const { inspect, format } = (await import("node:util" as string)) as {
  inspect: Inspect;
  format: (pattern: string, ...args: unknown[]) => string;
};

async function created(): Promise<ReadonlyArray<readonly [string, Holder, string, string]>> {
  const { client } = clientFor([
    ok(KEY_ANSWER),
    ok(HOOK_ANSWER),
    ok(PREVIEW_ANSWER),
  ]);
  const key = await client.apiKeys.create("ci", ["sandboxes:read"]);
  const hook = await client.webhooks.create("https://hooks.example/in", ["*"]);
  const preview = await client.mintPreviewToken("sbx_1", { port: 3000 });
  return [
    ["api key", key as unknown as Holder, "key", KEY_ANSWER.key],
    ["webhook", hook as unknown as Holder, "secret", HOOK_ANSWER.secret],
    ["preview token", preview as unknown as Holder, "token", PREVIEW_ANSWER.token],
  ];
}

describe("one-time secrets", () => {
  it("are readable on the answer and absent from every other view", async () => {
    for (const [name, value, field, secret] of await created()) {
      expect(value[field], name).toBe(secret);
      expect(Object.keys(value), name).not.toContain(field);
      expect(JSON.stringify(value), name).not.toContain(secret);
      expect(inspect(value, { depth: 4 }), name).not.toContain(secret);
      expect(`${inspect(value)}`, name).not.toContain(secret);
    }
  });

  it("are not carried by a spread, Object.assign or structuredClone copy", async () => {
    for (const [name, value, field] of await created()) {
      const spread = { ...value };
      const assigned = Object.assign({}, value);
      const cloned = structuredClone(value);

      expect(spread[field], name).toBeUndefined();
      expect(assigned[field], name).toBeUndefined();
      expect(cloned[field], name).toBeUndefined();
    }
  });

  it("stay out of util.inspect with showHidden and out of the %o format (B169)", async () => {
    for (const [name, value, field, secret] of await created()) {
      const hidden = inspect(value, { showHidden: true, depth: 6 });
      const percentO = format("%o", value);
      const percentCapitalO = format("%O", value);

      expect(hidden, name).not.toContain(secret);
      expect(percentO, name).not.toContain(secret);
      expect(percentCapitalO, name).not.toContain(secret);
      expect(value[field], name).toBe(secret);
    }
  });

  it("keep the other fields in the showHidden view", async () => {
    const [, key] = (await created())[0] ?? [];
    const shown = inspect(key, { showHidden: true });

    expect(shown).toContain("sf_abc");
    expect(shown).toContain("ci");
  });

  it("stay out of the showHidden view of a webhook rotate answer and its endpoint", async () => {
    const { client } = clientFor([
      ok({
        ...HOOK_ANSWER,
        secret: "whsec_ROTATED",
        previous_secret_expires_at: "2026-11-02T00:00:00Z",
      }),
    ]);
    const rotated = await client.webhooks.rotateSecret("wh_1");

    expect(rotated.secret).toBe("whsec_ROTATED");
    expect(inspect(rotated, { showHidden: true, depth: 6 })).not.toContain("whsec_ROTATED");
    expect(format("%o", rotated)).not.toContain("whsec_ROTATED");
    expect(inspect(rotated.endpoint, { showHidden: true })).not.toContain("whsec_ROTATED");
  });

  it("stay out of the showHidden view of a key rotation error", async () => {
    const { client } = clientFor([ok(KEY_ANSWER)]);
    const created = await client.apiKeys.create("ci", ["sandboxes:read"]);
    const error = new KeyRotationError("revoke failed", created, "key_0", new Error("boom"));

    expect(inspect(error, { showHidden: true, depth: 6 })).not.toContain(KEY_ANSWER.key);
    expect(format("%o", error)).not.toContain(KEY_ANSWER.key);
  });

  it("keep a masked preview url out of the showHidden view as well", async () => {
    const preview = await slashyPreview();

    expect(inspect(preview, { showHidden: true })).not.toContain(SLASHY_TOKEN);
    expect(format("%o", preview)).not.toContain(SLASHY_ENCODED);
  });

  it("hide two secrets set on one object from showHidden and %o", () => {
    const both = withHiddenSecret(withHiddenSecret({ id: "x" }, "a", "SECRET_A"), "b", "SECRET_B");

    for (const view of [inspect(both, { showHidden: true }), format("%o", both)]) {
      expect(view).not.toContain("SECRET_A");
      expect(view).not.toContain("SECRET_B");
      expect(view).toContain("x");
    }
    expect((both as unknown as Holder).a).toBe("SECRET_A");
    expect((both as unknown as Holder).b).toBe("SECRET_B");
  });

  it("hide a secret set on an object that already has a masked url view", () => {
    const masked = withMaskedUrls({ id: "m", url: "https://p.example/x?sandfort_preview_token=T" }, ["url"], "T");
    const both = withHiddenSecret(masked, "token", "SECRET_T");

    expect(inspect(both, { showHidden: true })).not.toContain("SECRET_T");
    expect(inspect(both, { showHidden: true })).not.toContain("=T");
  });

  it("keep the preview url enumerable", async () => {
    const preview = (await created())[2]?.[1] as Holder;

    expect(Object.keys(preview)).toEqual(expect.arrayContaining(["url", "port", "expiresAt"]));
  });
});

describe("api key create", () => {
  it("says the key was created when the answer has no key", async () => {
    const { key: _omitted, ...withoutKey } = KEY_ANSWER;
    const { client } = clientFor([ok(withoutKey)]);

    const failed = client.apiKeys.create("ci", ["sandboxes:read"]);

    await expect(failed).rejects.toBeInstanceOf(InvalidResponseError);
    await expect(failed).rejects.toThrow(/the key was created; list and revoke it/);
  });

  it("refuses a label value that is not a string before sending", async () => {
    const { client, requests } = clientFor([]);

    const failed = client.apiKeys.create("ci", ["sandboxes:read"], {
      sandboxLabels: { team: 7 as unknown as string },
    });

    await expect(failed).rejects.toBeInstanceOf(ValidationError);
    expect(requests).toHaveLength(0);
  });
});

// A token with characters that percent-encoding changes, so the encoded form differs from it.
const SLASHY_TOKEN = "pv_a/b+c=d";
const SLASHY_ENCODED = encodeURIComponent(SLASHY_TOKEN);
const SLASHY_URL = `https://3000-sbx_1.preview.sf.test/?sandfort_preview_token=${SLASHY_ENCODED}`;
const SLASHY_BROWSER_URL =
  `https://3000-sbx_1.preview.sf.test/__sandfort/preview#sandfort_preview_token=${SLASHY_ENCODED}`;
const SLASHY_ANSWER = {
  token: SLASHY_TOKEN,
  url: SLASHY_URL,
  browser_url: SLASHY_BROWSER_URL,
  port: 3000,
  expires_at: "2026-11-01T00:10:00Z",
};

async function slashyPreview(): Promise<Holder> {
  const { client } = clientFor([ok(SLASHY_ANSWER)]);
  return (await client.mintPreviewToken("sbx_1", { port: 3000 })) as unknown as Holder;
}

describe("preview token url fields", () => {
  it("keep returning the real url and browserUrl as properties", async () => {
    const preview = await slashyPreview();

    expect(preview["url"]).toBe(SLASHY_URL);
    expect(preview["browserUrl"]).toBe(SLASHY_BROWSER_URL);
    expect(preview["token"]).toBe(SLASHY_TOKEN);
  });

  it("show neither the token nor its encoded form in util.inspect", async () => {
    const shown = inspect(await slashyPreview(), { depth: 4 });

    expect(shown).not.toContain(SLASHY_TOKEN);
    expect(shown).not.toContain(SLASHY_ENCODED);
    expect(shown).toContain("https://3000-sbx_1.preview.sf.test/?sandfort_preview_token=***");
    expect(shown).toContain(
      "https://3000-sbx_1.preview.sf.test/__sandfort/preview#sandfort_preview_token=***",
    );
    expect(shown).toContain("port: 3000");
  });

  it("show neither the token nor its encoded form in JSON.stringify", async () => {
    const json = JSON.stringify(await slashyPreview());
    const parsed = JSON.parse(json) as Holder;

    expect(json).not.toContain(SLASHY_TOKEN);
    expect(json).not.toContain(SLASHY_ENCODED);
    expect(parsed["url"]).toBe("https://3000-sbx_1.preview.sf.test/?sandfort_preview_token=***");
    expect(parsed["browserUrl"]).toBe(
      "https://3000-sbx_1.preview.sf.test/__sandfort/preview#sandfort_preview_token=***",
    );
    expect(parsed["port"]).toBe(3000);
    expect(parsed["expiresAt"]).toBe("2026-11-01T00:10:00.000Z");
  });

  it("redact in a template string and in a nested log object", async () => {
    const preview = await slashyPreview();

    expect(inspect({ preview }, { depth: 6 })).not.toContain(SLASHY_ENCODED);
    expect(JSON.stringify({ preview })).not.toContain(SLASHY_ENCODED);
  });

  it("leave a preview without browserUrl working", async () => {
    const { client } = clientFor([ok({ ...SLASHY_ANSWER, browser_url: null })]);
    const preview = await client.mintPreviewToken("sbx_1", { port: 3000 });

    expect(inspect(preview)).not.toContain(SLASHY_ENCODED);
    expect(JSON.stringify(preview)).not.toContain("browserUrl");
  });

  it("keep Object.keys unchanged", async () => {
    const preview = await slashyPreview();

    expect(Object.keys(preview).sort()).toEqual(["browserUrl", "expiresAt", "port", "url"]);
  });
});

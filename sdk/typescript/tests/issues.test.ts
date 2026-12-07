import { describe, expect, it } from "vitest";
import {
  ISSUE_CATEGORIES,
  InvalidResponseError,
  NotFound,
  RateLimited,
  ValidationError,
  type Sandbox,
} from "../src/index.js";
import { at, clientFor, failure, ok, sandboxPayload, type QueueItem } from "./helpers.js";

const REPORT = {
  id: "aud_1",
  sandbox_id: "sbx_1",
  category: "network_policy",
  summary: "egress reached an unlisted host",
  detail: "curl to 10.0.0.1 answered",
  redacted: false,
  sha256: "ab".repeat(32),
  created_at: "2026-12-01T09:00:00+00:00",
};

function answer(status: number, data: unknown): Response {
  return new Response(JSON.stringify({ success: true, data }), {
    status,
    headers: { "content-type": "application/json" },
  });
}

async function started(
  queue: QueueItem[],
): Promise<{ sandbox: Sandbox; requests: ReturnType<typeof clientFor>["requests"] }> {
  const { client, requests } = clientFor([ok(sandboxPayload()), ...queue]);
  const sandbox = await client.getSandbox("sbx_1");
  return { sandbox, requests };
}

const FILED = {
  category: "network_policy",
  summary: REPORT.summary,
  detail: REPORT.detail,
} as const;

describe("issues.report", () => {
  it("posts category, summary and detail to the sandbox issues path", async () => {
    const { sandbox, requests } = await started([answer(201, REPORT)]);

    const report = await sandbox.issues.report(FILED);

    expect(at(requests, 1).method).toBe("POST");
    expect(at(requests, 1).url).toBe("http://sf.test/v1/sandboxes/sbx_1/issues");
    expect(JSON.parse(at(requests, 1).body ?? "")).toEqual({
      category: "network_policy",
      summary: REPORT.summary,
      detail: REPORT.detail,
    });
    expect(report).toEqual({
      id: "aud_1",
      sandboxId: "sbx_1",
      category: "network_policy",
      summary: REPORT.summary,
      detail: REPORT.detail,
      redacted: false,
      sha256: REPORT.sha256,
      createdAt: new Date("2026-12-01T09:00:00+00:00"),
      duplicate: false,
    });
  });

  it("sends an empty detail when none is given", async () => {
    const { sandbox, requests } = await started([answer(201, { ...REPORT, detail: "" })]);

    const report = await sandbox.issues.report({ category: "other", summary: "odd" });

    expect(JSON.parse(at(requests, 1).body ?? "")).toEqual({
      category: "other",
      summary: "odd",
      detail: "",
    });
    expect(report.detail).toBe("");
  });

  it("sends the text in NFC", async () => {
    const { sandbox, requests } = await started([answer(201, REPORT)]);

    await sandbox.issues.report({ category: "other", summary: "café" });

    expect(JSON.parse(at(requests, 1).body ?? "")).toMatchObject({ summary: "café" });
  });

  it("answers duplicate false for a 201 and true for a 200", async () => {
    const { sandbox } = await started([answer(201, REPORT), answer(200, REPORT)]);

    const first = await sandbox.issues.report(FILED);
    const again = await sandbox.issues.report(FILED);

    expect(first.duplicate).toBe(false);
    expect(again.duplicate).toBe(true);
    expect(again.id).toBe(first.id);
  });

  it("keeps the redacted flag the server answers", async () => {
    const { sandbox } = await started([answer(201, { ...REPORT, redacted: true })]);

    expect((await sandbox.issues.report(FILED)).redacted).toBe(true);
  });

  it("raises RateLimited with retryAfterS on a 429 and sends the request once", async () => {
    const { sandbox, requests } = await started([
      failure(429, "RATE_LIMITED", { "Retry-After": "120" }),
    ]);

    const error = await sandbox.issues.report({ ...FILED, retries: 3 }).catch((e: unknown) => e);

    expect(error).toBeInstanceOf(RateLimited);
    expect((error as RateLimited).retryAfterS).toBe(120);
    expect(requests).toHaveLength(2);
  });

  it("raises NotFound for a destroyed sandbox", async () => {
    const { sandbox } = await started([failure(404, "NOT_FOUND")]);

    await expect(sandbox.issues.report(FILED)).rejects.toBeInstanceOf(NotFound);
  });

  it("refuses a malformed answer", async () => {
    const { sandbox } = await started([answer(201, { ...REPORT, redacted: "yes" })]);

    await expect(sandbox.issues.report(FILED)).rejects.toBeInstanceOf(InvalidResponseError);
  });
});

describe("issues.report refuses bad input before sending", () => {
  const BAD: ReadonlyArray<readonly [string, Record<string, unknown>]> = [
    ["an unknown category", { category: "nope", summary: "s" }],
    ["a missing category", { summary: "s" }],
    ["an empty summary", { category: "other", summary: "" }],
    ["a non-string summary", { category: "other", summary: 7 }],
    ["a 201-character summary", { category: "other", summary: "a".repeat(201) }],
    ["a 2001-character detail", { category: "other", summary: "s", detail: "a".repeat(2001) }],
    ["a control character in the summary", { category: "other", summary: "a\u0007b" }],
    ["a control character in the detail", { category: "other", summary: "s", detail: "a\u0000" }],
    ["a C1 control character", { category: "other", summary: "a\u0085b" }],
    ["a bidi control", { category: "other", summary: "a‮b" }],
    ["a zero width space", { category: "other", summary: "a​b" }],
    ["a lone surrogate", { category: "other", summary: "a\ud800b" }],
    ["a tag character", { category: "other", summary: "a\u{e0041}b" }],
    ["a word joiner", { category: "other", summary: "a\u2060b" }],
    ["the last invisible operator", { category: "other", summary: "a\u2064b" }],
    ["a byte order mark", { category: "other", summary: "a\ufeffb" }],
    ["a line separator", { category: "other", summary: "a\u2028b" }],
    ["an Arabic letter mark", { category: "other", summary: "a\u061cb" }],
    ["a bidi isolate", { category: "other", summary: "a\u2066b" }],
    ["a bidi pop isolate", { category: "other", summary: "a\u2069b" }],
    ["the last tag character", { category: "other", summary: "a\u{e007f}b" }],
    ["a delete character", { category: "other", summary: "a\u007fb" }],
    ["a left-to-right mark", { category: "other", summary: "a\u200eb" }],
    ["a right-to-left mark", { category: "other", summary: "a\u200fb" }],
    ["a paragraph separator", { category: "other", summary: "a\u2029b" }],
    ["the first bidi embedding control", { category: "other", summary: "a\u202ab" }],
    ["a bidi embedding control", { category: "other", summary: "a\u202bb" }],
    ["a bidi override control", { category: "other", summary: "a\u202db" }],
    ["a blank summary of spaces", { category: "other", summary: "   " }],
    ["a blank summary of an ideographic space", { category: "other", summary: "\u3000" }],
    ["a blank summary of a no-break space and a tab", { category: "other", summary: "\u00a0\t\n" }],
  ];

  it.each(BAD)("%s", async (_label, options) => {
    const { sandbox, requests } = await started([]);

    const call = sandbox.issues.report(options as never);

    await expect(call).rejects.toBeInstanceOf(ValidationError);
    expect(requests).toHaveLength(1);
  });

  it("never puts the text in the message", async () => {
    const { sandbox } = await started([]);
    const secret = "sf_abcdefghijklmnopqrstuvwxyz0123";

    const long = await sandbox.issues
      .report({ category: "other", summary: `${secret}${"a".repeat(300)}` })
      .catch((e: unknown) => e);
    const control = await sandbox.issues
      .report({ category: "other", summary: "s", detail: `${secret}\u0007` })
      .catch((e: unknown) => e);

    for (const error of [long, control]) {
      expect(error).toBeInstanceOf(ValidationError);
      expect((error as Error).message).not.toContain(secret);
      expect((error as Error).message).not.toContain("abcdefghij");
    }
  });

  it("names the field and the limit", async () => {
    const { sandbox } = await started([]);

    await expect(
      sandbox.issues.report({ category: "other", summary: "a".repeat(201) }),
    ).rejects.toThrow("summary must be at most 200 characters");
    await expect(
      sandbox.issues.report({ category: "other", summary: "s", detail: "a".repeat(2001) }),
    ).rejects.toThrow("detail must be at most 2000 characters");
  });

  it("does not echo a rejected category", async () => {
    const { sandbox } = await started([]);
    const error = await sandbox.issues
      .report({ category: "sf_abcdefghijklmnopqrstuvwxyz0123" as never, summary: "s" })
      .catch((e: unknown) => e);

    expect((error as Error).message).not.toContain("sf_abcdef");
    for (const category of ISSUE_CATEGORIES) expect((error as Error).message).toContain(category);
  });

  it("counts characters as the server does and accepts the limits", async () => {
    const { sandbox, requests } = await started([answer(201, REPORT), answer(201, REPORT)]);

    // 200 emoji are 400 UTF-16 units but 200 characters.
    await sandbox.issues.report({ category: "other", summary: "\u{1f600}".repeat(200) });
    await sandbox.issues.report({ category: "other", summary: "s", detail: "a".repeat(2000) });

    expect(requests).toHaveLength(3);
  });

  it("measures the limit after NFC", async () => {
    const { sandbox, requests } = await started([answer(201, REPORT)]);

    // 200 pairs of e and a combining acute are 400 characters before NFC and 200 after.
    await sandbox.issues.report({ category: "other", summary: "é".repeat(200) });

    expect(requests).toHaveLength(2);
  });

  it("keeps a blank detail and a summary with text between spaces", async () => {
    const { sandbox, requests } = await started([answer(201, REPORT)]);

    await sandbox.issues.report({ category: "other", summary: "  s  ", detail: "   " });

    expect(JSON.parse(at(requests, 1).body ?? "")).toEqual({
      category: "other",
      summary: "  s  ",
      detail: "   ",
    });
  });

  it("accepts newline and tab, joiners and variation selectors", async () => {
    const { sandbox } = await started([answer(201, REPORT)]);

    await expect(
      sandbox.issues.report({
        category: "other",
        summary: "line one\nline two\ttab",
        detail: "\u{1f468}‍\u{1f469} ❤️",
      }),
    ).resolves.toBeDefined();
  });
});

describe("issues.list", () => {
  it("gets the issues path with no query and parses each report", async () => {
    const second = { ...REPORT, id: "aud_2", category: "other", redacted: true };
    const { sandbox, requests } = await started([ok([second, REPORT])]);

    const reports = await sandbox.issues.list();

    expect(at(requests, 1).method).toBe("GET");
    expect(at(requests, 1).url).toBe("http://sf.test/v1/sandboxes/sbx_1/issues");
    expect(reports.map((r) => r.id)).toEqual(["aud_2", "aud_1"]);
    expect(reports[0]).toMatchObject({ category: "other", redacted: true, duplicate: false });
    expect(reports[1]?.createdAt).toEqual(new Date("2026-12-01T09:00:00+00:00"));
  });

  it("answers an empty list", async () => {
    const { sandbox } = await started([ok([])]);

    expect(await sandbox.issues.list()).toEqual([]);
  });

  it("refuses an answer that is not a list or has a bad row", async () => {
    const { sandbox } = await started([ok({ items: [] }), ok([{ id: "aud_1" }])]);

    await expect(sandbox.issues.list()).rejects.toBeInstanceOf(InvalidResponseError);
    await expect(sandbox.issues.list()).rejects.toBeInstanceOf(InvalidResponseError);
  });

  it("raises RateLimited with retryAfterS", async () => {
    const { sandbox } = await started([failure(429, "RATE_LIMITED", { "Retry-After": "7" })]);

    const error = await sandbox.issues.list({ retries: 0 }).catch((e: unknown) => e);

    expect((error as RateLimited).retryAfterS).toBe(7);
  });
});

describe("issues surface", () => {
  it("lists the six categories of the server", () => {
    expect([...ISSUE_CATEGORIES]).toEqual([
      "isolation_escape",
      "network_policy",
      "credential_exposure",
      "resource_limit",
      "audit_gap",
      "other",
    ]);
  });

  it("leaves the sandbox record enumerable keys alone", async () => {
    const { sandbox } = await started([]);

    expect(Object.keys(sandbox)).not.toContain("issues");
    expect(JSON.stringify(sandbox)).not.toContain("issues");
  });
});

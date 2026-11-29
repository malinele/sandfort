import { describe, expect, it } from "vitest";
import { InvalidResponseError, verifyExport } from "../src/index.js";
import { MAX_EXPORT_LINE_CHARS } from "../src/audit-export.js";
import { clientFor } from "./helpers.js";
import { ORG, newSigner, signedExport, text } from "./audit-trailer-helpers.js";

function body(chunks: (string | Uint8Array)[], onCancel?: () => void): ReadableStream<Uint8Array> {
  const encoder = new TextEncoder();
  let next = 0;
  return new ReadableStream<Uint8Array>({
    pull(controller) {
      const chunk = chunks[next];
      next += 1;
      if (chunk === undefined) controller.close();
      else controller.enqueue(typeof chunk === "string" ? encoder.encode(chunk) : chunk);
    },
    cancel() {
      onCancel?.();
    },
  });
}

function ndjson(
  chunks: (string | Uint8Array)[],
  options: { type?: string; onCancel?: () => void } = {},
): Response {
  const headers = { "content-type": options.type ?? "application/x-ndjson" };
  return new Response(body(chunks, options.onCancel), { status: 200, headers });
}

async function collect(lines: AsyncIterable<string>): Promise<string[]> {
  const out: string[] = [];
  for await (const line of lines) out.push(line);
  return out;
}

describe("audit.exportLines bounds", () => {
  it("refuses a line longer than 1 MiB without a newline", async () => {
    const piece = "x".repeat(256 * 1024);
    const { client } = clientFor([ndjson([piece, piece, piece, piece, piece])]);

    const run = collect(client.audit.exportLines());

    await expect(run).rejects.toBeInstanceOf(InvalidResponseError);
    await expect(run).rejects.toThrow(/longer than 1048576/);
  });

  it("accepts a line of exactly the cap, split across many chunks", async () => {
    const line = `${"y".repeat(MAX_EXPORT_LINE_CHARS - 1)}\n`;
    const chunks: string[] = [];
    for (let at = 0; at < line.length; at += 64 * 1024) chunks.push(line.slice(at, at + 64 * 1024));
    const { client } = clientFor([ndjson(chunks)]);

    expect(await collect(client.audit.exportLines())).toEqual([line]);
  });

  it("does not re-split the pending text: many tiny chunks of one line stay fast", async () => {
    const chunks = Array.from({ length: 50_000 }, () => "z");
    const { client } = clientFor([ndjson([...chunks, "\n"])]);

    const started = Date.now();
    const lines = await collect(client.audit.exportLines());

    expect(lines).toEqual([`${"z".repeat(50_000)}\n`]);
    expect(Date.now() - started).toBeLessThan(2_000);
  });

  it("maps invalid UTF-8 to InvalidResponseError", async () => {
    const { client } = clientFor([ndjson(["a\n", Uint8Array.of(0xff, 0xfe, 0x0a)])]);

    await expect(collect(client.audit.exportLines())).rejects.toBeInstanceOf(
      InvalidResponseError,
    );
  });

  it("maps a body that ends inside a multi-byte character to InvalidResponseError", async () => {
    const { client } = clientFor([ndjson([Uint8Array.of(0x61, 0xc5)])]);

    await expect(collect(client.audit.exportLines())).rejects.toBeInstanceOf(
      InvalidResponseError,
    );
  });

  it("cancels the body when the consumer breaks out of the loop", async () => {
    let cancelled = false;
    const { client } = clientFor([
      ndjson(["a\n", "b\n", "c\n"], { onCancel: () => (cancelled = true) }),
    ]);

    for await (const line of client.audit.exportLines()) {
      expect(line).toBe("a\n");
      break;
    }

    expect(cancelled).toBe(true);
  });

  it("accepts a content-type with a charset parameter", async () => {
    const { client } = clientFor([
      ndjson(["a\n"], { type: "Application/X-NDJSON; charset=utf-8" }),
    ]);

    expect(await collect(client.audit.exportLines())).toEqual(["a\n"]);
  });
});

// B59 (round 109): any of from, to, request_id or outcome marks the head filtered. The result
// carries the signed bounds, and requireUnfiltered refuses such an export as filtered_export.
const WINDOW = { from: "2026-11-01T00:00:00+00:00", to: "2026-11-11T03:30:00+00:00" };

function windowExport() {
  const made = signedExport(3, { filtered: true, filters: WINDOW });
  return { ...made, body: text(made.lines, made.head) };
}

describe("verifyExport of a window export (from and to bounds)", () => {
  it("verifies, reports filtered and returns the signed bounds", async () => {
    const { signer, body } = windowExport();

    const result = await verifyExport(body, signer.publicKey);

    expect(result).toMatchObject({ ok: true, reason: null, filtered: true, filters: WINDOW });
    expect(result.firstBreak).toBeNull();
  });

  it("has no filters for an unfiltered export", async () => {
    const { signer, lines, head } = signedExport(3);

    const result = await verifyExport(text(lines, head), signer.publicKey);

    expect(result).toMatchObject({ ok: true, filtered: false, filters: null });
  });

  it("refuses a window export with requireUnfiltered as filtered_export", async () => {
    const { signer, body } = windowExport();

    const result = await verifyExport(body, signer.publicKey, { requireUnfiltered: true });

    expect(result).toMatchObject({ ok: false, reason: "filtered_export", filtered: true, filters: WINDOW });
  });

  it("accepts an export marked unfiltered with requireUnfiltered", async () => {
    const { signer, lines, head } = signedExport(3, { unfiltered: true });

    const result = await verifyExport(text(lines, head), signer.publicKey, { requireUnfiltered: true });

    expect(result).toMatchObject({ ok: true, reason: null });
  });

  it("checks requireUnfiltered after the signature, the org and the content", async () => {
    const { signer, lines, head, body } = windowExport();

    const wrongKey = await verifyExport(body, newSigner().publicKey, { requireUnfiltered: true });
    const wrongOrg = await verifyExport(body, signer.publicKey, {
      requireUnfiltered: true,
      expectedOrgId: "org_other",
    });
    const cut = await verifyExport(text(lines.slice(0, 2), head), signer.publicKey, {
      requireUnfiltered: true,
    });

    expect(wrongKey.reason).toBe("key_mismatch");
    expect(wrongOrg.reason).toBe("expected_org_mismatch");
    expect(cut.reason).toBe("count_mismatch");
  });

  it("returns filters that cannot be changed", async () => {
    const { signer, body } = windowExport();

    const result = await verifyExport(body, signer.publicKey);

    expect(result.filters).toEqual(WINDOW);
    expect(Object.isFrozen(result.filters)).toBe(true);
  });

  it("client.audit.verifyExport passes requireUnfiltered through without a status request", async () => {
    const { client, requests } = clientFor([]);
    const { signer, body } = windowExport();

    const plain = await client.audit.verifyExport(body, signer.publicKey, { expectedOrgId: ORG });
    const strict = await client.audit.verifyExport(body, signer.publicKey, {
      expectedOrgId: ORG,
      requireUnfiltered: true,
    });

    expect(plain).toMatchObject({ ok: true, filters: WINDOW });
    expect(strict).toMatchObject({ ok: false, reason: "filtered_export" });
    expect(requests).toHaveLength(0);
  });
});

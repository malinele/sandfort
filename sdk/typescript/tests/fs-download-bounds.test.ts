import { describe, expect, it } from "vitest";
import {
  InvalidResponseError,
  NotFound,
  RequestAbortedError,
  SandfortClient,
  ValidationError,
  type Sandbox,
} from "../src/index.js";
import { ok, stub, type QueueItem } from "./helpers.js";

const OCTET = "application/octet-stream";

interface Probe {
  response: Response;
  cancelled: () => boolean;
  pulled: () => number;
}

/**
 * A 200 whose body sends the given chunks one per pull and records a cancel of its reader.
 * With `more` the body never ends by itself, like a file that is longer than what was read.
 */
function chunked(
  chunks: number[][],
  headers: Record<string, string> = {},
  more = false,
): Probe {
  let cancelled = false;
  let index = 0;
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      const next = chunks[index];
      index += 1;
      if (next === undefined) {
        if (!more) controller.close();
      } else controller.enqueue(new Uint8Array(next));
    },
    cancel() {
      cancelled = true;
    },
  });
  const response = new Response(stream, {
    status: 200,
    headers: { "content-type": OCTET, ...headers },
  });
  return { response, cancelled: () => cancelled, pulled: () => index };
}

async function sandboxWith(replies: QueueItem[]): Promise<Sandbox> {
  const { fetch } = stub([ok({ id: "sbx_1", name: "demo", state: "started" }), ...replies]);
  const client = new SandfortClient({ baseUrl: "http://sf.test", apiKey: "sf_key", fetch });
  return client.getSandbox("sbx_1");
}

async function collect(stream: AsyncIterable<Uint8Array>): Promise<number[][]> {
  const chunks: number[][] = [];
  for await (const chunk of stream) chunks.push(Array.from(chunk));
  return chunks;
}

describe("downloadFile maxBytes", () => {
  it("rejects a body that grows past maxBytes and cancels the reader", async () => {
    const probe = chunked([Array.from({ length: 20 }, () => 7)], {}, true);
    const sandbox = await sandboxWith([probe.response]);

    await expect(sandbox.fs.downloadFile("/w/big", { maxBytes: 10 })).rejects.toBeInstanceOf(
      InvalidResponseError,
    );
    expect(probe.cancelled()).toBe(true);
  });

  it("stops reading as soon as the running total passes the limit", async () => {
    const probe = chunked(Array.from({ length: 50 }, () => [1, 2, 3, 4]));
    const sandbox = await sandboxWith([probe.response]);

    await expect(sandbox.fs.downloadFile("/w/big", { maxBytes: 10 })).rejects.toBeInstanceOf(
      InvalidResponseError,
    );
    expect(probe.cancelled()).toBe(true);
    expect(probe.pulled()).toBeLessThan(10);
  });

  it("rejects on Content-Length alone, before reading the body", async () => {
    const probe = chunked([[1, 2, 3]], { "content-length": "20" }, true);
    const sandbox = await sandboxWith([probe.response]);

    await expect(sandbox.fs.downloadFile("/w/big", { maxBytes: 10 })).rejects.toBeInstanceOf(
      InvalidResponseError,
    );
    expect(probe.cancelled()).toBe(true);
    expect(probe.pulled()).toBeLessThanOrEqual(1);
  });

  it("names the request id of the response in the too-large error", async () => {
    const probe = chunked([[1, 2, 3]], { "content-length": "20", "x-request-id": "req_77" }, true);
    const sandbox = await sandboxWith([probe.response]);

    await expect(sandbox.fs.downloadFile("/w/big", { maxBytes: 10 })).rejects.toThrow(/req_77/);
  });

  it("returns a body that is exactly maxBytes long", async () => {
    const probe = chunked([[1, 2, 3, 4, 5], [6, 7, 8, 9, 10]]);
    const sandbox = await sandboxWith([probe.response]);

    const bytes = await sandbox.fs.downloadFile("/w/ok", { maxBytes: 10 });

    expect(Array.from(bytes)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
  });

  it("accepts a Content-Length of exactly maxBytes and returns the whole body", async () => {
    const probe = chunked([[1, 2, 3, 4, 5], [6, 7, 8, 9, 10]], { "content-length": "10" });
    const sandbox = await sandboxWith([probe.response]);

    const bytes = await sandbox.fs.downloadFile("/w/ok", { maxBytes: 10 });

    expect(Array.from(bytes)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
  });

  it("rejects a Content-Length one byte over maxBytes", async () => {
    const probe = chunked([[1, 2, 3]], { "content-length": "11" }, true);
    const sandbox = await sandboxWith([probe.response]);

    await expect(sandbox.fs.downloadFile("/w/big", { maxBytes: 10 })).rejects.toBeInstanceOf(
      InvalidResponseError,
    );
    expect(probe.cancelled()).toBe(true);
  });

  it("rejects a body one byte over maxBytes when no Content-Length is sent", async () => {
    const probe = chunked([[1, 2, 3, 4, 5], [6, 7, 8, 9, 10, 11]], {}, true);
    const sandbox = await sandboxWith([probe.response]);

    await expect(sandbox.fs.downloadFile("/w/big", { maxBytes: 10 })).rejects.toBeInstanceOf(
      InvalidResponseError,
    );
    expect(probe.cancelled()).toBe(true);
  });

  it("is unbounded when maxBytes is not given", async () => {
    const probe = chunked([[1, 2, 3], [4]]);
    const sandbox = await sandboxWith([probe.response]);

    expect(Array.from(await sandbox.fs.downloadFile("/w/ok"))).toEqual([1, 2, 3, 4]);
  });

  it.each([0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY])(
    "refuses maxBytes %s before sending anything",
    async (bad) => {
      const { fetch, requests } = stub([ok({ id: "sbx_1", name: "demo", state: "started" })]);
      const client = new SandfortClient({ baseUrl: "http://sf.test", apiKey: "sf_key", fetch });
      const sandbox = await client.getSandbox("sbx_1");

      await expect(sandbox.fs.downloadFile("/w/x", { maxBytes: bad })).rejects.toBeInstanceOf(
        ValidationError,
      );
      expect(requests).toHaveLength(1);
    },
  );
});

describe("downloadFileStream", () => {
  it("yields the chunks as they arrive", async () => {
    const probe = chunked([[1, 2], [3], [4, 5, 6]]);
    const sandbox = await sandboxWith([probe.response]);

    expect(await collect(sandbox.fs.downloadFileStream("/w/a.bin"))).toEqual([
      [1, 2],
      [3],
      [4, 5, 6],
    ]);
  });

  it("sends the request on the first read, not before", async () => {
    const { fetch, requests } = stub([
      ok({ id: "sbx_1", name: "demo", state: "started" }),
      chunked([[1]]).response,
    ]);
    const client = new SandfortClient({ baseUrl: "http://sf.test", apiKey: "sf_key", fetch });
    const sandbox = await client.getSandbox("sbx_1");

    const stream = sandbox.fs.downloadFileStream("/w/a.bin");
    expect(requests).toHaveLength(1);
    await collect(stream);

    expect(requests).toHaveLength(2);
    expect(requests[1]?.url).toBe(
      "http://sf.test/v1/sandboxes/sbx_1/toolbox/fs/download?path=%2Fw%2Fa.bin",
    );
  });

  it("cancels the reader when the consumer stops early", async () => {
    const probe = chunked([[1], [2], [3], [4]]);
    const sandbox = await sandboxWith([probe.response]);

    for await (const chunk of sandbox.fs.downloadFileStream("/w/a.bin")) {
      expect(Array.from(chunk)).toEqual([1]);
      break;
    }

    expect(probe.cancelled()).toBe(true);
  });

  it("rejects a directory, which the server streams as tar", async () => {
    const sandbox = await sandboxWith([
      new Response(new Uint8Array([0]), { status: 200, headers: { "content-type": "application/x-tar" } }),
    ]);

    await expect(collect(sandbox.fs.downloadFileStream("/w"))).rejects.toBeInstanceOf(
      InvalidResponseError,
    );
  });

  it("raises the typed error of an error reply", async () => {
    const body = { success: false, error: { code: "NOT_FOUND", message: "no such file" } };
    const sandbox = await sandboxWith([new Response(JSON.stringify(body), { status: 404 })]);

    await expect(collect(sandbox.fs.downloadFileStream("/nope"))).rejects.toBeInstanceOf(NotFound);
  });

  it("honours maxBytes on the stream", async () => {
    const probe = chunked([[1, 2, 3, 4, 5, 6], [7, 8, 9, 10, 11, 12]], {}, true);
    const sandbox = await sandboxWith([probe.response]);

    const read = collect(sandbox.fs.downloadFileStream("/w/a.bin", { maxBytes: 8 }));

    await expect(read).rejects.toBeInstanceOf(InvalidResponseError);
    expect(probe.cancelled()).toBe(true);
  });

  it("yields every chunk of a stream whose total is exactly maxBytes", async () => {
    const probe = chunked([[1, 2, 3, 4, 5, 6], [7, 8, 9, 10]]);
    const sandbox = await sandboxWith([probe.response]);

    const chunks = await collect(sandbox.fs.downloadFileStream("/w/a.bin", { maxBytes: 10 }));

    expect(chunks).toEqual([
      [1, 2, 3, 4, 5, 6],
      [7, 8, 9, 10],
    ]);
  });

  it("accepts a Content-Length of exactly maxBytes on the stream", async () => {
    const probe = chunked([[1, 2, 3, 4, 5], [6, 7, 8, 9, 10]], { "content-length": "10" });
    const sandbox = await sandboxWith([probe.response]);

    const chunks = await collect(sandbox.fs.downloadFileStream("/w/a.bin", { maxBytes: 10 }));

    expect(chunks).toEqual([
      [1, 2, 3, 4, 5],
      [6, 7, 8, 9, 10],
    ]);
  });

  it("rejects a stream one byte over maxBytes after the chunks that fit", async () => {
    const probe = chunked([[1, 2, 3, 4, 5, 6], [7, 8, 9, 10, 11]], {}, true);
    const sandbox = await sandboxWith([probe.response]);
    const seen: number[][] = [];

    const read = (async () => {
      for await (const chunk of sandbox.fs.downloadFileStream("/w/a.bin", { maxBytes: 10 })) {
        seen.push(Array.from(chunk));
      }
    })();

    await expect(read).rejects.toBeInstanceOf(InvalidResponseError);
    expect(seen).toEqual([[1, 2, 3, 4, 5, 6]]);
    expect(probe.cancelled()).toBe(true);
  });

  it("rejects a Content-Length over maxBytes before yielding any chunk, reader cancelled", async () => {
    // The first chunk (3 bytes) would fit under maxBytes, so only the up-front Content-Length
    // check can stop it from being yielded.
    const probe = chunked([[1, 2, 3], [4, 5, 6]], { "content-length": "20" }, true);
    const sandbox = await sandboxWith([probe.response]);
    const seen: number[][] = [];

    const read = (async () => {
      for await (const chunk of sandbox.fs.downloadFileStream("/w/a.bin", { maxBytes: 10 })) {
        seen.push(Array.from(chunk));
      }
    })();

    await expect(read).rejects.toBeInstanceOf(InvalidResponseError);
    expect(seen).toEqual([]);
    expect(probe.cancelled()).toBe(true);
  });

  it("maps an abort during the read to RequestAbortedError", async () => {
    const controller = new AbortController();
    const sandbox = await sandboxWith([
      (request) => {
        const stream = new ReadableStream<Uint8Array>({
          start(c) {
            c.enqueue(new Uint8Array([1]));
            request.signal?.addEventListener("abort", () => c.error(request.signal?.reason), {
              once: true,
            });
          },
        });
        return new Response(stream, { status: 200, headers: { "content-type": OCTET } });
      },
    ]);

    const read = collect(sandbox.fs.downloadFileStream("/w/a.bin", { signal: controller.signal }));
    setTimeout(() => controller.abort(), 10);

    await expect(read).rejects.toBeInstanceOf(RequestAbortedError);
  });
});

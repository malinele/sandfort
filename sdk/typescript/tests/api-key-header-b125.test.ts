import { inspect } from "node:util";
import { describe, expect, it } from "vitest";
import { SandfortClient, ValidationError } from "../src/index.js";
import { Transport } from "../src/transport.js";
import { BinaryChannel } from "../src/fs.js";
import { ok, stub } from "./helpers.js";

const BAD_KEYS = [
  "sf_abc–def",
  "sf_a b",
  "sf_a\tb",
  "sf_a\nb",
  "sf_a\u0000b",
  "sf_aé",
];

function messageOf(build: () => unknown): string {
  try {
    build();
  } catch (error) {
    expect(error).toBeInstanceOf(ValidationError);
    return (error as Error).message;
  }
  throw new Error("expected a throw");
}

describe("B125 apiKey header safety", () => {
  for (const key of BAD_KEYS) {
    it(`refuses ${JSON.stringify(key)} without echoing it`, () => {
      const { fetch } = stub([]);
      for (const build of [
        () => new Transport({ baseUrl: "http://x", apiKey: key, fetch }),
        () => new BinaryChannel({ baseUrl: "http://x", apiKey: key, fetch }),
      ]) {
        const message = messageOf(build);
        expect(message).not.toContain(key);
        expect(message).not.toContain("sf_");
      }
    });
  }

  it("trims surrounding whitespace and sends the trimmed header", async () => {
    const { fetch, requests } = stub([ok({ a: 1 })]);
    const transport = new Transport({
      baseUrl: "http://x",
      apiKey: " sf_key\n",
      fetch,
    });
    await transport.request("GET", "/v1/x");
    expect(requests[0]?.headers.get("authorization")).toBe("Bearer sf_key");
  });

  it("sends a plain key on request, openStream and a binary send", async () => {
    const sse = () =>
      new Response("", {
        status: 200,
        headers: { "content-type": "text/event-stream" },
      });
    const { fetch, requests } = stub([
      ok({}),
      sse,
      () => new Response("x", { status: 200 }),
    ]);
    const options = { baseUrl: "http://x", apiKey: "sf_abc-def", fetch };
    await new Transport(options).request("GET", "/v1/x");
    await new Transport(options).openStream("GET", "/v1/s");
    await new BinaryChannel(options).send(
      "GET",
      "/v1/b",
      { accept: "application/octet-stream", query: {} },
      async (r) => r.status,
    );
    for (const r of requests)
      expect(r.headers.get("authorization")).toBe("Bearer sf_abc-def");
    expect(requests).toHaveLength(3);
  });

  it("still refuses empty and blank keys", () => {
    const { fetch } = stub([]);
    for (const key of ["", "   "]) {
      expect(
        () => new Transport({ baseUrl: "http://x", apiKey: key, fetch }),
      ).toThrow(ValidationError);
      expect(
        () => new BinaryChannel({ baseUrl: "http://x", apiKey: key, fetch }),
      ).toThrow(ValidationError);
    }
  });

  it("trims the same whitespace as the Python SDK (str.strip)", async () => {
    const { fetch, requests } = stub([ok({}), ok({})]);
    // Python strips U+001F, JS trim() does not.
    await new Transport({
      baseUrl: "http://x",
      apiKey: "sf_key\u001f",
      fetch,
    }).request("GET", "/v1/x");
    expect(requests[0]?.headers.get("authorization")).toBe("Bearer sf_key");
    // JS trim() strips U+FEFF, Python strip() keeps it, so the key is refused.
    expect(
      () =>
        new Transport({ baseUrl: "http://x", apiKey: "\uFEFFsf_key", fetch }),
    ).toThrow(ValidationError);
  });

  it("trims every character Python's str.strip removes, at both ends", async () => {
    const stripped = [
      "\t",
      "\n",
      "\v",
      "\f",
      "\r",
      "\u001c",
      "\u001d",
      "\u001e",
      "\u001f",
      " ",
      "\u0085",
      "\u00a0",
      "\u1680",
      "\u2000",
      "\u2001",
      "\u2002",
      "\u2003",
      "\u2004",
      "\u2005",
      "\u2006",
      "\u2007",
      "\u2008",
      "\u2009",
      "\u200a",
      "\u2028",
      "\u2029",
      "\u202f",
      "\u205f",
      "\u3000",
    ];
    const { fetch, requests } = stub(stripped.map(() => ok({})));
    for (const ch of stripped) {
      await new Transport({
        baseUrl: "http://x",
        apiKey: `${ch}sf_key${ch}`,
        fetch,
      }).request("GET", "/v1/x");
    }
    expect(requests).toHaveLength(stripped.length);
    for (const r of requests)
      expect(r.headers.get("authorization")).toBe("Bearer sf_key");
  });

  it("refuses DEL (U+007F) inside or at the edge of a key, and does not trim it", () => {
    const { fetch } = stub([]);
    for (const key of ["sf_a\u007fb", "sf_key\u007f", "\u007fsf_key"]) {
      for (const build of [
        () => new Transport({ baseUrl: "http://x", apiKey: key, fetch }),
        () => new BinaryChannel({ baseUrl: "http://x", apiKey: key, fetch }),
      ]) {
        expect(messageOf(build)).toContain("apiKey is malformed");
      }
    }
  });

  it("refuses a non-string apiKey with a ValidationError, not a TypeError", () => {
    const { fetch } = stub([]);
    for (const key of [undefined, null, 42, {}]) {
      for (const build of [
        () =>
          new Transport({
            baseUrl: "http://x",
            apiKey: key as unknown as string,
            fetch,
          }),
        () =>
          new BinaryChannel({
            baseUrl: "http://x",
            apiKey: key as unknown as string,
            fetch,
          }),
      ]) {
        expect(messageOf(build)).toContain("apiKey must be a string");
      }
    }
  });

  it("does not expose the key through inspect or JSON of a client", () => {
    const secret = "sf_SECRETVALUE123";
    const { fetch } = stub([]);
    const client = new SandfortClient({
      baseUrl: "http://x",
      apiKey: secret,
      fetch,
    });
    expect(inspect(client, { depth: 10, showHidden: true })).not.toContain(
      secret,
    );
    expect(JSON.stringify(client)).not.toContain(secret);
  });
});

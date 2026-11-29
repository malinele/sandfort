import { describe, expect, it } from "vitest";
import { InvalidResponseError } from "../src/index.js";
import { at, clientFor, ok, sandboxPayload } from "./helpers.js";

const RULE = { host: "api.example.com", methods: ["GET"], pathPrefixes: ["/v1/"] };
const WIRE = { host: "api.example.com", methods: ["GET"], path_prefixes: ["/v1/"] };

function sent(requests: Parameters<typeof at>[0]): Record<string, unknown> {
  return JSON.parse(at(requests, 0).body ?? "null") as Record<string, unknown>;
}

describe("egressTls (credential injection phase 1a)", () => {
  it("sends the rules on create next to the allowlist and leaves the field out when unset", async () => {
    const withRules = clientFor([ok(sandboxPayload())]);
    await withRules.client.createSandbox({ egressAllowlist: ["api.example.com"], egressTls: [RULE] });
    expect(sent(withRules.requests)["egress_tls"]).toEqual([WIRE]);

    const without = clientFor([ok(sandboxPayload())]);
    await without.client.createSandbox({});
    expect(sent(without.requests)).not.toHaveProperty("egress_tls");

    const empty = clientFor([ok(sandboxPayload())]);
    await empty.client.createSandbox({ egressAllowlist: [], egressTls: [] });
    expect(sent(empty.requests)["egress_tls"]).toEqual([]);
  });

  it("sends only the rule fields that were set", async () => {
    const { client, requests } = clientFor([ok(sandboxPayload())]);
    await client.createSandbox({
      egressAllowlist: ["a.example"],
      egressTls: [{ host: "a.example", methods: null }],
    });
    expect(sent(requests)["egress_tls"]).toEqual([{ host: "a.example" }]);
  });

  it("updates the rules with PATCH and counts egressTls as a field", async () => {
    const { client, requests } = clientFor([ok(sandboxPayload())]);
    await client.updateSandbox("sbx_1", { egressTls: [] });
    expect(at(requests, 0).method).toBe("PATCH");
    expect(sent(requests)).toEqual({ egress_tls: [] });

    await expect(client.updateSandbox("sbx_1", {})).rejects.toThrow(/egressTls/);
  });

  it("reads the rules back, null for a sandbox without the mode, absent when the server omits it", async () => {
    const full = clientFor([ok(sandboxPayload("started", { egress_tls: [WIRE] }))]);
    expect((await full.client.getSandbox("sbx_1")).egressTls).toEqual([
      { host: "api.example.com", methods: ["GET"], pathPrefixes: ["/v1/"] },
    ]);
    const plain = clientFor([ok(sandboxPayload("started", { egress_tls: [{ host: "a.example" }] }))]);
    expect((await plain.client.getSandbox("sbx_1")).egressTls).toEqual([
      { host: "a.example", methods: null, pathPrefixes: null },
    ]);
    const none = clientFor([ok(sandboxPayload("started", { egress_tls: null }))]);
    expect((await none.client.getSandbox("sbx_1")).egressTls).toBeNull();
    const old = clientFor([ok(sandboxPayload())]);
    expect((await old.client.getSandbox("sbx_1")).egressTls).toBeUndefined();
  });

  it("refuses a malformed egress_tls in a response", async () => {
    for (const bad of ["x", {}, [1], [{ host: 1 }], [{ host: "a", methods: "GET" }]]) {
      const { client } = clientFor([ok(sandboxPayload("started", { egress_tls: bad }))]);
      await expect(client.getSandbox("sbx_1")).rejects.toBeInstanceOf(InvalidResponseError);
    }
  });
});

import { InvalidResponseError } from "./errors.js";

/**
 * One terminated host of `egressTls` (docs/credential-injection-design.md 4.4). `host` must equal
 * a plain host name entry of `egressAllowlist`, never a leading-dot domain or a CIDR range.
 * `methods` are upper-case HTTP verbs and `pathPrefixes` start with `/`. Left out or `null`
 * means no narrowing. The server validates every value. No proxy terminates TLS yet, so every
 * current proxy refuses the traffic of a sandbox created with `egressTls`.
 */
export interface EgressTlsRule {
  host: string;
  methods?: readonly string[] | null | undefined;
  pathPrefixes?: readonly string[] | null | undefined;
}

/** The request list of `rules`; a field left out or `null` is not sent. */
export function egressTlsPayload(rules: readonly EgressTlsRule[]): Record<string, unknown>[] {
  if (!Array.isArray(rules)) throw new TypeError("egressTls must be an array of rules");
  return rules.map((rule) => {
    const body: Record<string, unknown> = { host: rule.host };
    if (rule.methods != null) body["methods"] = [...rule.methods];
    if (rule.pathPrefixes != null) body["path_prefixes"] = [...rule.pathPrefixes];
    return body;
  });
}

function stringsOrNull(value: unknown, what: string): readonly string[] | null {
  if (value === undefined || value === null) return null;
  if (!Array.isArray(value) || !value.every((item) => typeof item === "string")) {
    throw new InvalidResponseError(`expected a list of strings for '${what}'`);
  }
  return value as string[];
}

/** The rules of a response field; `null` (a sandbox without the mode) and a missing field stay as they are. */
export function egressTlsFromPayload(value: unknown): readonly EgressTlsRule[] | null | undefined {
  if (value === undefined) return undefined;
  if (value === null) return null;
  if (!Array.isArray(value)) throw new InvalidResponseError("expected a list for 'egress_tls'");
  return value.map((item): EgressTlsRule => {
    if (typeof item !== "object" || item === null || typeof item.host !== "string") {
      throw new InvalidResponseError("expected an object with a string host in 'egress_tls'");
    }
    return {
      host: item.host,
      methods: stringsOrNull(item.methods, "egress_tls methods"),
      pathPrefixes: stringsOrNull(item.path_prefixes, "egress_tls path_prefixes"),
    };
  });
}

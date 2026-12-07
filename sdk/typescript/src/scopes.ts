/**
 * The API key scopes the server grants (B82), in the server's order. `Scope` is for type
 * checkers only: the calls that take scopes still accept plain strings, so a scope added by a
 * newer server keeps working. `tests/test_sdk_scope_parity_b82.py` keeps this list equal to the
 * server's catalog, the CLI's known scopes and the Python `ALL_SCOPES`.
 */
export const SCOPES = [
  "org:read",
  "sandboxes:read",
  "sandboxes:write",
  "toolbox:use",
  "snapshots:read",
  "snapshots:write",
  "volumes:read",
  "volumes:write",
  "api_keys:admin",
  "webhooks:write",
  "usage:read",
  "audit:read",
] as const;

export type Scope = (typeof SCOPES)[number];

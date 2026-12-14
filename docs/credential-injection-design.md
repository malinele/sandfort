# Credential injection at the egress proxy (design, backlog B13)

Status: design, written 2026-11-29. Phase 1a (the API shape of section 4.4) shipped in round 108,
except the CLI flag (see the note under phase 1a in section 11). Phase 1c landed in round 114 (the sub-phase labels are
listed in section 11): the per-sandbox CA module `src/sandfort/egress/tls_ca.py`, pure functions that nothing calls yet.
Phase 1d landed in round 114: the proxy reads the v2 policy route and refuses every `egress_tls`
host with 403 until phase 1f, and admits the plain hosts of the allowlist again. No proxy
terminates TLS yet.

Round 115 (2026-12-01 and 2026-12-02, in every release since `v0.1.0-beta.97` of 2026-12-07):
phases 1b and 1e landed. `SANDFORT_EGRESS_TLS_SECRET` is parsed in
`src/sandfort/egress/tls_secret.py`, a create with `egress_tls` and no secret, or in jobs mode, is
refused with 409 (`src/sandfort/services/sandbox_create_rules.py`), and an inline create or reset
installs the per-sandbox CA and the six trust variables between `driver.create` and `driver.start`
(`src/sandfort/services/egress_trust.py`, `src/sandfort/egress/trust_bundle.py`). Phases 1f and 1g
landed in round 115 too: the TLS bridge (`src/sandfort/egress/tls_bridge.py`) and its HTTP layer
(`src/sandfort/egress/http_bridge.py`, `src/sandfort/egress/http_forward.py`,
`src/sandfort/egress/http_rules.py`). Termination is on only when `SANDFORT_EGRESS_TLS_SECRET` is
set on the proxy, and `docs/operations.md` says not to set it there until phase 1h. The hosted
beta does not set it, so its proxy does not terminate TLS, and there an `egress_tls` host keeps the
round 114 403. Round 116 (in the same releases) added the CLI flag `--egress-tls-host` of phase 1a and the
counter `sandfort_egress_http_denied_total` for requests refused inside a terminated tunnel. Phase
1h (the live check, the secret on the beta proxy and the text rewording) is pending. Phases 3 to 5
(bindings, git, docs and live check per tier) have not started. Every statement about today's
Sandfort names a file. Everything else is a proposal. Backlog item: B13.

## 1. Problem

Any credential a caller hands to a sandbox is disclosed to the code running there.

- Git tokens. A credentialed clone, push or pull writes a `sh` askpass helper holding the token as
  a literal (`src/sandfort/toolbox/git_credentials.py:132-147`) under `/tmp/.sandfort-git` in the
  sandbox (`git_credentials.py:46`). Any process there can read it during the operation
  (`git_credentials.py:19-22`), code can replace `git` or wait for the next call
  (`docs/security.md:249-254`), and a snapshot taken during the call holds it (`:261-279`).
- The proxy credential. An allowlisted sandbox gets `http_proxy` and `https_proxy` set to
  `http://<sandbox_id>:<token>@<proxy>` (`src/sandfort/egress/env.py:56-58`), visible to its code
  (`docs/isolation-tiers.md:343-344`).
- Tokens a caller puts in `env` at create. They are plain environment values inside the container.
- Today there is no credential injection, no placeholders and no vault integration (`docs/security.md`,
  Git credentials).

Why the current proxy cannot fix this. The egress proxy accepts only `CONNECT` and answers any
other method with 405 (`src/sandfort/egress/proxy.py:282-283`). After admission it writes
`200 Connection Established` (`after_admission.py:80`) and then relays opaque bytes both ways
(`after_admission.py:82`, `src/sandfort/egress/relay.py:142`). The request parser keeps only the method,
the target and `Proxy-Authorization` and discards every other header (`relay.py:54-58`,
`relay.py:70-82`). Inside the tunnel the client speaks TLS to the destination, so the proxy never
sees a request header it could rewrite. Egress v2 lists "No TLS interception and no packet or
content inspection" as a non-goal (`docs/egress-v2-design.md:69-71`). This design reverses that
non-goal for an opt-in mode only.

## 2. Threat model

- Code in the sandbox is untrusted. It sees every byte handed to the sandbox: env, files, argv,
  stdin of execs, helper scripts, and anything the toolbox writes there.
- It can read the proxy variables, open its own connections, send any SNI and `Host`, craft
  malformed HTTP, replace binaries such as `git`, and keep running between toolbox calls.
- It cannot read the proxy process, the api process or the database. A kernel or runtime escape is
  out of scope here and is already in scope for the host (`docs/security.md` section 1).
- Other sandboxes are untrusted too. Sandboxes on `sf-egress-net` cannot reach each other
  (`src/sandfort/drivers/docker/networks.py:19-22`, same `icc=false` bridge as `sf-net`), but a
  proxy credential can leak through a snapshot, an export or a tool output.
- The operator and holders of the egress secrets are trusted (egress v2 design §11, item 8).

## 3. Goals and non-goals

Goals:

1. Sandfort never hands the real value of a bound credential to the sandbox. The sandbox holds a
   placeholder. An in-scope upstream that reflects the value can still return it (section 7).
2. The proxy puts the real value into a request only when the destination matches the binding's
   scope: host, and optionally HTTP method and path prefix.
3. Method and path rules for allowlisted hosts, in the same mode, also without credentials.
4. Opt-in per host (section 4.4). Destinations without a TLS rule keep today's opaque tunnel.
5. Git credentials move to bindings on sandboxes that use this mode.
6. No new audit row per request. No secret, placeholder, path or host name in a log line or a
   metric label.

Non-goals:

- Hiding the proxy credential itself (section 13, question 2).
- Open-network sandboxes. Their traffic does not pass the proxy (`docs/security.md:190`), so
  they keep the askpass helper and the current warnings.
- Non-HTTP protocols (SSH keys, database passwords, SMTP). They stay disclosed if handed over.
- Body inspection, data-loss prevention, request rewriting beyond the credential swap.
- Stopping misuse inside the scope. Code that holds a placeholder can still make any request the
  scope admits for as long as the binding lives. This design keeps the value from leaving the
  proxy. It does not decide which in-scope requests are wanted.
- An org-wide vault with credentials reused across sandboxes (section 9).

## 4. TLS-terminating egress mode

### 4.1 Where termination happens

A host listed in the sandbox's `egress_tls` field (section 4.4) is terminated. Every other
allowlist entry keeps today's opaque tunnel. For a `CONNECT` to a terminated host, the proxy answers
200 as today, then runs a TLS server handshake on the client stream with a leaf certificate for the
CONNECT host, signed by the sandbox's CA. It opens its own TLS connection to the pinned upstream
address (`src/sandfort/egress/upstream.py:79`, `open_pinned`), with SNI set to the CONNECT host and
the certificate verified against the proxy host's system roots, never against anything the sandbox
supplies. Then it reads HTTP/1.1 requests one at a time, checks each against the entry's rules,
swaps a placeholder if a binding applies, and forwards it.

Consistency checks on every terminated request: the client SNI must equal the CONNECT host, the
`Host` header must equal it too, and an absolute-form request target must name the same authority.
A mismatch is a 403 and the connection closes. For terminated hosts this closes the name versus TLS
gap that `docs/egress-v2-design.md` section 4.7 leaves open for tunnels.

HTTP parsing uses a strict parser, `h11`, a direct dependency since round 115 (`h11>=0.16,<1` in
`pyproject.toml`, pinned by `tests/test_h11_bound_b13.py`). h11 0.16 hands a request with both
`Content-Length` and `Transfer-Encoding` to the bridge, so Sandfort refuses it itself with 400
(`REASON_FRAMING` in `src/sandfort/egress/http_rules.py`). h11 refuses differing `Content-Length`
values (400) and a request head still arriving past `MAX_REQUEST_HEAD_BYTES` (16 KiB, 431). A
complete head over the limit is refused by the bridge's own `head_size` check with 431
(`src/sandfort/egress/http_bridge.py`). h11 merges a repeated equal `Content-Length` into one and unfolds obsolete
line folding, so those two are neutralized rather than refused: the proxy re-serializes each
request upstream with one length and unfolded values instead of forwarding raw bytes.

### 4.2 The per-sandbox CA

- Key derivation. An ECDSA P-256 key derived with HKDF-SHA256 from a new setting
  `SANDFORT_EGRESS_TLS_SECRET`, with the sandbox id and the credential epoch
  (`egress_credential_epoch`, `src/sandfort/db/models/sandboxes.py:103`) in the info string, then
  `cryptography`'s `ec.derive_private_key` (loaded today, `src/sandfort/webhooks/secret_box.py:13`).
- Where the key lives. Nowhere at rest. The api derives it to sign the CA certificate at create or
  reset and drops it. The proxy derives it in memory on the first terminated tunnel and keeps it in
  a bounded cache. Never in the database, an audit row, a log, the sandbox, a snapshot or an export.
- Deterministic names. Subject, serial and key identifiers come from the sandbox id and epoch, so
  the proxy issues leaves that chain to the api's certificate without reading it.
- Lifetime. The CA certificate is valid until the egress token lifetime
  (`src/sandfort/egress/tokens.py:96-103`). A reset increments the epoch and so changes the CA
  (`docs/egress-v2-design.md` section 3.2). After delete the policy route returns `found: false`
  and the proxy refuses the sandbox (section 3.6 there). Leaves live 24 hours, cached per host.
- Constraints. `basicConstraints CA:true, pathlen:0` and `keyUsage keyCertSign` only. Name
  constraints are open (section 13, question 4).
- Why derived. Proxies on several nodes and the api must agree on one key without a new storage
  path or push channel, which egress v2 rules out (`docs/egress-v2-design.md:79-80`). As with
  `SANDFORT_EGRESS_SECRET`, a holder of the TLS secret can impersonate any destination to any
  sandbox in this mode, so it stays off sandbox workloads (section 11, item 8 there).

### 4.3 How the CA reaches the sandbox trust store, per tier

The mechanism is the same on `container`, `gvisor` and `microvm`, because it uses only the
container's root filesystem and env, which the Docker driver handles alike for all three:

1. At create with `egress_tls`, the api adds six trust variables to the env, next to the proxy
   variables (`src/sandfort/services/sandbox_create_rules.py:203-219`): `SSL_CERT_FILE`,
   `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `PIP_CERT` and `GIT_SSL_CAINFO` pointing to
   `/etc/sandfort/ca-bundle.pem`, and `NODE_EXTRA_CA_CERTS` pointing to
   `/etc/sandfort/egress-ca.pem`. Such a create that also sets one of these names in `env` is
   refused with 422, not overridden in silence. A caller that needs a private CA puts it in the
   image's system store, which step 2 copies.
2. After `driver.create` and before `driver.start` (create does not start the container,
   `src/sandfort/drivers/docker/driver.py:121-122`), the service reads the image's own system
   bundle with the existing `get_archive` (`src/sandfort/drivers/base.py:201`) from the first path
   that exists (`/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`,
   `/etc/ssl/cert.pem`), appends the sandbox CA and writes both files with `put_archive`
   (`base.py:197`). So passthrough destinations keep the image's trust, a private CA included.
   No `certifi` copy is used (the server does not declare it in `pyproject.toml`). An image
   without any of these files cannot use the mode: the sandbox ends in `error` with a new error
   code. Reset writes both files again with the new epoch.
3. No driver protocol changes. `SandboxSpec` keeps its fields (`base.py:61-73`). No host mount.

To verify per tier in phase 1, not assume: that `get_archive` and `put_archive` on a created, not
started container work under runsc and under Kata, where the guest reads the root filesystem
through Kata's shared filesystem. The image's system store itself is not changed, so tools that
read only that store fail on terminated hosts (section 7, question 7).

Snapshots. A commit keeps every key the sandbox added, with an empty value
(`src/sandfort/drivers/docker/commit_env.py:1-9` and `:29-38`). For
the six trust keys empty is not unset: OpenSSL-based clients and git can take the empty path and
lose their default store, so a child created without `egress_tls`, open-network ones included,
could fail TLS everywhere. Handling: for a trust key the container added, `commit_env` stores the
platform path instead of an empty value (a driver constant kept equal to the egress list by a
test). The committed files hold only certificates, the source image's system bundle plus the
source CA. Only a holder of `SANDFORT_EGRESS_TLS_SECRET` can sign with that stale CA, and the proxy
uses it only for tunnels authenticated as the source sandbox, whose proxy variables the commit
blanks. A child created with `egress_tls` rewrites the env and both files with its own CA.

### 4.4 API shape

`egress_allowlist` stays a list of strings everywhere (`src/sandfort/api/schemas/sandboxes.py:181`,
`docs/egress-v2-design.md:124`), so existing clients do not change. One new optional field:

- `egress_tls`: a list of `{host, methods?, path_prefixes?}` on create, `PATCH` and the response.
  Each `host` must equal a host-form allowlist entry. Domain and CIDR forms get 422, because the
  leaf and the bindings need one name. Omitted or null keeps today's behavior and response values.
- Only a sandbox created with `egress_tls` (an empty list is allowed) gets the trust env and files
  of 4.3. A `PATCH` setting it on any other sandbox gets 409, because env cannot be added after
  create (`docs/egress-v2-design.md:98`). Legacy generation 0 sandboxes are refused as today.
- Storage: a nullable JSON column beside `egress_allowlist` (`src/sandfort/db/models/sandboxes.py`
  line 89) under the same `egress_policy_generation`. The v1 token claims keep the strings only
  (`src/sandfort/egress/tokens.py:51-55`). TLS rules travel only in the v2 policy record (5.3),
  which replaces `rules: tuple[str, ...]` (`policy_wire.py:189`). The v1 route answers an
  `egress_tls` sandbox with no rules, so a proxy without v2 refuses its traffic, never relays it.
- Clients: the regenerated `openapi/sandfort.v1.json` only adds fields. The Python SDK gets
  `egress_tls` on create and update, the TS SDK `egressTls` next to `egressAllowlist`
  (`sdk/typescript/src/models.ts:41`), the CLI a repeatable `--egress-tls-host`, and the MCP create
  tool `egress_tls_hosts` next to `egress_allowlist` (`mcp_server/sandfort_mcp.py:118`). Method and
  path rules are API and SDK only.

## 5. Placeholders and endpoint-scoped bindings

### 5.1 Shape

A binding belongs to one sandbox. It has an id, the real value, a placeholder, a scope and an
injection form.

- Placeholder: `sfph_` plus 32 random base64url characters, generated by the server, unique per
  binding. The prefix lets the proxy find it cheaply.
- Scope: a host that must also be listed in `egress_tls` (section 4.4), plus optional `methods`
  (exact verbs) and `path_prefixes`. Prefixes, not patterns, as egress v2 rules out globs and
  regexes (`docs/egress-v2-design.md:73`).
- Injection form, one of: a header value (`Authorization: Bearer <placeholder>`, or a named header
  such as `X-Api-Key`), or the password of HTTP Basic auth. Query strings and bodies are never
  rewritten.

### 5.2 API sketch

`credential_bindings` on create: a list of `{env, value, host, methods?, path_prefixes?, header?,
form}`. The server stores the value, writes the placeholder into the named env variable and never
returns the value again. `PATCH` on a binding replaces the value (rotation) or narrows the scope
without changing the placeholder, so no restart is needed. `DELETE` removes it. Env names cannot be
added after create, because a start reuses the container env (`docs/egress-v2-design.md:98`).
Binding names, hosts and rules appear in responses. Values never do.

### 5.3 Storage and transport

- At rest the value is sealed with a new Fernet key `SANDFORT_CREDENTIAL_BINDING_KEY`, built like
  `SecretBox` (`src/sandfort/webhooks/secret_box.py`). Without the key a create with bindings gets
  409, like an allowlisted create without the egress secret (`docs/security.md:173-174`).
- To the proxy the binding travels on the policy route (`POST /internal/egress/v1/policies`,
  `src/sandfort/egress/policy_wire.py:24`). Today a record carries only `found`, `generation`,
  `epoch` and string rules (`policy_wire.py:183-217`). A v2 record adds structured rules and a
  `bindings` list whose values are encrypted with AES-GCM under a key derived from
  `SANDFORT_EGRESS_TLS_SECRET`, with the sandbox id and binding id as associated data. The existing
  MAC stays (`policy_wire.py:113`). The channel is plain HTTP on the private network today, so
  encryption of the value is required, not optional.
- The proxy keeps decrypted values only in memory, in the policy cache, under the propagation
  bound of rules (`docs/egress-v2-design.md` section 5.3). An unknown placeholder triggers one
  immediate lookup, rate limited per sandbox, so a fresh binding does not wait for the cache.

### 5.4 Swap rules in the proxy

For each terminated request:

1. Find `sfph_` tokens in the header values of the configured forms. None found: forward unchanged.
2. Each placeholder must belong to a binding of the same sandbox as the proxy credential. A
   placeholder of another sandbox, an expired binding or an unknown value: 403, not forwarded.
3. The request host, method and normalized path must match the binding scope. Otherwise 403, not
   forwarded. The real value never reaches a host the proxy has not verified by TLS, and a
   TLS termination never applies to plain HTTP, so a binding is never swapped on port 80.
4. Replace the placeholder with the value, forward, and remove the value from response headers
   before they reach the sandbox. Response bodies are not scanned (section 7).
5. The proxy does not follow redirects. A redirect to another host opens a new CONNECT, where step 3
   applies again.

Source binding. In this mode a leaked proxy credential plus a placeholder would let another
sandbox use the binding. Before bindings ship, the proxy must also require that the connection's
source address is the sandbox's own address on `sf-egress-net`. How the proxy learns that address
is open (section 13, question 2).

## 6. HTTP method and path rules

The entries of `egress_tls` accept `methods` and `path_prefixes` without any binding. A request
outside them is answered 403 by the proxy and not forwarded. `TRACE` and `TRACK` get 403 on every
terminated tunnel whatever the rules say, because they reflect request headers, a swapped value
included, back to the sandbox. Path matching works on a normalized path: percent-decoding once,
refusing `%2F`, `%5C`, `%00` and dot segments after decoding, refusing `;` parameters, and
comparing case-sensitively. The query string is not matched. `CONNECT` inside a terminated tunnel,
`Upgrade` and `Expect: 100-continue` are refused in phase 2. WebSockets are phase 5 at the earliest.

## 7. What breaks on terminated hosts

Passthrough entries keep the opaque tunnel, but once a sandbox has `egress_tls` its six trust
variables (4.3) apply to every destination. They point to a bundle copied from the image's system
store at create, so a CA added to that store later is not in it until a reset, and user values for
these names are refused. On terminated hosts:

- Clients that pin a certificate or public key, or ship their own trust store and ignore the env
  variables of section 4.3 (Java keystores, some language runtimes and vendored CLIs), fail the
  handshake. The phase 1 test matrix records which clients work.
- HTTP/2 is not offered. The proxy advertises only `http/1.1` in ALPN. Clients that require HTTP/2,
  such as gRPC, fail. Clients that fall back keep working.
- WebSockets and other `Upgrade` uses fail until phase 5.
- Non-HTTP protocols over TLS (IMAPS, database TLS, MQTT over TLS) fail. Keep such hosts on
  passthrough.
- Client certificates (mutual TLS to the destination) cannot pass through termination.
- An upstream that echoes the credential in a response body, for example in an error message,
  hands the value to the sandbox. Only response headers are scrubbed. `TRACE` and `TRACK` are
  refused (section 6). Other reflection is not detected.
- Cost: two TLS sessions and HTTP parsing per terminated tunnel. Phase 1 measures it with
  `examples/benchmark.py` style runs before any number is written down.

## 8. Git credentials

Today: per call, the caller sends `credential` (`src/sandfort/api/schemas/toolbox_git.py:19`), the
git service wraps the one git exec in `ephemeral_askpass` (`src/sandfort/toolbox/git.py:360`), and
the helper answers only password prompts for the remote's host and path (`git_credentials.py`, path-bound since round 113).

Proposed, for an allowlisted sandbox whose remote host is listed in `egress_tls`:

1. The git service creates a short-lived binding in its own committed transaction before the exec
   (intent-then-act, no driver call inside an open transaction). Scope: the remote host, the
   repository path prefix from `remote_url`, and the smart HTTP endpoints of the action only:
   `GET .../info/refs` and `POST .../git-upload-pack` for clone and pull, plus
   `POST .../git-receive-pack` for push. Form: Basic auth password.
2. The askpass helper answers with the placeholder instead of the token, and
   `-c http.sslCAInfo=/etc/sandfort/ca-bundle.pem` joins the overrides (`git.py:150`). Git uses
   the `https_proxy` variable already in the env (`env.py:56-58`).
3. The binding is deleted in a `finally` step, like the helper today (`git_credentials.py:229-234`),
   and carries an expiry of the call timeout plus a margin, which the proxy enforces as well.

Effects, within the limits of section 3: a helper read during the call, a replaced `git` or a
snapshot taken during the call yields only the placeholder, which works only from this sandbox,
only for that repository path and action, and only until the binding is deleted. A pull-only call
cannot push. For every other sandbox, including open-network ones, the askpass helper and the
warnings in `docs/security.md:245-283` stay as they are.

## 9. Does this replace the parked R1 credential broker

Yes, for credentials used over HTTP(S) from an allowlisted sandbox. R1 exists only as one line,
"A / R1 kredencijal broker", parked because the client ranked it last (ICE 1.6), large effort and a
new security surface (the December 2026 plan and the backlog). No R1
design text exists. Phases 3 and 4 here are a broker in the narrow sense: the server holds a
credential, never returns it and releases it only to a scoped destination. So R1 should be marked
SUPERSEDED by B13 in the plan and the backlog. Not covered: per-org credentials reused across sandboxes,
non-HTTP credentials and open-network sandboxes, a new item only if a client asks. The reason R1
was parked holds for phases 3 and 4 too (a stored secret, unproven demand), see question 1.

## 10. Audit, metrics and logs

- Audit. Binding create, rotate, narrow and delete are API mutations with audit rows
  (`sandbox.credential_bound`, `sandbox.credential_rotated`, `sandbox.credential_unbound`) holding
  binding id, env name, host and rules, never the value or placeholder. Git's temporary bindings
  ride on the existing git audit row (`src/sandfort/toolbox/git.py:409-416`), which gains the
  binding id. Swaps and method or path refusals write no audit row
  (`docs/egress-v2-design.md:82-83`, section 10.1). A per-sandbox summary of decisions is B5.
- Metrics. New reason classes on the decision counter (`src/sandfort/egress/metrics.py:37`):
  `tls_handshake`, `upstream_tls`, `http_malformed`, `http_method`, `http_path`, `name_mismatch`,
  `binding_scope`, plus `sandfort_egress_http_requests_total` (`decision`, `reason_class`) and
  `sandfort_egress_injections_total` (`result`). Labels come from constants (`metrics.py:5-8`).
- Logs. A refusal logs sandbox id, method, rule index and reason, never the path, query, a header
  value, a placeholder or a value. Host names follow the redaction rule (`after_admission.py:85-89`).

## 11. Phased delivery

Each phase is a narrow `cco run` contract, test first. Docker-marked tests stay skippable.

Phase 0. Make room. `src/sandfort/egress/proxy.py` has 398 lines, so the after-admission path moves
to a new module before anything is added. No behavior change. Tests: the existing proxy suite
passes unchanged, and a pin test keeps `proxy.py` under 400 lines.

Phase 1a. API shape of 4.4: column, schema, v1 and v2 policy records, OpenAPI, SDKs, CLI, MCP.
Tests: string-only creates and `PATCH`es and their responses are unchanged, a host not in the
allowlist or a domain or CIDR host gets 422, `PATCH` on a sandbox created without `egress_tls` gets
409, the v1 route returns an empty rule list for an `egress_tls` sandbox, the OpenAPI diff only
adds, and Python SDK, TS SDK and MCP round trips carry the field.

Shipped in round 108: the `egress_tls` column (migration 0029), create, `PATCH` and the response
field, the v1 policy record with no rules for such a sandbox, a v2 route `POST
/internal/egress/v2/policies` whose records carry the allowlist in `rules` and the TLS rules in
`tls` (the request MAC covers the path, so a v1 header does not open it), the OpenAPI export and
the Python SDK (`egress_tls` on both create calls, `set_egress_tls`), the TypeScript SDK
(`egressTls` on create and `updateSandbox`, and on the sandbox handle) and the MCP create tool
(`egress_tls_hosts`, hosts only). Creation is not refused
before phase 2: a sandbox with `egress_tls` is accepted and stored, but no proxy terminates TLS.
As shipped in round 108 no proxy read the v2 route, so a proxy refused all of the sandbox's
traffic. Since phase 1d (round 114) a proxy refuses the `egress_tls` hosts with 403 and admits the
other allowlist hosts, and a proxy older than round 114 still refuses all of it. The briefing of
the Python SDK, and so the MCP `get_sandbox_briefing` tool, says so for such a sandbox. Not
shipped in round 108: the CLI `--egress-tls-host` flag. It landed in round 116 (in every release since `v0.1.0-beta.97`) on
`sandfort sandbox create` and `sandfort sandbox egress set`, parsed in
`cli/src/sandfort_cli/egress_tls_spec.py`, with `--no-egress-tls-hosts` to clear the rules.

Phase 1 is split into sub-phases 1a to 1h (round 114 plan). The labels
used in the status lines and the changelog:

Phase 1b. The `SANDFORT_EGRESS_TLS_SECRET` setting below, planned with 1e for round 115. Landed
in round 115 (`src/sandfort/egress/tls_secret.py`), with the create 409 without the secret.

Phase 1c. The per-sandbox CA module `src/sandfort/egress/tls_ca.py` (4.2): pure functions, no I/O.

Phase 1d. The proxy reads the v2 policy route and refuses a CONNECT to an `egress_tls` host with
403 until 1f exists. The plain hosts of such a sandbox are admitted again.

Phase 1e. The CA install and the trust variables of 4.3 (`src/sandfort/services/egress_trust.py`,
`src/sandfort/egress/trust_bundle.py`). Landed in round 115. The docker check
`tests/test_docker_egress_trust_b13.py` ran on runc only, the runsc and Kata runs need the beta VM.

Phase 1f. The TLS bridge itself: termination at the proxy (4.1). It is also where the SNI and
`Host` checks that close the gap between the CONNECT name and the TLS name come in. Landed in round
115 dark (`d7314998`, `bridge_from` built no bridge without an HTTP layer). Phase 1g (`4ff4625f`)
made `serve_http` the default layer, so today only the TLS secret on the proxy decides.

Phase 1g. The HTTP layer inside a terminated tunnel (4.1 and section 6): h11 parsing, the
`check_request` rules, the extra refusals of `http_forward.py` and re-serialization. Landed in round
115. It is the only change that turns termination on, and only on a proxy with
`SANDFORT_EGRESS_TLS_SECRET` set, which no released deployment has.

Phase 1h. The CLI flag of 1a and the live check, once termination works. Pending: the CLI flag
landed in round 116, the live check on the beta, the secret on the beta proxy, the snapshot-child
TLS docker check and the rewording of the API, SDK, MCP and briefing texts have not.

Phase 1. CA and termination, no rules, no bindings. New `egress/tls_ca.py` (derivation, CA
certificate, leaf issuance) and `egress/tls_terminate.py`. Setting `SANDFORT_EGRESS_TLS_SECRET`
(empty means a create with `egress_tls` is refused with 409). Tests:

- derivation is stable for one sandbox and epoch and differs when either changes, the CA has the
  constraints of 4.2, a leaf chains to the api's certificate, and no private key reaches
  `put_archive`
- the bundle starts with the image's system bundle, an image without one ends in `error`, a
  trust variable in `env` gets 422, and `commit_env` stores the platform path for a trust key
- an SNI, `Host` or authority mismatch gets 403, a self-signed upstream gets 502, and passthrough
  entries relay bytes unchanged
- docker-marked, one per tier: `curl`, Python `urllib`, `requests`, `pip` and `git` trust a
  terminated and a passthrough host, which answers the per-tier question of 4.3
- docker-marked: snapshot a sandbox with `egress_tls`, create from it one open-network and one
  allowlisted sandbox without `egress_tls`, and check that `curl`, `git` and Python TLS work

Phase 2. Method and path rules. Tests: the normalization table of section 6, smuggling cases of 4.1
refused with 400, `Upgrade` refused, `TRACE` and `TRACK` refused with 403 even when `methods` is
omitted, keep-alive requests each checked, metrics classes counted.

Phase 3. Bindings: migration for a bindings table, API, wire v2, source binding. Tests: a swap
happens only in scope, out-of-scope and other-sandbox placeholders get 403 and nothing reaches the
upstream test server, another source address with a valid proxy credential gets no swap, rotation
applies within the propagation bound, the value is absent from captured logs, audit rows, metrics,
API responses and the container env and filesystem, create with bindings and no binding key gets
409, and a tampered ciphertext in a policy response is refused.

Phase 4. Git, against a local smart HTTP git server behind the proxy. Tests: clone, pull and push
work, push with a pull-scoped binding gets 403, the helper file holds only the placeholder, the
binding is deleted after success and failure, and open-network sandboxes keep the askpass helper.

Phase 5. Docs and live check. Update `docs/security.md` sections 2 and 3,
`docs/isolation-tiers.md` Network modes, `docs/egress-v2-design.md` non-goals and section 11, and
any copy that states the limits of section 7. A gate script on the beta VM per
tier. WebSockets only if a client asks.

## 12. Competitor context

Docker Sandboxes: "The proxy replaces the sentinel with the real credential after the request has
left the microVM" (https://docs.docker.com/ai/sandboxes/architecture/, checked 2026-11-26).
OpenShell: "Agents never see real credentials; OpenShell adds them only to requests bound for
approved endpoints" (https://raw.githubusercontent.com/ai-openshell/openshell/main/README.md,
checked 2026-11-26). This design closes the gap that `docs/security.md` (Git credentials)
names. It does not make Sandfort more secure than either product, and no text may say so.

## 13. Open questions

1. Owner: go for phases 3 and 4 now, or only phases 0 to 2 until a client asks for credential
   injection, given that R1 was parked for lack of demand.
2. Source binding: how the proxy learns each sandbox's address on `sf-egress-net` (a policy
   record field filled by the owning node, or a node-local lookup). Without it bindings must not
   ship. Authenticating on source address alone, to hide the proxy credential, is separate.
3. A new secret, or a derived label of `SANDFORT_EGRESS_SECRET` as `policy_wire.py:38-54` does.
   A separate secret keeps the mode off where it is never set, at the cost of one more value.
4. Name constraints on the CA, limited to the `egress_tls` hosts at create. That limits a leaked CA
   key, but a `PATCH` that adds a terminated host would then need a reset.
5. Python's `ssl` loads keys from files only, so leaf material needs a private tmpfs directory or
   file descriptors in the proxy. Choose and test in phase 1.
6. Jobs mode has no reset (`docs/egress-v2-design.md` section 7.5), so a jobs sandbox keeps one CA
   for its token lifetime. Accept, or refuse the mode in jobs mode.
7. An opt-in `update-ca-certificates` step for images that have it, and whether the bundle source
   should follow an image's own `SSL_CERT_FILE` (the service does not read image env today).

# Governance reference

For platform and compliance reviewers. Every statement here was checked against the server
package (`src/sandfort/`); the source file is named where a reviewer may want to confirm it.
Defaults are the values in `src/sandfort/config.py`. Environment variables carry the
`SANDFORT_` prefix.

## API key scopes

An API key holds one or more of 12 scopes and belongs to one organization. Every authenticated
route requires exactly one scope (`src/sandfort/auth/scopes.py`); a missing scope is a 403
that lists it.

| Scope | Endpoints |
|---|---|
| `org:read` | `GET /v1/org/quota`, `GET /v1/org/quota/recount`, `GET /v1/org/members`, `GET /v1/nodes` |
| `sandboxes:read` | `GET /v1/sandboxes`, `GET /v1/sandboxes/{id}`, `GET /v1/sandboxes/{id}/logs`, `GET /v1/isolation`, `GET /v1/jobs`, `GET /v1/jobs/{id}` |
| `sandboxes:write` | `POST /v1/sandboxes`, `PATCH`/`DELETE /v1/sandboxes/{id}`, `POST /v1/sandboxes/{id}/start`, `/stop`, `/resize`, `/preview-tokens` |
| `toolbox:use` | everything under `/v1/sandboxes/{id}/toolbox/`: `process/execute`, `process/code-run`, `process/sessions`, `fs`, `git`, `pty` (REST) |
| `snapshots:read` | `GET /v1/snapshots`, `GET /v1/snapshots/{id}`, `GET /v1/images/builds/{id}/logs` |
| `snapshots:write` | `POST /v1/snapshots`, `POST /v1/snapshots/from-sandbox`, `DELETE /v1/snapshots/{id}`, `POST /v1/images/builds` |
| `volumes:read` | `GET /v1/volumes`, `GET /v1/volumes/{id}` |
| `volumes:write` | `POST /v1/volumes`, `DELETE /v1/volumes/{id}` |
| `api_keys:admin` | `/v1/api-keys` (create, list, revoke); `POST /v1/org/members`, `PATCH`/`DELETE /v1/org/members/{id}`; `PUT /v1/org/quota` (also needs a platform-admin key); `/v1/org/scim-tokens` when `SANDFORT_SCIM_ENABLED=true` |
| `webhooks:write` | all of `/v1/webhooks`, including list, get, deliveries and redeliver; an org-wide key only, a key with `sandbox_labels` gets 403 |
| `usage:read` | `GET /v1/org/usage` |
| `audit:read` | `GET /v1/audit-events`, `GET /v1/audit-events/export`, `GET /v1/audit-events/verify` |

Not behind a scope:

- `GET /healthz`, `GET /readyz`, `GET /metrics`, `GET /console` (a page that carries no data;
  the operator types a key into it) and `POST /v1/auth/sso/exchange` (it takes an identity
  token and returns a session).
- The PTY websocket `/v1/sandboxes/{id}/toolbox/pty/{pty}/connect` authenticates with the
  one-time token that `POST .../toolbox/pty` returns, not with a key.
- `/scim/v2` (only mounted when `SANDFORT_SCIM_ENABLED=true`) takes a SCIM bearer token.
- The preview proxy and the web terminal page use their own preview and connect tokens.

Keys cannot mint scopes their creator lacks: asking for a scope outside the creating key's
set is a 403 `ScopeEscalation` (`src/sandfort/services/api_key_admin.py`). Human users get
scopes from a role (`admin`, `developer`, `viewer`; `src/sandfort/domain/user.py`); `developer`
lacks `api_keys:admin` and `audit:read`, and `viewer` holds only the read scopes.

### Label-scoped keys

Scopes are per action. A key with `toolbox:use` and no label scope can exec in any sandbox of
its organization. To bind a key to a set of sandboxes, give it a label scope: `POST
/v1/api-keys` accepts an optional `sandbox_labels` object (`{key: value}`, at most 8 pairs;
label names starting with `sandfort.` are reserved). Absent or empty means the key is not
label scoped. The scope is stored with the key and shown by the key list. Source:
`src/sandfort/services/label_scope.py`, `src/sandfort/services/api_key_admin.py`.

A scoped key only sees and acts on sandboxes whose labels contain all of its pairs:

- A sandbox outside the scope answers 404, so its existence is not revealed.
- The sandbox list is filtered to the scope. A list filter that contradicts the scope (same
  label name, other value) returns an empty page.
- A create through the key gets the scope pairs added to its labels; other labels in the
  request are kept (`merge_scope` in `src/sandfort/services/label_scope.py`). A create with no
  labels, or with extra labels, is therefore an in-scope create; it meets the per-key
  `max_sandboxes` cap with 429 like any other. Only a label that names a scope key with another
  value is refused, with a 403, "this API key is limited to sandboxes labelled k=v". That
  refusal happens in `SandboxService.create` before the cap and the quota are checked, so a
  contradicting label is never masked by a 429.
- The internal ids of the sandbox and snapshot objects are withheld from a scoped key: `node_id`
  and `job_id` of a sandbox and `source_sandbox_id` of a snapshot are `null` for it (commit
  da31b5a, `src/sandfort/api/schemas/sandboxes.py`, `snapshots.py`). `GET /v1/nodes` is a 403
  for a scoped key.
- Changing the labels of a sandbox so that it leaves the scope is also a 403.
- A scoped key can only create keys whose scope contains all of its own pairs. Anything
  else is a 403 that lists the missing pairs under `details.excess_labels`.
- Every toolbox route under `/v1/sandboxes/{id}/toolbox/` runs a router-level guard first,
  so handlers that look up a session, command or PTY by id are covered too: a sandbox
  outside the scope answers 404 (`src/sandfort/api/routes/toolbox/scope_guard.py`).
- A scoped key with `api_keys:admin` lists and revokes only keys whose own labels contain all
  of its pairs (itself included); any other key id answers 404
  (`src/sandfort/services/api_key_admin.py`).
- A snapshot committed from a sandbox is visible and usable (get, list, delete, create a
  sandbox from it) only when its source sandbox is in the scope. A destroyed source keeps
  its labels and still decides; a source row that is gone hides the snapshot. Snapshots with
  no source sandbox (registered images, image builds) stay visible
  (`snapshot_in_label_scope` in `src/sandfort/services/snapshots.py`).
- Build logs follow the snapshot rule. Jobs (`GET /v1/jobs`, `GET /v1/jobs/{id}`) are
  visible to a scoped key only when the sandbox and snapshot their payload names are in the
  scope; jobs that name neither stay visible. Image build and snapshot create jobs also need
  `snapshots:read` from every caller, and the build spec is removed from the job payload for
  a scoped caller (`src/sandfort/api/routes/jobs.py`).
- The check that refuses to delete a snapshot still in use scans every sandbox of the
  organization, not only those in the scope, so a scoped key cannot delete an image from
  under another team's sandbox. The 409 names the sandbox only when the scope can see it.
- Idempotency keys are stored per `(org, API key, Idempotency-Key)`: another key sending the
  same `Idempotency-Key` neither replays the first key's response, nor gets a mismatch
  error, nor waits on its in-flight request (`src/sandfort/services/idempotency.py`).
- Sandbox names stay unique per organization. A create with a name that a sandbox outside
  the scope already uses answers 409 "sandbox name already exists in this org", which
  reveals that the name exists. Open; use per-scope name prefixes where that matters.
- `created_by` on an API key object (the id of the key that minted it) is visible to org-wide
  keys only. A label-scoped caller gets `created_by: null` on create, list and revoke, because the
  id would identify the admin key that minted its own key
  (`src/sandfort/api/routes/api_keys.py`, `src/sandfort/api/schemas/api_keys.py`, commit 7cdfb86).
  The stored value does not change; the key list of an org-wide caller still shows it.

Usage is label-scoped too: a scoped key that holds `usage:read` sees only its own sandboxes in
`GET /v1/org/usage`, in the totals, the per-sandbox groups and the per-label groups alike
(`src/sandfort/api/routes/usage.py`). Volumes follow the label rules in the next section. Audit
access requires an org-wide key: the three audit routes (`GET /v1/audit-events`, `/export` and
`/verify`) answer 403 ("audit events are org-wide; use an API key without sandbox labels") to a
key with `sandbox_labels`, even when it holds `audit:read`, because audit events belong to the
whole organization and a label scope only limits sandboxes (`src/sandfort/api/routes/audit.py`,
commit 41f9d3e).
Webhook endpoints are org-wide as well: every `/v1/webhooks` route answers 403 to a key with
`sandbox_labels`, even when it holds `webhooks:write`, and the refusal is audited as
`request.denied`. An endpoint receives the events of every sandbox in the organization that its
filter admits, so a label scope cannot narrow what it receives
(`src/sandfort/api/routes/webhooks.py`, `src/sandfort/workers/webhook_dispatcher.py`).
Workers (reconciler, auto-stop, garbage collector) are not scoped. In a multi-node
deployment a forwarded request carries the caller's own credential and is checked again on
the node that owns the sandbox.

The SDK (`create_api_key`, `list_api_keys`, `revoke_api_key`) and the CLI (`sandfort key
create`, `sandfort key list`, `sandfort key revoke`) manage API keys too; the CLI `create` takes
`--scope` and `--label`, both repeatable. The same call through the REST API:

```bash
curl -s "$SANDFORT_BASE_URL/v1/api-keys" \
  -H "Authorization: Bearer $SANDFORT_API_KEY" -H "Content-Type: application/json" \
  -d '{"name":"assistant-a","scopes":["sandboxes:read","sandboxes:write","toolbox:use"],
       "sandbox_labels":{"team":"a"}}'
```

The response shows the new key once. The `api_key.created` audit event records the
`sandbox_labels` of the new key.

### Volumes and labels

Volumes carry user labels, like sandboxes. Label names starting with `sandfort.` are reserved
and are not returned. Source: `src/sandfort/services/volumes.py`.

- A label-scoped key that creates a volume gets its scope pairs merged into the volume's labels.
- A label-scoped key sees only volumes whose labels carry all of its scope pairs; its volume
  list is filtered to them.
- A label-scoped key may mount only a volume carrying its scope labels. Any other volume, and
  a volume id that does not exist, is refused alike with a 403 naming the volume, so the
  answer does not reveal whether the id exists.
- Mount mode decides the key scope the create needs. A read-only mount (`read_only: true`)
  needs `volumes:read`. A read-write mount needs `volumes:write`. A create that mixes both
  modes needs both scopes.

## Image reference policy

Docker resolves a raw image reference against the host's local image store before any pull,
and it also resolves image IDs. Every user-supplied image reference is therefore checked
first (`check_user_image_reference` in `src/sandfort/images/dockerfile.py`, re-exported by
`src/sandfort/services/image_policy.py`). It applies to the image of a sandbox create, the
`base_image` of an image build and the image of a snapshot register (`POST /v1/snapshots`).
Refused with 422 `UNPROCESSABLE`:

- an image ID: `sha256:<hex>`, a bare 64-hex id or a short hex prefix ("image IDs are not
  accepted; pass an image name such as python:3.12-slim");
- a reference that names a reserved repository, compared case-insensitively on the part
  before the tag or digest, also with a registry prefix: `sandfort-snapshot` (where
  committed snapshot images live) and `moby-dangling` (the name Docker's containerd image
  store gives untagged images).

`name@sha256:...` with a repository name stays valid. A committed snapshot is reached only
by its snapshot id, which is scoped to the organization (and to the key's label scope, see
above). Before this check (c4ad194, c6ee3dd, 9a46b00; deployed on the hosted beta on
2026-11-05), a caller who knew another organization's snapshot digest, or probed short ids,
could start a sandbox from that organization's committed snapshot.

## Rate limits

- A token bucket per API key, or per user for session tokens (all sessions of a user share
  one bucket). It runs after authentication and before the scope check, so a bad key never
  touches a bucket.
- `SANDFORT_RATE_LIMIT_ENABLED` (`true`), `SANDFORT_RATE_LIMIT_REFILL_PER_S` (`100`),
  `SANDFORT_RATE_LIMIT_BURST` (`1000`).
- Buckets live in process memory: they are per server process and reset on restart.
- An empty bucket answers 429 `RATE_LIMITED` with `Retry-After` in whole seconds. There are
  no `X-RateLimit-*` headers.
- The SSO exchange is limited per peer address (never a forwarded header): 1 per second,
  burst 10. It is installed when rate limiting is enabled.
- Exempt: `/healthz`, `/readyz` and the PTY websocket.

Other caps: 8 live PTYs, 16 running async commands and 16 live log streams per organization
(one shared log-stream cap across container-log follow, command-log follow and build-log SSE:
`SANDFORT_MAX_PTYS_PER_ORG`, `SANDFORT_MAX_ASYNC_COMMANDS_PER_ORG`,
`SANDFORT_MAX_LOG_STREAMS_PER_ORG`; per process, `0` =
unlimited), 2 running volume exports or restores per organization and 8 per process
(`SANDFORT_MAX_VOLUME_TRANSFERS_PER_ORG`, `SANDFORT_MAX_VOLUME_TRANSFERS`; 409 `org_transfer_limit`
or `transfer_limit`), 16 MiB JSON request bodies (`SANDFORT_MAX_REQUEST_BODY_BYTES`, 413
`PAYLOAD_TOO_LARGE`), 256 MiB file uploads (fixed in code; the upload route is exempt from the
body cap).

Client disconnects (`src/sandfort/api/routes/toolbox/process.py`): a synchronous exec
(`process/execute` and `process/code-run`) is cancelled and its process tree killed when the
client disconnects; the server checks every 0.5 s. Async session commands are different: they
keep running when a log follower disconnects, and `kill_command` stops them.

## Audit

Each event stores: actor (type and id), action, target (type and id), outcome (`success`,
`denied` or `error`), request id, client IP, user agent and redacted details.

To read and verify an organization's audit log as a reviewer, see
[Reading and verifying the audit log](https://docs.sandfort.dev/audit-reviewers.html).

- Every non-GET route writes one event for what it did, with named
  exceptions rather than a promise of exactly one row. A test
  (`tests/test_audit_route_coverage_r96.py`) walks every mutating route the app registers and
  fails when one has neither an audited case nor a reasoned entry on its exemption list. The
  exceptions are the internal egress policy read (`POST /internal/egress/v1/policies`, which
  changes no state), the internal egress report (`POST /internal/egress/v1/reports`, which
  writes counts into open buckets only, and the closer writes the audit row, see Egress
  traffic summaries below), the PTY WebSocket attach, and a member update (`PATCH /v1/org/members/{id}`
  or a SCIM user update) that changes nothing, and a repeat revoke of an API key or a SCIM
  token (it answers 200), both of which write no row. A webhook update
  (`PATCH /v1/webhooks/{id}`) writes `webhook.endpoint_updated` even when no field changed.
  A call refused after a valid key writes
  one refusal row instead (`request.denied`, or `sandbox.create_refused` and
  `sandbox.start_refused` for host capacity or the key's `max_sandboxes` cap, below, or a row
  under the call's own action such as `toolbox.fs.upload`). A call that is accepted and then fails
  adds a failure row: `sandbox.failed` for a create or start whose driver call fails, and
  `sandbox.reset_failed` next to `sandbox.reset`. Most successful GETs are not
  audited, and failed authentication is not audited, except the refusal of a revoked or
  expired key (see below). The GETs that are audited because they
  read sandbox content: `sandbox.logs.read` (`GET /v1/sandboxes/{id}/logs`),
  `toolbox.fs.list`, `toolbox.fs.stat`, `toolbox.fs.download`, `toolbox.git.status`,
  `snapshot.exported` (`GET /v1/snapshots/{id}/export`) and `volume.export`
  (`GET /v1/volumes/{id}/export`). Reading the audit log is audited too, as `audit.exported`
  and `audit.read` (below).
  Listing and reading sandboxes, snapshots, volumes, jobs and usage, and reading session
  command logs, is not audited.
- Reads of the audit log leave rows (`src/sandfort/services/audit_reads.py`). Each row has the
  calling key as actor and the org as target.
  - An export (`GET /v1/audit-events/export`) writes one `audit.exported` row. The row is
    committed before the first byte is sent, so the export contains its own row when its
    filters admit it. A filter that does not match the row, for example a `to` before the call or
    an `outcome` other than `success`, leaves it out of that file, and it stays on the chain. The details are `filters`, the
    `from`, `to`, `request_id` and `outcome` values given, as text. They never hold content.
    Exports are not coalesced. A call refused before the stream starts, for example a `to`
    that is not after `from`, writes no row. If the row cannot be written the export fails
    with 500 and sends nothing.
  - A list (`GET /v1/audit-events`), a verify (`GET /v1/audit-events/verify`) or a listing of
    issue reports (`GET /v1/sandboxes/{sandbox_id}/issues`) writes an
    `audit.read` row with `route` (`list`, `verify` or `issues`) in the details. A review page or a cron
    verify polls, so at most one row is written per API key and route per hour. The `issues` row
    is counted across all sandboxes of the key, so it does not name the sandbox. The calls
    suppressed in between are counted in the next row as `reads_coalesced` (absent when nothing
    was suppressed), and a suppressed call leaves no row. A verify checks the row its own call
    wrote. The row records that the key read, not the filters or the cursor of the call.
    The coalescing map is in memory and per process, like the revoked key throttle, so a
    restart empties it and each `api` process writes its own row per hour. A call refused before
    it reads, such as a bad cursor, writes no row.
  - A key with `sandbox_labels` still gets 403 on the three `/v1/audit-events` routes (list,
    verify, export), and its refusal is the usual `request.denied` row. No read row is written
    for it. The issues listing is not refused: a label-scoped key reads the reports of
    sandboxes inside its labels (see Issue reports).
  - A listing of the issue reports of a sandbox (`GET /v1/sandboxes/{sandbox_id}/issues`)
    writes the same row with `route` `issues`. The row is per key and hour across all sandboxes,
    so it does not name the sandbox. Issue reports are readable with `sandboxes:read`, and by a
    key with `sandbox_labels` for the sandboxes inside its labels.
  - The admin commands `audit-export` and `audit-verify` read the database directly and write
    no row.
- A sandbox reset (`POST /v1/sandboxes/{id}/reset`) is audited as `sandbox.reset` with the
  state it started from; a reset whose driver call fails also writes `sandbox.reset_failed`
  with the (truncated) driver message.
- A refusal after a valid key (in practice 401 for a revoked or expired key, 403, 404 from a
  route that matched, 409, 422, and a 413 or 400 raised by a route) is recorded as
  `request.denied` with outcome `denied` and the method, path, status and error code. A 503
  with the code `CAPACITY` is recorded `denied` too, and any other 5xx is recorded as `error`
  with the action `request.failed`. One exception: a 422 for a
  request body that is not valid JSON is rejected before the key is resolved, so no
  `request.denied` row is written. Every other 422 after a valid key is recorded. A 429 with
  the code `QUOTA_EXCEEDED` is recorded too; a 429 with the code `RATE_LIMITED` is not, because a
  client in a retry loop would flood the chain. The write is best effort and never changes the
  response.
- Two refusals of a create look alike but are recorded differently. A create refused for host
  capacity answers 503 and is audited as `sandbox.create_refused` (a start is
  `sandbox.start_refused`). A create refused by the per-key `max_sandboxes` cap answers 429
  `QUOTA_EXCEEDED` and is audited as `sandbox.create_refused` with `reason` `key_cap` and the
  cap in `max` and `current` (`src/sandfort/services/admission.py`), not as `request.denied`.
  Other 429 `QUOTA_EXCEEDED` refusals are audited as `request.denied`. To find every refused
  create, query both actions.
- Capacity refusals are coalesced. A client in a retry loop (the SDK retries a 503) would
  write a permanent row per retry, so for the same action, API key and reason at most one
  `sandbox.create_refused` (and one `sandbox.start_refused`) row is written per 60 seconds
  per server process. The refusals suppressed in between are counted in the next row's
  details as `refusals_coalesced` (absent when nothing was suppressed). Like the revoked key
  throttle, the repeats leave no row, so the chain shows that a key was refused and how many
  came in between, not each one; a restart empties the in-memory map and each `api` process
  keeps its own (`src/sandfort/services/admission.py`).
- Some requests leave no row, with or without a valid key: a refusal by the request text guard
  (a body that is not valid JSON or UTF-8, a lone surrogate or NUL character, a repeated
  object key, a body nested too deep, an integer with too many digits, and bad text in the path or
  query string), a non-JSON content type (415), a body over the size limit (413), a path that
  matches no route (404), a wrong method (405) and every refusal on the `/scim/v2` routes. A
  call refused by a service that already wrote its own refusal row, for example
  `toolbox.fs.upload` for an upload, gets no second `request.denied` row. For the reviewer's
  view of all of this see the page linked at the top of this section.
- The actions written today (the `action` filter of `GET /v1/audit-events` takes any of them;
  details are redacted as below):

  | Action | Written when |
  |---|---|
  | `sandbox.create`, `sandbox.start`, `sandbox.stop`, `sandbox.update` | the call |
  | `sandbox.delete`, `sandbox.reset`, `sandbox.claim` | the call (`claim`: a warm standby) |
  | `sandbox.create_refused` | a create refused for host capacity (503) or by the key's `max_sandboxes` cap (429), outcome `denied` |
  | `sandbox.start_refused` | a start refused for host capacity (503), outcome `denied` |
  | `sandbox.failed`, `sandbox.reset_failed` | a driver failure after the call was accepted |
  | `sandbox.auto_stopped`, `sandbox.auto_deleted` | the idle timers |
  | `sandbox.resized`, `sandbox.egress_updated` | a resize, and a runtime egress allowlist replacement. When the `egress_tls` rules change, the `egress_updated` row also carries `old_egress_tls` and `new_egress_tls` (hosts, methods and path prefixes). The `sandbox.create` row carries `egress_tls` the same way |
  | `sandbox.preview_token_created` | a preview token minted. The row holds the port, `ttl_seconds` and `expires_at`, never the token or the URL |
  | `sandbox.egress_summary` | the egress summary closer: one row per sandbox and time window, with the counts of the egress proxy decisions for that sandbox. Actor type `system`, target the sandbox, outcome `success`. Written only where the proxy reports are switched on. See Egress traffic summaries below |
  | `sandbox.drift_detected`, `sandbox.orphan_removed` | the reconciler: a sandbox that stopped unexpectedly, and a container with no sandbox that was removed. For a container that exited, the row carries `exit_code` (the daemon's recorded code, or `null`) and `oom_killed` (`true`, or `null` when the runtime did not report it) |
  | `sandbox.logs.read`, `sandbox.exec.replay` | a read of logs; a replayed idempotent exec |
  | `toolbox.process.execute`, `toolbox.process.code_run` | a synchronous exec or code-run |
  | `toolbox.process.execute.completed`, `toolbox.process.code_run.completed` | the end of a synchronous exec or code-run, only for an organization listed in `SANDFORT_EXEC_TRANSCRIPT_ORG_IDS` (see Exec command text below) |
  | `toolbox.code_contexts.create`, `.delete`, `.interrupt`, `.run` | a code context call |
  | `toolbox.code_contexts.run_stream` | a streamed run, rows as for `run` |
  | `toolbox.session.*`, `toolbox.pty.*` | session create, exec, kill; PTY create, resize, close |
  | `toolbox.fs.*`, `toolbox.git.*` | file and git calls (the audited GETs included) |
  | `snapshot.create`, `snapshot.register`, `snapshot.delete`, `snapshot.exported` | snapshots |
  | `volume.create`, `volume.delete`, `volume.restore`, `volume.export` | volumes, including a restore and an export |
  | `image.build.request`, `image.build.complete` | an image build request and its end |
  | `org.created` | `bootstrap` or `create-org` on the host: the first row of the new org's chain (name, slug, the command, the default quota), actor `platform_admin` / `sandfort-admin`. Orgs created before 2026-11-26 have no such row |
  | `api_key.created`, `api_key.revoked`, `quota.updated` | key and quota admin. The first key, written by `bootstrap` or `create-org`, has the same row shape with actor `platform_admin` / `sandfort-admin` and no request id, IP or user agent. `quota.updated` also comes from `set-quota` on the host, with the same actor and no request id, IP or user agent |
  | `user.created`, `membership.added`, `membership.role_changed`, `membership.removed`, `membership.external_id_changed` | member admin, including SCIM Users calls |
  | `session.created` | an OIDC sign-in exchange |
  | `scim_token.created`, `scim_token.revoked` | SCIM token admin |
  | `webhook.endpoint_created`, `webhook.endpoint_updated`, `webhook.endpoint_deleted`, `webhook.secret_rotated`, `webhook.redelivered`, `webhook.endpoint_disabled` | webhook admin. An update row lists the names of the changed fields (`changed`) and whether the failure count was reset, never the URL or the secret. A rotation row holds `expires_in_s`, `previous_secret_expires_at` and `replaced_window`, never a secret. `webhook.endpoint_disabled` is written when delivery failures disable an endpoint |
  | `audit.chain_reanchored` | an operator acknowledges historical chain findings |
  | `audit.exported` | an export of the audit log, written before its first byte. The row holds the filters given, never content |
  | `audit.read` | a list or verify of the audit log, or a listing of the issue reports of a sandbox, at most one per key and route per hour. `route` (`list`, `verify` or `issues`) names which, `reads_coalesced` counts the calls suppressed since the last row. The `issues` row does not name the sandbox |
  | `request.denied`, `request.failed` | a refusal after a valid key |
- A revoked or expired key is refused with 401 and that refusal is recorded as
  `request.denied` on the key's organization: the actor is the key, the details carry the
  method, path, status, `error_code` and a `reason` of `revoked` or `expired`
  (`src/sandfort/auth/authenticate.py`, `src/sandfort/api/errors.py`). Only a key whose stored
  secret verified is recorded, because only then is the organization known. The row is
  throttled: at most one per key per 60 seconds per server process, kept in a bounded
  in-memory map (1024 keys, the oldest dropped first). What the throttle does not cover: the
  repeats inside the window leave no row, so the chain shows that a key was refused, not how
  often; a restart empties the map, and each process (each `api` pod) throttles on its own, so
  several processes can each write one row per window. Missing, malformed, unknown and
  wrong-secret keys name no organization and are not recorded. The write is best effort like
  the others.
- Redaction (`src/sandfort/services/audit.py`): `env` keeps only the sorted names and a
  count; `stdin`, `code`, `command`, `args`, `cmd` and `token` are keyed: with
  `SANDFORT_AUDIT_CHAIN_KEY` set they keep `{"hmac_sha256": "redacted-hmac-sha256:<hex>",
  "length": <bytes>}`, an HMAC-SHA256 under a key derived from the chain key and the row's
  organization (`src/sandfort/services/audit_digest.py`), and without the chain key only
  `{"length": <bytes>}`. `stdin` of an exec, and the `args` of a code run for an organization
  listed in `SANDFORT_EXEC_TRANSCRIPT_ORG_IDS`, are keyed since round 119 (B192), and `code`,
  `command`, the other `args`, `cmd` and `token` since round 122 (B199). The B199 digest is
  bound to the value's place in the details and its type (see Exec command text below), so a
  value under one of these names inside a mapping the caller chooses, such as a sandbox label
  called `stdin` or `token`, can only be compared with values at the same place and never gives
  the digest of an exec input. Rows written before keep their unsalted `redacted-sha256:<hex>`
  digest under `sha256` and are not rewritten, so a short or guessable value in such a row can
  still be confirmed by hashing a guess. Limits: the holder of the chain key can compute any
  candidate, a principal with `toolbox` and `audit:read` in the same organization can confirm a
  guess of an exec input with one call per guess, a principal who can set labels and read the
  audit log can do the same for a label value at the same place, and the byte length is exact.
  Without the chain key a row keeps only the length, so it no longer shows which command, code
  or argument list ran, and an investigator cannot match a known command to its row.
  Other scalars pass through. For an
  organization the operator lists, exec rows also carry the redacted command text, and the
  digest of the command or code is taken over that text (see Exec command text below).
- The IP is the client address the ASGI server reports (the socket peer). The app never reads
  `X-Forwarded-For` itself: uvicorn applies it only when the peer is listed in
  `SANDFORT_FORWARDED_ALLOW_IPS`, so the IP is only as trustworthy as that setting. An address
  longer than 45 characters is stored as `null`.
- API key events (`api_key.created`, `api_key.revoked`) carry the request id, client IP and
  user agent like the other events: the key routes hand the app's correlated recorder to
  `ApiKeyAdminService` for the call (`src/sandfort/api/routes/api_keys.py`, commit 9571d1a).
  `quota.updated` carries them too: `QuotaService` is wired with the correlated recorder
  (`src/sandfort/api/wiring.py`). A quota release recorded outside a request (auto-stop,
  reconciler) still stores `null` for the three fields, as there is no request to name.
- Per-org hash chain: `hash = HMAC-SHA256(key, prev_hash + canonical(row))` when
  `SANDFORT_AUDIT_CHAIN_KEY` is set (at least 32 bytes), else `sha256(prev_hash +
  canonical(row))`, where the canonical form is compact, key-sorted JSON of id, org, actor,
  action, target, outcome, request id, details and time. IP and user agent are not hashed.
  Rows link by `prev_hash`. The chain is tamper-evident: it shows a changed, removed or
  reordered row, not who changed it. With the key set, a writer who only has database access
  cannot recompute the hashes of a rewritten history; without the key a writer can (and in
  `prod` the server refuses to start while the key is unset, unless
  `SANDFORT_UNKEYED_AUDIT_CHAIN_ACKNOWLEDGED=true` accepts the unkeyed chain explicitly).
- Keyed chain settings (`src/sandfort/services/audit_chain.py`):
  - `SANDFORT_AUDIT_CHAIN_KEY`: the HMAC key. Keep it out of the database and out of backups
    of the database. Changing or losing it makes keyed rows fail `audit-verify`.
  - `SANDFORT_AUDIT_CHAIN_ACCEPT_UNKEYED` (default `true`): whether verify accepts unkeyed
    rows (written before the key was set) at the start of an org's chain, and counts them.
    An unkeyed row after a keyed row is always a finding. With the key set, a chain whose
    newest row is unkeyed is also a finding whatever the flag says, because a writer without
    the key could otherwise replace the history with a self-consistent unkeyed chain. An org
    with no audited write since the key was set shows this finding until its next write.
  - Migration to a keyed chain: (1) set `SANDFORT_AUDIT_CHAIN_KEY` on every `api` and
    `worker` process and restart them; (2) make one audited write per org (any mutating
    call), so each org's newest row is keyed; (3) run `audit-verify` and confirm it exits 0
    and reports the number of unkeyed rows it accepted; (4) set
    `SANDFORT_AUDIT_CHAIN_ACCEPT_UNKEYED=false` and restart; the old unkeyed prefix then
    fails verify, so acknowledge it with `audit-reanchor` (below) or keep the flag on until
    retention has pruned those rows.
  - Signed head: with the chain key set, `audit-export` appends one trailer line per org after
    that org's rows. It names the newest row at export time (`type` `audit_head`, `org_id`,
    `row_id`, `hash`), binds the content of the export (below) and carries an HMAC over those
    fields with the chain key (`hmac`). The REST export (`GET /v1/audit-events/export`) ends
    with the same kind of line whenever the export holds at least one row: it names the last row
    of that export (the newest chain row unless `to` cut the export earlier). With any of the
    `from`, `to`, `request_id` or `outcome` filters the head is marked `filtered: true` and
    carries `filters` (the values given, as text), so a `to` bound that cuts the newest rows
    shows in the signed head. Since round 109 an export without any of these filters, and every
    operator `audit-export` head, is marked `unfiltered: true` instead, covered by the HMAC and
    the signature like `filtered`. An export marked unfiltered runs from the oldest row the
    server still holds to the newest row the server read when it signed the export. A head
    signed before round 109 carries neither marker, also when `from` or `to` cut the export, so
    the absence of `filtered` does not show that an export is complete. Only an empty export, or
    a server without the chain key, ends in an unsigned `export_summary` line (`rows`,
    `filters`).
    Consumers of an export must skip lines whose `type` is `audit_head` or `export_summary`
    (row lines have no `type` field).
  - Content binding (round 63 and later): the head also carries `row_count` (the number of event
    lines above it), `first_row_id` (the id of the first one; `null` when there are none) and
    `export_sha256` (hex SHA-256 over the exact UTF-8 bytes of every event line, each with its
    trailing newline, in order; the trailer is not included). The server computes the digest
    while it streams the lines, in constant memory. In an operator `audit-export` of several
    orgs each head covers its own org's lines only. The three fields are covered by the HMAC
    and by the Ed25519 signature below. A head without them (older servers) still parses. Since
    round 109 `verify-head` fails it as `not_content_bound` unless `--allow-legacy-head` is
    given, and then reports `content_bound` false and a stderr note, "legacy head: content not
    bound".
  - `audit-verify --head <export file>` checks every head's HMAC and that the live chain
    still reaches each head row with the same hash, which detects truncation of the newest
    rows; a bad HMAC is `head_invalid`, a missing or changed head row is `head_missing`. It
    needs the chain key, and retention that prunes past the head row also reports
    `head_missing`. It accepts heads with and without the content binding; it does not
    recompute the file's digest (`verify-head` does).
  - Ed25519 signature of the head (`src/sandfort/audit_signing.py`,
    `src/sandfort/services/audit_chain_head.py`): with `SANDFORT_AUDIT_SIGNING_KEY` set as
    well, the head carries four more fields: `alg` (`ed25519`), `public_key` (the raw public
    key, urlsafe base64), `signed_at` (UTC, ISO 8601, to the second) and `signature` (urlsafe
    base64). The signature covers the compact, key-sorted JSON of the head without `signature`
    and `hmac`, so `signed_at` and the content binding are covered. The HMAC needs the secret chain key and so only the
    server can check it; the signature needs only the public key, which lets an auditor who
    holds no secret check the head. Details:
    - `SANDFORT_AUDIT_SIGNING_KEY` is an Ed25519 private key, raw 32 bytes in urlsafe base64 or
      a PEM block (PKCS#8, no passphrase). Empty means unsigned heads. A malformed value fails
      the settings load, so the process does not start. Keep it in the secret store, out of
      the database and out of backups of it; see `docs/operations.md`, "Signing the audit
      export".
    - It depends on `SANDFORT_AUDIT_CHAIN_KEY`: a signing key without the chain key signs
      nothing. In `prod` the start is refused; elsewhere the server starts with a warning.
    - `GET /v1/status` publishes `audit_public_key`, the public key that verifies the heads,
      and `audit_key_fingerprint` next to it: the first 16 hex characters of sha256 over the
      raw public key, the value the CLI and `doctor` print. Both are `null` together. Pin
      the fingerprint out of band (release notes or the operator's own channel), not from
      the server whose export you are checking.
      It is published only while heads are actually signed, that is when both keys are set;
      otherwise it is `null`. The route needs no key, so an auditor can fetch it
      independently of an export. A trailer's own `public_key` is not a trust anchor: check
      against the key from the status route or one you pinned earlier.
    - Heads written before `signed_at` existed (beta.60 to beta.64) have `alg`, `public_key`
      and `signature` only. They verify but are undated: `verify-head` fails them as `undated`
      (exit 3), and `audit-verify --head --public-key` accepts them.
- The canonical row, exactly (`src/sandfort/services/audit_chain.py`): the JSON object of the
  fields `id`, `org_id`, `actor_type`, `actor_id`, `action`, `target_type`, `target_id`,
  `outcome`, `request_id`, `details` and `occurred_at`, serialised with sorted keys,
  separators `,` and `:` (no spaces) and `ensure_ascii`. `occurred_at` is Python's
  `datetime.isoformat()` with a `+00:00` offset, and the first row hashes with
  `prev_hash = ""`. The export shows the time with `Z`, so parse and re-format it before
  hashing. This reference verifier checks an export file of one org (Python 3.11 or later).
  It covers the unkeyed chain; for a keyed chain replace the `sha256` line with
  `hmac.new(key, text_with_prev.encode(), hashlib.sha256).hexdigest()` (`import hmac`), and it
  skips the trailer line (`audit_head` or `export_summary`):

  ```python
  import hashlib, json, sys
  from datetime import datetime

  KEYS = "id org_id actor_type actor_id action target_type target_id outcome request_id details"
  prev = None  # hash of the previous row
  for row in map(json.loads, open(sys.argv[1])):
      if row.get("type") in ("audit_head", "export_summary"):
          continue  # trailer line, not a row
      if row["hash"] is None and prev is None:
          continue  # written before the chain existed
      body = {key: row[key] for key in KEYS.split()}
      body["occurred_at"] = datetime.fromisoformat(row["occurred_at"]).isoformat()
      text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
      digest = hashlib.sha256(((row["prev_hash"] or "") + text).encode()).hexdigest()
      linked = prev is None or (row["prev_hash"] or "") == prev
      print(row["id"], "ok" if digest == row["hash"] and linked else "BROKEN")
      prev = row["hash"]
  ```

  The first hashed row seeds the chain with its own stored `prev_hash`, as the server does,
  so an export that starts after a retention prune still verifies.
- Verify: admin command `audit-verify` (every org; exit 3 on a broken chain), or
  `GET /v1/audit-events/verify` (the caller's org). Export: admin command `audit-export`
  (NDJSON), or `GET /v1/audit-events/export?from=&to=` (`from` inclusive, `to` exclusive).
  The two API routes need `audit:read` and an org-wide key (a key with `sandbox_labels` gets 403)
  and are in the pinned OpenAPI spec. The export route also takes `request_id` and `outcome`
  (see the list route below) and keeps only the rows that match. The list route,
  `GET /v1/audit-events`, takes the same `from` (inclusive) and `to` (exclusive) bounds on
  `occurred_at`, plus `actor_id`, `action`, `target_id`, `request_id` (the `X-Request-ID` of the
  request that wrote the row) and `outcome` (`success`, `denied` or `error`). The filters are
  exact matches and combine with AND. A query parameter outside the accepted set of a route
  (list: those above plus `order`, `cursor` and `limit`; export: `from`, `to`, `request_id`,
  `outcome`; verify: `from_id`) answers 422 naming it, so a typo such as `?requestid=` cannot
  return an unfiltered 200 (commit 965782c, `src/sandfort/api/routes/audit.py`). The check runs
  after authentication, so a caller without access still gets 401 or 403. The list route
  returns the oldest event first by
  default; `order=desc` returns the newest first (`order=asc` is the default; any other value is
  a 422). The order is by event id, which follows creation time, and `next_cursor` continues in
  the chosen order, so send the same `order` on every page (`src/sandfort/api/routes/audit.py`,
  commit 7cdfb86). The export route is not affected.
- Verify an export file: `sandfort audit verify-head <file>` (`cli/src/sandfort_cli/audit.py`,
  `cli/src/sandfort_cli/audit_verify_cmd.py`, `sdk/python/src/sandfort_sdk/audit_export.py`,
  SDK: `verify_export`) needs no credentials: the public key comes from `--public-key` (32
  bytes, urlsafe or standard base64) or, by default, from `audit_public_key` of `GET
  /v1/status`, which the command fetches without an API key (the base url is the profile's or
  `SANDFORT_BASE_URL`). Without `--public-key` it exits 2 when the server publishes no key. The
  file must end with an `audit_head` line. It checks, in this order, and reports the first
  reason that fails:
  1. The head signature with that key. Failures: `unsigned` (no Ed25519 signature),
     `signature` (does not verify), `key_mismatch` (the head names another public key than the
     one you trust), `undated` (the signature verifies but `signed_at` is absent, has no UTC
     offset or is before 1970-01-02) and `future_signed_at` (`signed_at` is more than 5
     minutes ahead of the local clock). With `--expect-org <org_id>`, `expected_org_mismatch`
     comes after the signature and before `signed_at`: the signed head names another org, or
     none. Last comes `not_content_bound` (round 109): the signature and `signed_at` hold, but
     the head carries no content binding. Only beta.65 and beta.66 servers wrote such heads
     (heads before beta.65 fail as `undated`). `--allow-legacy-head` (Python SDK
     `require_content_bound=False`, TypeScript SDK `requireContentBound: false`) accepts it for
     an archived export, with the legacy limits described below.
  2. When the head binds the content (round 63 and later), right after the signature:
     `count_mismatch` (the number of event lines differs from `row_count`: rows were removed or
     added), `content_mismatch` (the count is right, but the SHA-256 over the exact bytes of the
     file's event lines differs from `export_sha256`: a line was edited or reordered, including
     an edit that keeps `hash` and `prev_hash`) and `first_row_mismatch` (the first event line's `id` is not `first_row_id`).
     Event lines are the non-blank lines above the trailer; the digest includes each line's
     `\n`.
  3. `malformed_row`: a line is not a JSON object with a text `id`, `occurred_at`, `org_id` and
     `action` and the `hash` and `prev_hash` keys (text or null), is not valid UTF-8, is nested
     too deeply or is longer than 1 MiB. The output names the line.
  4. `misplaced_trailer`: an `audit_head` or `export_summary` line that is not the final line.
  5. `org_mismatch`: a row's `org_id` is not the head's. The output names the first such line.
  6. `truncated`: the last row of the file is not the row the head names (rows were cut, or
     the trailer belongs to a different, earlier or later, export), or the file has no rows.
  7. `head_mismatch`: the last row is the head's row, but its `hash` differs from the head's.
  8. `chain_break`: a row's `prev_hash` is not the `hash` of the row before it in the file
     (the first row's `prev_hash` is not checked, since an export may start mid-chain). The
     first such row is reported as `first_break`. Not checked for a head marked `filtered`
     (an export with a `from`, `to`, `request_id` or `outcome` filter need not be a contiguous
     run of the chain); the output says so, and `first_break` stays null.
  9. `unchained_rows`: a row carries no `hash`. Server exports always carry hashes, so this
     means rows were stripped of them. `--allow-unchained` accepts rows without a hash that
     come before the first hashed row (a prefix nobody has chained); they are counted, and a
     note on stderr says the server-side check covers them.
  10. With `--previous <file>` (SDK: `previous=`), `not_a_continuation`: the event lines of the
      earlier export are not an exact byte prefix of this export's event lines (this includes an
      export that starts at another row). On success the output reports `previous_rows` and
      `new_rows`, the number of rows added since. The earlier file is not itself verified;
      verify it on its own.
  11. With `--require-complete` (SDK: `require_unfiltered=True`), only a head marked
      `unfiltered` passes. `filtered_export`: the head is marked `filtered`, so the file is not
      the complete log. `completeness_unknown`: the head carries neither marker, because a
      server before round 109 signed it (such a server marked a `from` or `to` export with
      nothing either), so take a new export. Both are checked last, so a tampered file keeps
      its own reason.

  The org (round 109). The server signs the heads of every org with one platform-wide key
  (`SANDFORT_AUDIT_SIGNING_KEY`), so a genuine export of org B verifies under that key as well
  as org A's. Only the `org_id` inside the signed head tells them apart. `verify-head` without
  `--expect-org` still checks no org, so another org's file passes and `org_id` in the output
  says whose it is, and the command prints a stderr note that from sandfort-sdk 0.2.0 it
  requires `--expect-org` or `--any-org`. `--any-org` accepts any org on purpose and prints no
  note. The SDK free functions behave the same way: without an org the Python `verify_head`,
  `verify_export` and `export_result` emit `UnboundOrgWarning` (a `UserWarning`), and the
  TypeScript `verifyHead` and `verifyExport` emit a process warning with code
  `SANDFORT_UNBOUND_ORG`. sandfort-sdk 0.2.0 requires the org. The TypeScript free functions still accept a call without it and warn in 0.3.0, and a later minor release requires it.
  `ANY_ORG` (Python) and `anyOrg: true` (TypeScript) are the explicit way to check any org.
  The `client.audit` facades of both SDKs default the expected org to the caller's own, which
  they read once per facade from `GET /v1/auth/whoami` (`src/sandfort/api/routes/whoami.py`).
  That route answers any valid key, an `audit:read`-only key included, with `org_id`, `key_id`
  and the sorted `scopes`, and writes no audit row. A server before round 109 has no such route
  and answers 404, so pass the org or `ANY_ORG` there. The key stays platform-wide: the org is
  inside the signed payload, so a key per org would add key distribution without adding proof.

  One more reason replaces all of the above: `no_trailer`, when the file has event rows but
  its last line is not a usable `audit_head` (missing, junk, an extra row after the trailer);
  `first_break` is null there. `--head-only` checks the signature and `signed_at` alone and
  skips the rows (not combinable with `--previous` or `--require-complete`).

  Exit codes. Exit 0 when every check passes. Exit 3 when a check fails; the reason is printed
  (`error: export not verified (<reason>)`), and `--json` carries it in `reason`. A file with a
  trailer and no rows under it is exit 3 (`truncated`), not 2. Exit 2 only when the check
  cannot run: the file or the `--previous` file is missing or unreadable, the file is empty,
  the file has no valid row and its last line is not a usable `audit_head`, the last line is an
  `export_summary` (an unsigned export: the wrong kind of file, even with rows above it),
  `--head-only` finds no trailer, `--public-key` is not 32 bytes in base64, or no key was given
  and the server publishes none (or cannot be asked: no base url configured). A bad row, a
  misplaced trailer and a missing trailer after valid rows are exit 3, not 2.

  On success the command prints one stderr line: what was proven (the signature with the age of
  `signed_at`, the content digest, count and first row, each row's org and the last row, the
  linkage between neighbouring rows) and what was not (the keyed row hashes, that this is the
  newest export, for a filtered export that it is the complete log, and for a head with
  neither marker that its completeness is known). A head marked unfiltered adds the marker to
  what was proven. A legacy head accepted with `--allow-legacy-head` adds
  "legacy head: content not bound". A filtered head adds a note that names its filters and says
  that linkage was not checked.

  What it proves and what it does not. With a head from round 63 or later, a verified file is
  exactly the sequence of event lines the server signed at `signed_at`: the signed digest,
  count and first row catch any added, removed, reordered or edited line, and every row has
  the head's org. Still not proven:
  - The keyed row hashes. They are HMACs with the chain key, so a client cannot recompute them.
    A server (or anyone holding the chain key and the signing key) can sign a fabricated
    export, and `verify-head` accepts it. Only the server-side verification (`sandfort audit
    verify`, `audit-verify` of the admin CLI, or `GET /v1/audit-events/verify`) proves the
    keyed hashes and the full chain.
  - Freshness. An older, genuinely signed export still verifies: check `signed_at`, and of two
    signed heads the later `signed_at` is the newer one. `--previous` shows that a later
    export extends an earlier one, not that it is the newest.
  - For a legacy head (before round 63, accepted only with `--allow-legacy-head`) the client
    check binds only the last row to the signed head, plus the linkage between neighbouring rows: rows before the last can be replaced or
    removed by someone who rewrites `prev_hash` and `hash` consistently, and an edit of a row's
    content that keeps its `hash` and `prev_hash` passes.
  - A filtered export (`filtered: true`, set by any of `from`, `to`, `request_id` or `outcome`)
    binds its content but not that the rows are all of the matching rows in the chain, and it
    is not the complete log. `verify-head --require-complete` (Python SDK
    `require_unfiltered=True`, TypeScript SDK `requireUnfiltered: true`) fails it with reason
    `filtered_export`, and fails a head with neither marker with reason
    `completeness_unknown`.

  `audit-verify --head <file> --public-key <key>` also checks each head's signature against
  the live chain; an unsigned head or a bad signature is `head_invalid`. It accepts heads with
  and without the content binding, and legacy heads without `signed_at`, which `verify-head`
  fails as `undated`. `sandfort audit export` prints one stderr
  note with the signing key's fingerprint (first 16 hex characters of sha256 over the raw
  public key) when the trailer is a signed head; compare it with the fingerprint that
  `verify-head` prints and with the one the operator reads from the `audit keys` row of
  `python -m sandfort.admin_cli doctor`.
- An export ends in a signed head when the server has the chain key and the export holds at
  least one row (`src/sandfort/api/routes/audit.py`, `_export_lines`). The head names the last
  row of the export and its digest, and any of the `from`, `to`, `request_id` or `outcome`
  filters marks it `filtered`. An export with none of them is marked `unfiltered`
  (`src/sandfort/services/audit_head_markers.py`). An empty export, or a server without the
  chain key, ends in an unsigned `export_summary` that names no row, and `verify-head` exits 2
  on it.
- `audit-verify` and an unkeyed newest row (`src/sandfort/services/audit_chain.py`): with the
  chain key set, a chain whose newest row is unkeyed is reported as a `hash_mismatch` finding
  and `audit-verify` exits 3. It is an alarm, not a calm verdict: either the key was enabled
  after the last event, or keyed rows were deleted, and the rows alone cannot say which.
  Do not write an event to clear it. Compare the live chain against an earlier export with
  `audit-verify --head <earlier export>`.
- Verify from an anchor: `GET /v1/audit-events/verify?from_id=<audit event id>` starts the walk
  at that row instead of the first one (`src/sandfort/api/routes/audit.py`, commit 175ec2a).
  The response then carries `anchor_id` with the id you passed; a full walk leaves the field out.
  What it proves: the anchor row's own hash is recomputed and must match, and every row after it
  is checked as in a full walk (its hash, and its `prev_hash` against the row before it), so the
  chain from the anchor to the newest row is intact. What it does not prove: nothing before the
  anchor is checked, and the anchor's link to the row before it is not compared (the walker
  seeds from the first row it sees; the anchor's stored `prev_hash` is covered by its own hash,
  but nothing checks that it equals its predecessor's hash). Altered or removed history before
  the anchor therefore stays undetected by this call. Like a full walk, it cannot tell a
  consistent rewrite of the later rows from the original: to catch that, keep the anchor's
  `hash` and the reply's `last_hash` from an earlier `audit-export` or verify and compare them.
  Use a full walk, or `audit-verify`, to cover the whole history. An id that does not exist or
  belongs to another organization answers 404.
- Historical `link_broken` findings: before 6fe71aa, concurrent audit appends for the same org
  on Postgres could read the same chain head and both link to it, which forked the chain.
  Verify reports such rows as `link_broken`. None of these is a `hash_mismatch`: no event was
  altered. Appends are now serialised per org with a Postgres advisory transaction lock, and
  SQLite deployments were never affected. Breaks that already exist stay in the chain (an audit
  trail is not rewritten), so verify keeps reporting them; all of them predate the fix. On the
  hosted beta only 3 of the 5 evaluation orgs have such breaks; the other orgs verify clean.
- Re-anchor rule (`src/sandfort/services/audit_chain.py`, `src/sandfort/admin_cli.py`, commit
  d96b196): an operator can acknowledge an org's historical findings with the admin command
  `audit-reanchor --org <id> --note <text>`, which appends one `audit.chain_reanchored` event
  (actor `platform_admin`, details `acknowledged_through`, `findings`, `note`; see
  `docs/operations.md`). Since commit 100d088 the record can also name who acted and why: the
  options `--operator <name>` (1 to 255 characters) and `--reason-code`
  (`incident_acknowledged`, `migration` or `other`) are given together and are stored as
  `operator` and `reason_code` in the same details. Without them the event has neither, as the
  events written before that commit; the event's actor stays `sandfort-admin`, so `operator` is
  the name the person running the command chose to give, not an authenticated identity. The
  rule:
  - It acknowledges, it never hides. No row is changed or removed and the walker still finds
    every break. Verify only reports the findings on rows up to `acknowledged_through` apart, in
    `acknowledged_findings` (API) or in the `(M acknowledged finding(s))` suffix of
    `audit-verify`, and `reanchored_by` names the event. The `reanchor` object of the verify
    reply carries that event's `operator`, `reason_code`, `note`, `findings`,
    `acknowledged_through`, `event_id` and `occurred_at`, so the verify alone says who
    acknowledged what and why (`operator` and `reason_code` are `null` for an event written
    without them; the object is left out while there is no re-anchor). The listed `findings`
    hold only unacknowledged ones.
  - The full history stays in the export: `audit-export` and `GET /v1/audit-events/export`
    return the broken rows and the re-anchor event like any other row, and the note records why
    the operator accepted them.
  - Any later break still fails verify (`ok` false, exit 3): a finding on a row after
    `acknowledged_through`, including the re-anchor event itself, is not acknowledged. An event
    that names itself or a later row, lacks a row id or did not succeed acknowledges nothing.
  - Only the latest re-anchor event counts. The command writes nothing when the org has no
    unacknowledged findings.
  - The event is an ordinary chained, audited row: it shows that an operator accepted the
    findings and when. It does not show that they were harmless; that is the operator's note.
- Retention: `SANDFORT_AUDIT_RETENTION_DAYS` (`0` = keep forever) with a pass every
  `SANDFORT_AUDIT_RETENTION_INTERVAL_S` (`3600`). It prunes only the oldest prefix of an org's
  trail and never the newest row, and verification seeds from the first remaining row, so the
  rest of the chain still verifies. Export before you prune if you need the old rows.

### Exec command text (opt-in per organization)

By default an exec audit row holds only digests of what ran, as described under Redaction above.
An operator can make the rows of chosen organizations also carry the command text
(`src/sandfort/services/exec_transcript_audit.py`).

- Off by default. The operator lists the organizations in `SANDFORT_EXEC_TRANSCRIPT_ORG_IDS`,
  comma-separated (`org_a,org_b`). The variable is empty unless set. Each entry must be an org id
  (letters, digits and `_`, at most 30 characters), otherwise the server refuses to start with a
  message that names the variable and the entry's position, never its value
  (`src/sandfort/exec_transcript.py`). The setting is read at start, so a change needs a restart.
  Each `api` process reads its own environment, so on several nodes the variable must be the
  same on every one of them.
- There is no API switch. An organization cannot turn it on or off itself, and nothing in the
  API shows whether it is on. The operator sets it, on the organization's request.
- What is stored: the `toolbox.process.execute` and `toolbox.process.code_run` rows of a listed
  organization gain `command_text`, `command_truncated` and `command_redacted`. `command_text`
  is the `command`, or the `argv` joined as a shell line (`shlex.join`), or the `code` of a code
  run. It is redacted first and then cut to 512 characters. Redacting before the cut means a
  secret that crosses the cut is still matched whole. `command_redacted` is `true` when a
  `[redacted]` marker was put in.
- Only the first 8,704 characters (the stored 512 plus 8,192 more) are redacted, and an `argv`
  is joined only that far, because a request body can be 16 MiB and the work runs on the api's
  event loop. `command_truncated` is `true` when the command is longer than that window or the
  redacted text is longer than 512 characters. When the window ends inside a URL authority (a
  userinfo longer than 8,192 characters), everything after `://` is replaced too.
- The digest is of the stored text for a listed organization. The value under `command`, `args`
  (the `argv` of an execute) or `code` is replaced by `command_text` before the row is written,
  so its keyed digest and length describe the stored text, not what ran. A digest of the
  original next to the text with only the secret replaced would let a principal who can confirm
  a guess (the holder of the chain key, and before round 122 any reader of the row, when the
  digests were unsalted) test guesses for that secret, and its length would give the secret's
  length. `stdin` and the `args` of a code run keep a keyed digest of what was sent, or only its
  length without `SANDFORT_AUDIT_CHAIN_KEY` (B192). For an organization that is not listed every
  other digest is of what ran, keyed per organization since round 122 (B199), or only the length
  without the chain key. Rows written before round 122 keep their unsalted digest and are not
  rewritten. `stdin`, `env` values and the output are never stored as text.
- The row of an organization that is not listed is the same as before this setting existed.
- Control, format and separator characters are stored as visible escapes, after the redaction
  and before the cut. A control character (U+0000 to U+001F except tab and newline, U+007F, and
  U+0080 to U+009F) becomes `\xHH`. A format character (Unicode category Cf, which holds the
  bidirectional controls such as U+202E and U+2066, the zero-width space U+200B, the word joiner
  U+2060, the byte order mark U+FEFF, the soft hyphen U+00AD and the tag characters U+E0001 to
  U+E007F), a line or paragraph separator (U+2028, U+2029) and a lone surrogate become `\uHHHH`,
  or `\UHHHHHHHH` above U+FFFF. A fixed list of other characters a viewer shows as nothing is
  escaped the same way: the whole Unicode Default_Ignorable_Code_Point set, which adds the Hangul fillers (U+115F,
  U+1160, U+3164, U+FFA0), the variation selectors (U+FE00 to U+FE0F and U+E0100 to U+E01EF),
  the combining grapheme joiner U+034F, the Khmer inherent vowels U+17B4 and U+17B5, the
  Mongolian variation selectors and the reserved default-ignorable code points. So are every
  space separator other than U+0020 (for example the no-break space U+00A0 and the ideographic
  space U+3000), which reads as a space but is not a word separator to a shell, the Braille
  blank U+2800, the musical symbol null notehead U+1D159 and the Khitan small script filler
  U+16FE4, which is valid in a Python name. A character outside this list that a font draws as
  blank is stored as sent. An emoji's presentation selector is therefore stored as `\ufe0f` after the
  emoji. The hex is lowercase. Tab and newline are kept as sent on purpose,
  because a viewer shows them as the whitespace that ran. A backslash is doubled only when the
  next character is `x`, `u`, `U`, a backslash or a character that is escaped, so ordinary text,
  tabs and newlines are stored as sent. The form is reversible: read `\\` as one backslash,
  `\xHH`, `\uHHHH` or `\UHHHHHHHH` as that character, and any other backslash as itself. An escape
  counts with its full length toward the 512 characters, and the cut never splits one. The rule
  is in `src/sandfort/services/exec_transcript_audit.py`.
- The `toolbox.process.execute` or `toolbox.process.code_run` row is written before the command
  runs, so it holds no exit code and no output. For a listed organization a second row,
  `toolbox.process.execute.completed` or `toolbox.process.code_run.completed`, is written after
  the call ended (`src/sandfort/api/routes/toolbox/process_audit.py`). It has the same request id,
  actor, target, ip and user agent as the first row, the first row's id under `exec_audit_id`,
  and a `result`:
  - `exited`, outcome `success`, with `exit_code` and `stop_reason` (for example `oom_killed`, or
    `null`).
  - `timed_out` or `client_disconnected`, outcome `success`, with `stop_reason` and no exit code.
  - `failed`, with the `status` and `error_code` the client was told and no exit code. The outcome
    is `denied` or `error` as for the `request.denied` and `request.failed` rows, and the
    request then gets no `request.denied` or `request.failed` row, because this row states the
    refusal.
  - `cancelled`, outcome `error`, when the request itself was cancelled, for example when the
    api process stops.
- The completion row holds no stdout, no stderr and no command text. A replay of a keyed exec
  runs nothing and writes no completion row. The completion row is best effort: when it cannot
  be written the server logs the failure and still answers, because the command already ran.
  An organization that is not listed gets no completion row.
- Cancellation and the completion row. The row is written by a task of its own, so a second
  cancellation of the request (a server that stops while the row is written) does not stop the
  write. The server logs that the request was cancelled while the row was written, and the
  write goes on. If the write itself is cancelled, for example because the event loop shuts down
  before it finished, the row is lost and the server logs `completion audit row of <id> not
  written: cancelled`. A cancellation that lands after the first row was committed and before
  the call starts writes the `cancelled` row too. One that lands during the commit of the first
  row cannot tell whether that row was kept, so no completion row is written and the server logs
  that the first row may not be kept. Only the server cancels a request this way: a client that
  disconnects is recorded as `client_disconnected`. An unexpected error is logged by the error
  handler that answers it, and the completion row adds no log line of its own.
- The redaction (`redact` in `src/sandfort/services/issue_text.py`) replaces each of these with
  `[redacted]`: PEM and PGP private-key blocks (an unterminated block to the end of the text),
  `sf_` keys and `sfs_`, `sfe_` and `sfe2_` tokens with their signature part, `Bearer` and
  `Basic` credentials, `SANDFORT_*=value` pairs, and the userinfo of a URL (the scheme and host
  stay).
- Limits of the redaction: it is a list of patterns, not a guarantee. A secret in any other form
  is stored as sent, for example a password given as a plain argument (`mysql -pSECRET`), a token
  in a header other than `Authorization`, an `export TOKEN=...` whose name does not start with
  `SANDFORT_`, a cloud provider key, or a secret the command builds from pieces. Visible
  characters are stored as sent, so a look-alike letter (a Cyrillic `а` in place of a Latin `a`)
  still reads as its look-alike. A client that turns this on should keep secrets out of command
  lines and pass them in `env`, whose values leave no trace in the row (only the variable names
  are kept). `stdin` is never stored as text either. Since round 119 (B192, BREAKING for a
  client that read `details.stdin.sha256`) the row keeps, for every organization, its exact byte
  length and, only when `SANDFORT_AUDIT_CHAIN_KEY` is set, `redacted-hmac-sha256:<hex>`, an
  HMAC-SHA256 under the organization's key `HMAC-SHA256(derived, "org:" + org_id)`, where
  `derived = HMAC-SHA256(chain_key, "sandfort/audit/input-digest/v1")`. The `args` of a code run
  for a listed organization get the same treatment. A reader of the audit log can no longer
  confirm a guess of a short stdin secret (a password piped to `docker login --password-stdin`)
  by hashing it offline, and a principal of another organization on the same deployment cannot
  compute the value with an exec of its own, because the key differs per organization. Limits:
  whoever holds the chain key (the operator, or anyone who can read the api's environment) can
  still compute the value of a candidate stdin for any organization. A principal with
  `toolbox` and `audit:read` in the same organization can confirm a guess online, one exec per
  guess: send the candidate as stdin and compare its row with the target row. The same stdin
  under the same key gives the same value in every api process for one organization, so two
  rows of that organization show when the same input was sent. The exact byte length is still
  stored, which narrows a guess and reveals a password's length.
  Rows written before round 119 keep their unsalted digest and are not rewritten. Since round
  122 (B199, BREAKING for a client that read `details.command.sha256` and the like) every other
  value under `stdin`, `command`, `code`, `args`, `cmd` and `token`, at any depth and for every
  organization, keeps the same `hmac_sha256` and `length` entry under a separate key:
  `HMAC-SHA256(org_field_key, path + 0x00 + tag + value)`, where
  `org_field_key = HMAC-SHA256(HMAC-SHA256(chain_key, "sandfort/audit/field-digest/v1"),
  "org:" + org_id)`, `path` is the compact JSON list of the keys from the top of the details
  to the value (`null` for a list item, so `["command"]` for an execute), and `tag` is `s` for
  text, `b` for bytes and `j` for a JSON value such as an argument list. A label or another
  caller-named value therefore never gives the digest of a stdin or a command, and a list never
  gives the digest of its JSON text. The limits above apply to these keys too. Rows written
  before round 122 keep their unsalted digest of those keys. Pass a secret through `env` when
  that matters.
- The text is part of the hash chain like the rest of the details, so it cannot be removed from
  a row later without breaking verification. It goes with every export and every read of the
  audit log, and it goes only when the row is pruned by retention or deleted with the
  organization's data.

### Egress traffic summaries

This is in release `0.1.0b98` (tag `v0.1.0-beta.98`, backlog B5, round 120). It is off until an
operator sets it up (see `docs/operations.md`, Egress traffic summaries): the report route is
not mounted unless `SANDFORT_EGRESS_REPORT_ROUTE_ENABLED` and `SANDFORT_EGRESS_SECRET` are set,
and the proxy report interval `SANDFORT_EGRESS_REPORT_S` defaults to `0`, which sends no report.
No file under `deploy/` sets these variables. It has not been turned on and checked on a live
deployment (phase 6 in `docs/egress-v2-design.md`).

The egress proxy counts its decisions per sandbox and sends the counts to the api. The api adds
them to buckets. A closer in every process that runs workers writes one `sandbox.egress_summary`
row per bucket once its time window is over. The row is an ordinary chained audit row (actor
type `system`, no actor id, target type `sandbox`, target the sandbox id, outcome `success`).

- Only sandboxes with an `egress_allowlist` get rows. The report path is the egress proxy, and a
  sandbox without an allowlist does not use it.
- A window is a UTC multiple of `SANDFORT_EGRESS_SUMMARY_WINDOW_S` (900, 1800 or 3600, default
  3600). A row is written 10 to 12 minutes after its window ends: the closer closes a window
  605 seconds after its end on the database clock and runs once a minute. Only a process that
  runs workers writes rows.
- The details hold counts and times only, never host names, addresses, ports or credentials:

  | Key | Meaning |
  |---|---|
  | `window_start`, `window_end` | the window, ISO 8601 UTC, end exclusive |
  | `allowed` | tunnels the proxy admitted |
  | `denied` | refusals by class, an object with the class names that occurred (`allowlist`, `port`, `blocked_address`, `cap_sandbox`, `resolve`, `upstream`, `tls_bridge`, `other` and the other per-sandbox classes) |
  | `unknown` | refusals whose class this api version does not know |
  | `dropped` | connections that broke or timed out, or clients that hung up, before the proxy answered. A connection already counted as `allowed` is not counted again as `dropped` (a tunnel that ends is not a decision) |
  | `cap_hits` | the count of `denied.cap_sandbox` (the per-sandbox connection limit), repeated for convenience |
  | `carried` | decisions that arrived after the row's own window had closed (see below) |
  | `carried_from` | start of the earliest window that the carried counts, or any loss that marks the row, reach back to. `null` when nothing reaches before the row's own window |
  | `lost` | an upper bound of the decisions the proxy reported under this sandbox as undeliverable |
  | `complete` | `true` only when none of the conditions below held |

  `dropped` is a decision count: the proxy saw a connection and could not answer it. `lost` is
  not a decision count. It is what the proxy reported under this sandbox as undeliverable, for
  example because its queue overflowed or because the api answered a body with a conflict
  (another sender used the proxy's instance id, or the api's state went back after a restore).
  Do not add `lost` to the other counts.
  - Decisions the proxy cannot attribute to a sandbox never reach any row's `lost`. That is
    the case for a body the api refuses with a signed reject, a sandbox pushed out of the
    proxy's tally and a body that cannot be encoded. They show only as incomplete rows, through
    the proxy's loss interval.
  - After a conflict caused by another sender the proxy's body is in `lost` only and in no
    count. `lost` can include decisions that are also in a count in one case: the api counted a
    body, the acknowledgement did not reach the proxy, and the resend was answered with a
    conflict (for example on an api process whose clock is tens of seconds off).
- Stored counts saturate at 2^53 - 1.

What a row promises, and what it does not:

- The decision counts (`allowed`, `denied`, `unknown`, `dropped`) are a lower bound of what
  the proxy decided for that sandbox in the tallies whose end falls in that window on the api's
  clock. A decision in the last report interval of a window can count in the next row. No
  decision is added to a count twice (`lost` is the one figure that can overlap a count, see
  above). A report whose window had already closed when it arrived is counted in the open
  window of the database clock as `carried`, with `carried_from` set, and that row is never
  complete.
- `complete: true` means that none of these held when the row was written:
  - a loss: the api had stored a loss interval that touches this window for a proxy process
    that reported this sandbox in this window, or a per-sandbox `lost` for this sandbox whose
    origin reaches into this window, or the row has `carried` or `lost` above 0;
  - a missing record: the api has no record of one of those proxy processes any more (records
    are deleted 7 days after the process was last heard from);
  - silence: one of those proxy processes had not sent its final report and its last
    acknowledged tally ended before 65 seconds after the window end;
  - a successor: one of them was first seen at or after the window start while another proxy
    process had stopped without a final report up to 24 hours before it and acknowledged
    nothing after that. A process that stopped earlier than that is not caught.

  `complete: true` does not mean nothing was lost. A loss the api learns later never changes a
  written row. A row can be incomplete with `carried_from` null, for example when silence marks
  it and the last acknowledged tally of that proxy process ended inside the window.
- A missing row means no report arrived for that sandbox and window, or that the sandbox had no
  decision and no `lost` in it. It never means there was no traffic.
- The rules for `complete` over-mark in two ways. A proxy process keeps at most 8 separate loss
  intervals and merges the two closest when a ninth arrives, so a window between two losses is
  marked only when more than 8 separate losses of that process are pending and the merge closes
  the gap over it. An unclean stop of
  any proxy process in the deployment marks the first window of every proxy process first seen
  within the next 24 hours, on any node, even when the stopped process lost nothing, because
  the api cannot tell.
- A stored loss interval list of a proxy process that does not parse, including text that is
  not JSON on SQLite, is read as a loss over every window, so every row that lists that process is `complete: false` and its `carried_from`
  is not moved, the pass logs one error per pass naming the process and never the stored value,
  and the row is left as it is until the process record is fixed by hand or removed 7 days after
  its last report.
- A report for a sandbox is taken for 24 hours after the sandbox is deleted. After that it is
  ignored.
- Node-level refusals are never in a row: a missing or wrong credential (`credential`), a
  method other than CONNECT (`method`), the cap on unauthenticated connections per source
  (`cap_source`) and the global connection ceiling (`cap_global`). The proxy's node counters
  in `/metrics` keep them (`docs/operations.md`, Egress decision counters).

Losses with no mark in any row:

1. A proxy the api never accepts (secret mismatch, a clock more than 30 seconds off, the route
   off, no network, or every report dropped on the path). It keeps its counts and resends. What
   its queue cannot hold is reported as `lost` once contact exists. A crash before contact
   loses the rest.
2. A proxy process that dies before any of its reports was ever acknowledged. The api has no
   record of it, so the successor rule cannot see it. At most its queue is lost.
3. A sandbox whose decisions in a window were all in a lost tally. It has no row for that
   window. A neighbouring row of the same sandbox shows `lost` or `carried_from` when the proxy
   could still attribute the loss.

More limits:

- The part of a loss older than 7 days marks nothing: a loss origin is moved to at most 7 days
  before the report. A report whose tally ended more than 6 days before it arrived is stored
  as lost, not counted.
- Reporter records unseen for 7 days are deleted.
- After a change of `SANDFORT_EGRESS_SUMMARY_WINDOW_S`, buckets stored under the old size close
  with their own bounds, so rows of both sizes can cover one old window for a sandbox. Each
  decision is counted once. A per-sandbox loss mark reaches every bucket of the sandbox, of
  either size, that exists when the loss is stored and ends after its origin. A bucket of the
  new size made later for the same period is not marked by it, so for one old window a row of
  one size can be incomplete while the overlapping row of the other size is complete (unless
  the proxy's loss interval marks it, as for any row whose window it touches). A sandbox with
  no bucket at that time gets no mark.
- After a database restore the api's state goes back. A report from a proxy process the api no
  longer knows, with a sequence number above 1, is recorded as lost and not counted. A report
  that is behind the restored state is a conflict, and the proxy records it as `lost`.
- Api processes need synchronized clocks. A row is placed by the end of the proxy's tally on
  the api's clock.

Read the rows with the audit routes. For one sandbox in one day, filter by action and target:
`GET /v1/audit-events?action=sandbox.egress_summary&target_id=<sandbox id>&from=<time>&to=<time>`.
The summary rows carry no secret. The same row goes with every export and every read, and it
stays until retention prunes it or the organization's data is deleted.

## Usage metering

- `vcpu` and `memory_mib` are allocated time: an interval opens when a sandbox enters
  `started` and closes on `stopped`, `destroyed` or `error`. Two vCPUs for one hour are 7200
  vCPU-seconds.
- `disk_gib` is sampled, not allocated: the size of the container's writable layer, sampled
  every `SANDFORT_METERING_SAMPLE_INTERVAL_S` (`300`) for started sandboxes. It is not the
  requested `disk_gib`, and it excludes named volumes and the image. A driver that cannot
  report a size skips the sample.
- Hourly rollups (`SANDFORT_METERING_ROLLUP_INTERVAL_S` `3600`, recomputing the last
  `SANDFORT_METERING_ROLLUP_LOOKBACK_HOURS` `3` completed hours). `SANDFORT_METERING_ENABLED`
  (`true`) switches the worker.
- `GET /v1/org/usage?from=&to=` returns one total per dimension (a timestamp without an offset
  is UTC). Add `group_by=sandbox` or `group_by=label:<key>` for chargeback; sandboxes without
  the label form the `null` group. Grouped totals come from the raw intervals, because
  rollups are per org and cannot be split. Any other `group_by` is a 422. `group_by` is in
  the pinned OpenAPI spec.
- Metering records allocation; it does not imply billing.

## Webhooks

- Emitted event types: the server emits 6 types today, all for sandboxes: `sandbox.created`,
  `sandbox.started`, `sandbox.stopped`, `sandbox.deleted`, `sandbox.error` and
  `sandbox.issue_reported` (`src/sandfort/services/emitted_events.py`). Delivery is at least
  once.
- Not emitted yet: the catalog in `src/sandfort/domain/events.py` also names
  `sandbox.auto_stopped`, `snapshot.created`, `snapshot.active`, `snapshot.error`,
  `snapshot.deleted`, `volume.created`, `volume.deleted` and `quota.exceeded`, but no code path
  sends them. A filter entry for one of them is refused: `POST /v1/webhooks` and
  `PATCH /v1/webhooks/{id}` answer 422 `VALIDATION_ERROR` on `event_types`, and the message names
  every entry that matches no emitted type. An entry is valid when it matches at least one
  emitted type: `*`, `sandbox.*` and each of the six exact names are valid, and so is an empty
  list. An endpoint stored before the check keeps its filter and keeps working, and a `PATCH`
  that does not send `event_types` is not checked.
- An auto stop arrives as `sandbox.stopped` with `stop_cause` `auto_stop`.
  `sandbox.auto_stopped` is an audit action, not a webhook event.
- Payload: the signed body is a JSON object with `id` (the `webhook-id`), `type`, `created_at`
  and `data`. For the five lifecycle types `data` holds `sandbox_id`, `state`, `reason`,
  `error_code` and `stop_cause` and nothing else. An endpoint whose filter is `*` or empty
  receives these events for every sandbox in the organization.
- `sandbox.issue_reported` is sent once for each new issue report (see "Issue reports"), and its
  `data` holds `sandbox_id`, `report_id`, `category`, `redacted` and `state` and nothing else,
  never the summary or the detail. An endpoint whose filter is empty, `*`, `sandbox.*` or
  `sandbox.issue_reported` receives it.
- Filters per endpoint: `*`, an exact type, or `prefix.*`; an empty list means all events;
  at most 32 filters.
- Signing follows Standard Webhooks. Headers `webhook-id` (stable per event, use it to
  deduplicate), `webhook-timestamp` (unix seconds) and `webhook-signature`, whose value is
  `v1,<base64 HMAC-SHA256>` over `id.timestamp.payload` (two space separated entries while a
  rotation window is open, see "Replacing a webhook secret"). The secret starts with `whsec_`
  and is shown once, in the create response or in the rotate response that made it. Receivers
  should reject timestamps more than 300 s off.
- Delivery: a 2xx is success. Anything else, including a redirect (never followed) or a
  transport error, is retried; there are 6 attempts. The schedule holds delays of 1, 5, 25, 60 and 300 s, but the
  dispatcher looks for due deliveries every `SANDFORT_WEBHOOK_DISPATCH_INTERVAL_S` (default
  5 s), so the first retry comes about 5 s after the failure.
  The timeout is 10 s per attempt (`SANDFORT_WEBHOOK_TIMEOUT_S`). After 50 consecutive failed
  attempts the endpoint is disabled and `webhook.endpoint_disabled` is audited. A redelivery
  requeues a delivery. After an attempt the dispatcher writes only the failure count and, at
  the threshold, `enabled`, so a `PATCH` that lands while an attempt runs is kept. An endpoint
  that a `PATCH` disabled meanwhile is not audited as disabled by failures. A `PATCH` in turn
  writes only the fields its body names, so a failure count or an automatic disable that the
  dispatcher writes while the `PATCH` runs is kept too. A `PATCH` with `"enabled": true` resets
  the count only when the endpoint is still disabled at the moment the `PATCH` writes. The
  `changed` and `failure_count_reset` details of `webhook.endpoint_updated` describe the change
  against the endpoint as the `PATCH` read it.
- Receiver URLs (`src/sandfort/webhooks/ssrf.py`): no userinfo, ports 80, 443 or 8000-9000
  only, and every resolved address must be public. Loopback, private, link-local and cloud
  metadata addresses are rejected; `SANDFORT_WEBHOOK_ALLOW_PRIVATE_NETWORKS` (`false`) admits
  the first three, never the metadata addresses. The delivery connects to the vetted IP, so a
  second DNS answer cannot redirect it. A name the resolver reports as not existing is a 422
  (`details.reason` `not_resolved`); a resolver that times out or fails is retried once and then
  answers 503 `DNS_UNAVAILABLE` (`details.reason` `dns_unavailable`, `Retry-After`), never a
  claim that the host does not resolve. Each lookup is capped at 2.5 s.
- Secrets are encrypted at rest with `SANDFORT_WEBHOOK_SECRET_KEY` (a Fernet key). A server
  that has the key stores every new secret encrypted (a `SecretBox` marker prefix plus the
  Fernet token). The key is required when `SANDFORT_ENV=prod`: the server refuses to start in
  prod without it. Outside prod an empty key is allowed and stores new secrets in plaintext;
  a secret stored in plaintext before the key was set is still read as is. Set the key before
  you create endpoints you care about.
- `SANDFORT_WEBHOOK_REQUIRE_HTTPS` (`false`) rejects `http` URLs at registration and at
  delivery; it is forced on in `prod`.
- The hosted beta sets both `SANDFORT_WEBHOOK_REQUIRE_HTTPS` and `SANDFORT_WEBHOOK_SECRET_KEY`:
  webhook URLs on the beta must use `https`, and webhook secrets are encrypted at rest.

### Receiving deliveries

A receiver does three things in this order: verify, then deduplicate on `webhook-id`, then
process. Verify against the raw request body, as received, before you parse it. A body that was
parsed and serialized again no longer matches the signature.

1. Verify. `sandfort_sdk.verify_signature(secret, headers, body)` (Python) and
   `verifyWebhook(secret, headers, body)` (`@sandfort/sdk`, TypeScript) check the three headers,
   the HMAC-SHA256 over `id.timestamp.body` and the timestamp, which defaults to 300 s of
   tolerance (`tolerance_s`, `toleranceS`). Any one of several `v1` entries may match. Both
   raise `WebhookVerificationError` for a missing header, a stale timestamp or no match. Python
   also refuses a delivery that carries `webhook-id`, `webhook-timestamp` or `webhook-signature`
   twice, because a multi-value header mapping answers `headers["webhook-id"]` with the first
   value while the signature may cover another. Both refuse an empty secret, so read the secret
   from configuration and fail at start when it is unset. The error text holds neither the
   secret nor the signature. Answer a refused delivery with a 4xx and do not read its body.
2. Deduplicate. Delivery is at least once, and an event sent to two endpoints carries the same
   `webhook-id`. Keep the ids you have handled and answer 2xx for one you have seen. Record the
   id in the same transaction as the work, or make the work safe to repeat, so a crash between
   the two cannot lose or double an event.
3. Process, then answer 2xx within the 10 s attempt timeout. Anything else is retried, so queue
   slow work instead of doing it in the request.

```python
import json
from sandfort_sdk import WebhookVerificationError, verify_signature

def receive(headers: dict[str, str], raw_body: bytes) -> int:
    try:
        verify_signature(SECRET, headers, raw_body)
    except WebhookVerificationError:
        return 400
    message_id = {name.lower(): value for name, value in headers.items()}["webhook-id"]
    if already_handled(message_id):  # your store
        return 200
    handle(json.loads(raw_body))  # then record the id with the work
    return 200
```

`verify_signature` takes one secret. While you replace a secret (next section), call it once
per secret and accept the delivery when either call returns.

### Replacing a webhook secret

`POST /v1/webhooks/{id}/rotate-secret` replaces the signing secret of an endpoint and returns the
new `whsec_` secret once, in `secret`, next to `previous_secret_expires_at`. No later answer
returns it, and `PATCH /v1/webhooks/{id}` never changes a secret. The call needs `webhooks:write`
and a key without sandbox labels (403 otherwise), and another org's endpoint answers 404
(`src/sandfort/api/routes/webhook_rotate.py`).

1. Rotate. The optional body `{"expires_in_s": N}` sets how long the old secret keeps signing:
   0 to 604800 seconds, 86400 (one day) when the body or the field is left out. From the
   rotation until `previous_secret_expires_at` every delivery, retries and redeliveries
   included, carries two `v1` entries in `webhook-signature`: the new secret's first, then the
   old secret's. From that moment on only the new secret signs. `"expires_in_s": 0` switches at
   once and keeps no old secret, so deliveries already on their way fail on a receiver that
   does not have the new secret yet.
2. Give the receiver the new secret. A receiver that verifies with either secret accepts every
   delivery of the window, because the verifiers of both SDKs accept any one matching `v1`
   entry. `sandfort_sdk.verify_signature` and `verifyWebhook` take one secret per call, so a
   receiver that holds both calls once per secret. A receiver that still has only the old secret
   keeps working until the window ends.
3. Drop the old secret from the receiver before `previous_secret_expires_at`.

A rotation while a window is open replaces the window: the secret in use becomes the previous
one, the older one stops signing at once, and the new window starts from this call. So at most
two secrets sign a delivery. Two rotations of one endpoint that run at the same moment cannot
both win: the second answers 409 `CONFLICT` with `details.reason` `concurrent_update`, and a
retry rotates again. The old secret is stored sealed with `SANDFORT_WEBHOOK_SECRET_KEY`, like the
current one (a secret stored in plaintext before the key was set is sealed when it becomes the
old one). After its window ends it no longer signs, and a sweep clears it from the row
(`ExpiredSecretSweep` in `src/sandfort/services/webhook_rotation.py`). The webhook dispatcher
runs that sweep at most once every 300 s while `SANDFORT_WEBHOOK_DISPATCHER_ENABLED` is true,
and the gc runs it on every pass (every `SANDFORT_GC_INTERVAL_S`, default 300 s) while
`SANDFORT_GC_ENABLED` is true. Both are true by default. In a process that runs neither worker
the old secret stays in the row until the next rotation or the deletion of the endpoint. The
current secret is never touched by that sweep. Each rotation writes one `webhook.secret_rotated` audit row
whose details are `expires_in_s`, `previous_secret_expires_at` and `replaced_window` (true when
a window was still open), never a secret. `GET /v1/webhooks/{id}`, the list and the `PATCH`
answer carry `previous_secret_expires_at` while a window is open and null otherwise. The create
and delete answers always carry null. Every delivery attempt signs with the secrets of one read
of the endpoint row. An attempt that read the row just before a rotation still carries only the
old signature, so with `"expires_in_s": 0` a delivery already on its way can arrive signed with
the old secret alone right after the rotate answer. The CLI command is `sandfort
webhook rotate-secret <id> [--expires-in-s SECONDS]`, which prints the new secret only with the
global `--json` and `--show-secret`. The CLI refuses to send the rotation, before any request,
unless the secret will be shown or `--discard-secret` is given, because the new secret is
returned only to the rotate call. A lost rotate answer is recovered by rotating again only while
the receivers accept both secrets, since a second rotation inside the window ends the old secret
at once. The SDK methods are `client.webhooks.rotate_secret(id,
expires_in_s=...)` (Python, sync and async) and `client.webhooks.rotateSecret(id, { expiresInS
})` (TypeScript).

#### Fallback: two endpoints

On a server that does not have the rotate route yet, or when the old and the new
secret must be told apart by endpoint, replace a secret with two endpoints. To replace a secret
without a gap in deliveries, run two endpoints for a while:

1. Create a second endpoint with the same `url` and `event_types` and with `"enabled": false`, so
   that it receives nothing before the receiver knows its secret. An endpoint is disabled after 50
   failed attempts in a row, so an enabled endpoint with an unknown secret can end up disabled.
   Create does not refuse a URL that another endpoint already uses. Store the new `whsec_` secret
   from the create answer.
2. Make the receiver accept a signature made with either secret. Once it does, enable the new
   endpoint with `PATCH /v1/webhooks/{new}` and `"enabled": true`. Each event is now delivered once
   per endpoint with the same `webhook-id`, so deduplicate on `webhook-id`.
3. Before you delete the old endpoint, wait until `GET /v1/webhooks/{old}/deliveries?state=pending`
   returns no delivery. Read every page, not only the first. The server scans at most 1000 rows
   per request, so when the endpoint has many older deliveries a page can be empty while a pending
   one exists further on. Repeat the request with `cursor` set to the `meta.next_cursor` of the
   previous answer, with the same `state` filter, until `meta.next_cursor` is `null`. Only a pass
   that ends with a `null` cursor and no row on any page shows that none is pending. Deleting an
   endpoint also deletes its deliveries, so a retry still due on it would be lost. With the default
   settings and no backlog a delivery makes its last attempt about 8 minutes after it was created
   (delays of 1, 5, 25, 60 and 300 s, a 5 s dispatch interval and a 10 s timeout per attempt). The
   8 minutes are the usual wait with no backlog and not an upper bound, because an endpoint sends
   one delivery at a time and a backlog delays its retries.
4. Delete the old endpoint and drop the old secret from the receiver.

An event reaches the new endpoint only when the dispatcher hands it out after the endpoint is
enabled, so an event from before step 2 can reach the old endpoint alone. The create and the
delete are audited as `webhook.endpoint_created` and `webhook.endpoint_deleted`.

## Issue reports

A report lets code in a sandbox, or the person who runs it, record a problem it found in its own
isolation. A report records a problem and does not fix it: the server changes nothing in the
sandbox, its network policy or its keys because of a report. The summary and the detail come from
code in the sandbox, so they are untrusted input. Do not hand them unreviewed to an automated
agent, a shell or a template.

- Routes and scopes. `POST /v1/sandboxes/{sandbox_id}/issues` files a report and needs
  `sandboxes:write`. It answers 201 with `id` (the id of the audit row), `sandbox_id`,
  `category`, `summary`, `detail`, `redacted`, `sha256` and `created_at`.
  `GET /v1/sandboxes/{sandbox_id}/issues` needs `sandboxes:read`, takes no query parameters and
  lists the newest 200 reports of the sandbox, newest first. There is no new scope. Issue reports
  are audit rows, but unlike `GET /v1/audit-events` they are readable with `sandboxes:read`, and
  by label-scoped keys for the sandboxes inside their labels. A key with `sandbox_labels` gets 404
  for a sandbox outside its labels.
- Fields. `category` is one of `isolation_escape`, `network_policy`, `credential_exposure`,
  `resource_limit`, `audit_gap` and `other`. `summary` is 1 to 200 characters and `detail` is up
  to 2000 characters (default empty). A control character other than newline and tab, an
  invisible or bidi character, an unknown category, an unknown field and a text over its bound
  before or after redaction answer 422 `VALIDATION_ERROR`.
- Which sandboxes. A missing sandbox, another organization's sandbox, a sandbox outside the key's
  labels and a destroyed sandbox answer 404 on `POST`. A stopped sandbox may report. The reports
  of a destroyed sandbox stay listed.
- Limits and duplicates. A sandbox may file 10 reports and a key 30 in a rolling hour, counted
  from the audit rows. The next one answers 429 `RATE_LIMITED` with `details.retry_after_s`
  (1 to 3600) and a `Retry-After` header. A report identical to one filed for the same sandbox
  in the last 24 hours answers 200 with that earlier report, writes nothing and counts against
  no limit. Only the newest 200 rows are compared. The limits hold under parallel requests:
  reports of one org are counted and written one at a time (a lock on the org row on Postgres,
  the single writer lock of the transaction on SQLite), so parallel reports never store more
  than the limit and parallel identical reports store one row.
- Redaction and its limits. Private key blocks, `sf_` keys, `sfs_`, `sfe_` and `sfe2_` tokens,
  `Bearer` and `Basic` credentials, `SANDFORT_*=value` pairs and the userinfo of a URL are
  replaced by `[redacted]`, and `redacted` is then true. Redaction is best effort and pattern
  based, so a secret in another form is stored as written. `sha256` is unsalted, so a short text
  that someone can guess can be confirmed against it.
- Audit. Each new report writes one audit row with the action `sandbox.issue_reported`, the
  sandbox as target and the redacted text in `details`. A successful listing leaves at most one
  `audit.read` row with `route` `issues` per key in an hour. The row is per key and hour across
  all sandboxes, so it does not name the sandbox that was read. A refused listing leaves none.
- Webhook. Each new report publishes the event `sandbox.issue_reported` in the same transaction
  as the audit row. The webhook event `sandbox.issue_reported` carries `sandbox_id`, `report_id`,
  `category`, `redacted` and `state`, and never the summary or the detail (see "Webhooks").

## Data retention and deletion

| Data | What happens |
|---|---|
| Sandbox delete | The container is force-removed with its writable layer and anonymous volumes. The sandbox row stays as a `destroyed` tombstone; nothing purges it. |
| Named volumes | Separate from sandboxes. Delete is refused (409) while a sandbox mounts the volume. |
| Snapshot delete | Refused (409) while a sandbox uses it. Otherwise the image is removed (best effort, a failure is logged) and then the row. |
| Orphans | A garbage collector removes untracked `sandfort-snapshot:` images and `sf-vol-` volumes after a grace period, and clears expired webhook previous secrets on every pass, as the webhook dispatcher also does (B184) (`SANDFORT_GC_ENABLED` `true`, `SANDFORT_GC_INTERVAL_S` `300`, `SANDFORT_ORPHAN_GRACE_S` `300`). |
| Command and session output | Held in server memory only, lost on restart. Each command keeps at most 10 MiB; past that the log is marked truncated. The budget is per organisation: 256 retained commands and 64 MiB. Past either, eviction stays inside the organisation that produced the output: its oldest finished logs go first, then the oldest chunks of its running logs. A global ceiling of 256 MiB across all organisations squeezes only the organisation that just wrote, so one organisation's output does not evict another's logs (`src/sandfort/toolbox/command_logs.py`). |
| Sandbox logs | Read from the container; they go when it does. |
| Usage intervals, rollups, outbox events, jobs | Kept; no purge job. |
| Webhook deliveries | Kept; no purge job. Deleting an endpoint deletes its deliveries. |
| Idempotency records | Expire after 1 day. |
| Audit | The only data with a retention setting (see Audit). |

Deleted data is unlinked by Docker, not securely wiped.

## Telemetry

- Nothing is sent to the Sandfort maintainer. The server process makes outbound HTTP only for:
  webhooks you configure; the OIDC key set fetch from `SANDFORT_OIDC_JWKS_URL` when SSO is
  configured; and forwarding to peer nodes when cross-node routing is configured. The Docker
  daemon pulls images from registries when you register a snapshot or build an image.
- Tracing: `SANDFORT_TRACING_EXPORTER` is `none` (spans stay in process; the default) or
  `console`. There is no network exporter. `SANDFORT_TRACING_ENABLED` defaults to `true`.
- `/metrics` is unauthenticated. Keep it inside the cluster.
- The browser web terminal (`GET /terminal`, served by the preview proxy) loads xterm.js 5.5.0
  from `cdn.jsdelivr.net`. The script and the stylesheet tag each carry a pinned `sha384`
  subresource-integrity hash and `crossorigin="anonymous"`, so the browser refuses a file whose
  bytes differ. The hashes belong to version 5.5.0 and must be recomputed when it changes. The
  page still needs the browser to reach `cdn.jsdelivr.net`. The `/console` page references no
  external URL.

## Isolation

Isolation is chosen per sandbox; see
[the isolation tiers page](https://docs.sandfort.dev/isolation-tiers.html) for measurements
and caveats. `container` is runc with namespaces, cgroups, seccomp and a reduced capability
set; it shares the host kernel, so a kernel exploit inside the sandbox reaches the host.
`gvisor` puts a user-space kernel between the code and the host kernel; it is not a hardware
boundary, and a bug in gVisor could still expose the host. `microvm` runs Kata Containers with
a guest kernel per sandbox; it is offered only where the host has KVM, and on the hosted beta
it runs on nested KVM, so it is not a claim of stronger isolation than other microVM products.
The Firecracker driver is a skeleton and is not offered.

Network default: `SANDFORT_DEFAULT_BLOCK_NETWORK` (`false`) makes a create that names no
network policy start with all outbound traffic blocked (`network.block_all`). An explicit
`block_all` of `true` or `false` in the request wins, and a create with an `egress_allowlist`
(even an empty one) keeps its own rules. Use it on a deployment that runs untrusted or student
code, so a client that forgets `block_network=True` is still offline.

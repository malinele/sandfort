# Limiting failed image pulls on async create and build (B278 step 6, design)

Status: design only. No code and no migration ship with this document. The facts below were
read at commit `340f11df`. The register limit (step 6, first half) and B278 steps 2 to 4 ship in
release `v0.1.0-beta.99`, which the hosted beta never ran on its own. It runs all of it from `0.1.0b100`.

## 1. What is limited today

Only `POST /v1/snapshots` (register) has a limit on failed pulls
(`src/sandfort/api/register_pull_limit.py`, wired in `src/sandfort/api/routes/snapshots.py`).

- The key is the org plus the API key, or the org plus the user for a session. A session token id
  changes with every sign-on (`src/sandfort/auth/authenticate.py`, `key_id=claims.token_id`), so
  the user id is the stable part.
- 10 failed pulls inside 600 s from one key turn the next register into 429 `RATE_LIMITED` with
  `Retry-After`, before anything is pulled.
- A pull in flight holds one of the ten slots, so a burst cannot pass before the first failure is
  known. A success neither counts nor resets the window. A 422 policy refusal makes no pull and is
  not counted.
- The count lives in the memory of each api process. Several api processes keep several counts and
  a restart clears them. `SANDFORT_RATE_LIMIT_ENABLED` set to false switches it off.

Register always pulls inside the request, so its answer (201 or the driver error) is known there
and the same process can count it. An inline create (jobs off) also pulls inside the request, but
through another code path that the limiter does not see (section 2).

## 2. The remaining oracle

An async create or an image build tells a tenant whether a registry reference exists and whether
the server can reach it, and it does so without any limit:

- Create. `POST /v1/sandboxes` with a `snapshot` field that holds a registry reference (a value
  that is not a snapshot id or name) commits an intent row. The pull happens afterwards. With `SANDFORT_SANDBOX_JOBS_ENABLED` off
  (the default, `src/sandfort/config.py:218`) it runs inline in the same request
  (`src/sandfort/services/sandboxes.py:237`) and the 201 body already shows `state: error` and the
  `error_code`. With jobs enabled the tenant reads the same code a moment later from
  `GET /v1/sandboxes/{id}`. Both paths end in `Lifecycle.record_failure`
  (`src/sandfort/services/sandbox_jobs.py:388`), which stores the code from `driver_error_code`
  (`sandbox_jobs.py:89`).
- Build. `POST /v1/images/builds` takes a tenant chosen `base_image`. The pull of that base runs in
  the image build job (`src/sandfort/services/image_builds.py`, `_execute`). The failure is only
  visible as a snapshot in state `error` and as a reason string in the build log.

The classes a tenant can tell apart are the five pull classes in `src/sandfort/domain/sandbox.py`
(lines 38 to 66): `image_not_found`, `registry_unreachable`, `registry_tls_error`,
`image_access_denied` and `invalid_image_reference`. The split between a missing repository and
a private one is partial. `classify_known_pull_failure` deliberately maps the stock Docker Hub and
GHCR denial to `DriverNotFound`, so there a private repository is not told apart from a missing one
(`src/sandfort/drivers/docker/images.py:383-388`). Only a registry that answers with a specific
`denied:` message or a 401/403 gives `image_access_denied`. The policy steps already
shrink the target set (an allowlist of registries, host literals refused with 422, the dockerd
egress guard). What is left is guessing inside the allowed registries and probing reachability at
whatever rate the generic per-key rate limit allows.

The failures are known only after the request answered (jobs mode, builds) or inside the request
but in a different code path (inline create). That is why the register limiter cannot simply be
reused.

## 3. Facts the options rest on

Each fact was read in the code at `340f11df`.

1. A sandbox row has `org_id`, `error_code`, `snapshot` (the reference the create named, NULL when
   none), `created_at` and `updated_at`. It has no key id and no user id
   (`src/sandfort/db/models/sandboxes.py`). The key lives in the `sandbox.create` audit row as
   `actor_id`, and the job payload carries it (`SandboxCreateJob(org_id, sandbox_id, actor_id)`).
2. Sandbox rows are never hard deleted. A failed sandbox goes `error` to `destroying` to
   `destroyed` (`src/sandfort/domain/lifecycle.py:16`) and keeps its `error_code`. Its `updated_at`
   moves forward at each of those steps (`TimestampMixin` sets `onupdate=utcnow`,
   `src/sandfort/db/base.py:28-30`), so a delete makes an old failure look new. `created_at` is set
   once by the intent, before the pull, and never changes. Only `created_at` is safe as the window
   column.
3. A build is a row in `snapshots` (`src/sandfort/db/models/snapshots.py`). It has `org_id`,
   `state`, `spec_hash`, `created_at`. It has no `error_code`, no reason column and no key or user
   column. On failure `_fail` sets the state to `error` and writes the audit row
   `image.build.complete` with outcome `error`, `details.reason` as free text and no actor
   (`image_builds.py`, `_fail`).
4. A tenant can delete its own `error` snapshot. `SnapshotService.delete` ends in
   `uow.snapshots.delete`, a hard delete (`src/sandfort/db/repositories/snapshots.py:166`). A count
   taken from build rows alone can therefore be reset by the tenant.
5. Audit rows are append only. `sandbox.failed` is written in the same unit of work as the failure
   and carries `details.phase` and `details.error_code`, and the actor when known
   (`sandbox_jobs.py`, `_record_failed`). `audit_events` is indexed on `(org_id, occurred_at)` and
   `(org_id, request_id)` only, with no index on `action` or `actor_id`
   (`src/sandfort/db/models/audit.py`). Every audited call of the org shares the window, so a busy
   org has many rows in 600 s. Audit retention is off by default and, when on, is counted in days
   (`audit_retention_days`).
6. A base pull failure in the build driver is already typed, through
   `classify_known_pull_failure` (`src/sandfort/drivers/docker/build.py`). `_fail` does not see
   the exception. `_execute` catches `(Unprocessable, DriverError)` and calls
   `self._fail(snapshot, exc.message, live)`, so `_fail` gets only the message string. Today the
   type is discarded and the message is kept. `driver_error_code` returns `image_not_found` only
   when it is given `image=` equal to the `DriverNotFound` ref (`sandbox_jobs.py:89-108`), so the
   base image must be passed in.
7. Create admission already has a count under the org lock: `_require_under_key_cap` in
   `src/sandfort/services/sandbox_create_intent.py:143` calls `lock_quota` and then counts, inside
   the unit of work that inserts the row. Build admission (`ImageBuildService.build`) takes no org
   lock and does not deduplicate a build that is still pending, so two posts of one spec make two
   pending rows and two jobs.
8. There is no index on `sandboxes(org_id, ...)` other than the partial live name index. A count by
   org and time on the sandboxes table scans every row of the org, destroyed ones included.
   An index on `(org_id, created_at)` serves the window query.
9. The api process that admits a request does not see worker results. With `--role api` plus
   separate `--role worker` processes, and always on multi-node (jobs mode is required there), the
   pull runs in another process. Live builds are also process local (`LiveBuilds`).
10. A success of `drive_start` clears `error_code` on that row (`sandbox_jobs.py:220`). That only
    applies to a start of an existing sandbox. A sandbox in `error` can only be destroyed, so a
    failed create row keeps its code.

## 4. The options

All options share the same contract, described in section 6: 429 `RATE_LIMITED` with
`Retry-After`, raised before anything is stored or pulled, off when rate limiting is off.

### Option 0. In-memory counters, as register does

A limiter object per api process, fed by the result of the create or build.

- Inline create (jobs off, one api process) can feed it: `created.state is ERROR` and
  `created.error_code` are in hand at `sandboxes.py:237`. That is the only place.
- In jobs mode the failure is written by a worker. The api process that must refuse the next
  request never learns of it, unless the worker reports back through shared storage, and that is
  option 1, 2 or 3 under another name. The same holds for builds with split roles.
- Several api processes each keep their own count, and the limit multiplies by the number of
  processes. A restart clears it.

It is cheap and it is also the weakest: it works in exactly the deployments where the oracle is
smallest. It is listed to say why it is rejected, not as a candidate.

### Option 1. Org scoped count of recent failures, derived from existing rows

At create admission and at build admission, count how many pull failures the org had in the last
600 s, and how many named pulls are in flight.

- Creates. Query the `sandboxes` table: rows of the org with `error_code` in the five classes and
  `created_at` inside the window, plus rows in `pending` or `creating` with `created_at` inside the
  window that named a registry reference, so a pull may be running. A named registry reference is
  defined as the create path defines it: `snapshot` is non-NULL and does not start with
  `SNAPSHOT_ID_PREFIX` (the raw reference branch in `_resolve_image`,
  `sandbox_snapshot_resolution.py:113`). A snapshot name that matches a snapshot of the org is
  already replaced by its `snap_` id (`_with_snapshot_id`), and that id resolves to a stored pin
  (`repo@digest` for a registered snapshot) and is never an oracle, so the column does not hold a
  registry reference for it. Filtering on the `image_ref` instead would be wrong: a registered
  snapshot stores a `repo@digest` pin there, not a `sandfort-snapshot:` tag, so every create from a
  registered snapshot would hold a slot. A name that matches no snapshot falls through to the
  reference path and is counted. Run the query inside the intent unit of work next to
  `_require_under_key_cap`, after `lock_quota`, so two concurrent creates cannot both see the same
  count. Creates by snapshot id or by the name of an existing snapshot, and creates that name
  nothing (the operator's default image), skip the check, pay nothing, and hold no slot.
- Builds. The build row has no code and can be deleted by the tenant (facts 3 and 4), so count the
  audit rows `image.build.complete` with outcome `error` whose `details.error_code` is a pull
  class, plus `snapshots` rows in `pending` with a `spec_hash` (builds in flight). This needs a code
  change in `_execute` and `_fail`, not in `_fail` alone. `_execute` holds the exception, so it
  computes `driver_error_code(exc, fallback=..., image=spec.base_image)` for a `DriverError` and
  passes the code to `_fail`, which writes it as `details.error_code`. An `Unprocessable` policy
  refusal has no code and is not counted. `spec.base_image` must be bound before the `try`, because
  it is read in the handler. Build admission takes `lock_quota` first for the same exactness reason.
- The cost of the build read is proportional to the org's audit rows inside the 600 s window, read
  under the org lock, unless it has an index. `audit_events` has no index on `action` (fact 5), so
  a busy org's audit volume would decide how long its creates are serialised behind a build
  admission. The recommendation therefore adds `ix_audit_events_org_id_action_occurred_at` on
  `(org_id, action, occurred_at)` to migration `0033`. The price is one more index write for every
  audit row of every org, on an append only table, so the implementing round measures the insert
  cost before it ships.
- Per key it is not. A noisy key can block named creates for the whole org for up to 600 s. That is
  also its strength: an org that mints more keys does not get more attempts.

| Aspect | Option 1 |
|---|---|
| Enforcement point | create: intent unit of work, after the org lock. Build: build unit of work, after the org lock. Both before any row, job or pull. |
| Multi-process and multi-node | Correct. State is in the shared database, and workers write the failure there already. |
| Restart | Nothing is lost. |
| Migration | No new column. One index-only migration `0033` with two indexes: `ix_sandboxes_org_id_created_at` (fact 8) and `ix_audit_events_org_id_action_occurred_at`. Without them the counts scan the org's sandboxes and audit rows. |
| Cost per create | One indexed COUNT, only for creates that name a registry reference. Per build, one indexed audit read plus one COUNT, both under the org lock. |
| What the tenant learns | Only 429 and a retry time, before the reference is looked at. It learns that its org had many recent pull failures, from any key of the org. |

### Option 2. Key and user columns, per-key count like register

Add `created_by_key_id` and `created_by_user_id` to `sandboxes` and to `snapshots`, and
`error_code` to `snapshots` (migration `0033`). Count per `register_pull_key` shape: org plus user
for a session, else org plus key.

- Gives the exact per-key behavior of register, including the same keying.
- The migration touches two hot tables. Old rows have NULL and are simply not counted, which is
  fine because the window is 600 s and needs no backfill.
- Builds stay evadable. The tenant deletes its `error` snapshots (fact 4) and the count resets.
  Fixing that needs either a tombstone instead of a hard delete for error builds, or a small
  separate table `pull_attempts(org_id, principal, started_at, outcome_code)` written at admission
  and updated at the result. That table variant (2b) is the cleanest per-key shape. It also gives
  exact in-flight slots, and it costs two extra writes per named create or build.

| Aspect | Option 2 |
|---|---|
| Enforcement point | Same as option 1, but the query is filtered by principal. |
| Multi-process and multi-node | Correct, shared database. |
| Restart | Nothing is lost. |
| Migration | Yes, `0033`: five columns and two indexes, or one new table (2b). It also changes the public repository ports and every `Sandbox` and `Snapshot` constructor. |
| Cost per create | Same indexed COUNT as option 1, plus a larger insert. With 2b, two extra writes. |
| What the tenant learns | The same 429. A key learns only about its own failures. |

### Option 3. Lookup of the create audit rows by key, joined to the later failure

Count from the audit trail only: the `sandbox.create` row names the key (`actor_id`), the later
`sandbox.failed` row names the failure (`details.error_code`). For builds, `image.build.request`
names the key and `image.build.complete` with outcome `error` names the failure, joined on
`target_id` (the snapshot id).

- No migration, and rows cannot be deleted by the tenant.
- For creates the join is not needed: `sandbox.failed` already holds the actor and the code. Its
  actor is missing when the requester is unknown, and for a session the actor is the token id of
  that sign-on, so a per-user count is not possible. A user signing in again resets its count.
- Cost is the problem. There is no index on `action` or `actor_id` (fact 5), so the query reads
  every audit row of the org inside the window and filters in Python or on JSON. A busy org writes
  one audit row per exec call, so the create hot path would read a window of that. Builds are rare,
  so the same read is acceptable there.
- In-flight slots would come from the `sandbox.create` rows without a later `sandbox.failed` or
  started row, which is a second query.

| Aspect | Option 3 |
|---|---|
| Enforcement point | Same admission points. |
| Multi-process and multi-node | Correct, shared database. |
| Restart | Nothing is lost. |
| Migration | None. An `action` index would be needed to make it cheap. |
| Cost per create | Proportional to the org's audit volume in the window. Not acceptable on the create path without a new index. |
| What the tenant learns | The same 429. Per key for API keys, per sign-on for sessions. |

## 5. Comparison in one view

| | Option 0 memory | Option 1 org count | Option 2 key columns | Option 3 audit join |
|---|---|---|---|---|
| Sees worker results in jobs mode | No | Yes | Yes | Yes |
| Several api processes | Count multiplies | Exact | Exact | Exact |
| Restart | Cleared | Kept | Kept | Kept |
| Tenant can reset it | No | No (creates), no (builds via audit) | Builds yes, unless 2b or a tombstone | No |
| Migration | None | Two indexes | Columns or a table | None, an index advised |
| Per key | Yes | No | Yes | Keys yes, sessions no |
| Cost per named create | Constant | One indexed COUNT | One indexed COUNT | Scales with audit volume |
| Cost per build | Constant | Indexed audit read plus COUNT, under the org lock | Same as create | Same read, without the index it scans the org's audit rows in the window |
| New code touches | Two services | Two services, `_fail`, one constant | Two services, models, ports, repositories | Two services, audit repository |

## 6. Recommendation

Option 1, with the index-only migration `0033` (`ix_sandboxes_org_id_created_at` and
`ix_audit_events_org_id_action_occurred_at`) and one constant for the five classes next to the
codes in `src/sandfort/domain/sandbox.py`.

Why. It is the only option that sees worker results, survives a restart and stays exact under
several api processes without a new column, and a tenant cannot reset it: sandbox rows are never
deleted and build failures are counted from append only audit rows. It reuses the pattern the
create path already has for the key cap (count under `lock_quota` in the intent unit of work).
Org scope is also the stronger bound against a tenant that holds several keys, and register's
per-key shape is not needed for the threat. The cost is fairness inside an org: one key's failed
pulls can block named creates of the whole org. Two choices keep that small. The check applies
only to creates that name a registry reference (not a snapshot id or the name of an existing
snapshot) and to builds, so default image work and snapshot based work are never blocked. The
limit is the same 10 in 600 s as register, so the typical failure rate of a working client is
far below it.

Behavior to implement.

- Counted: a sandbox whose `error_code` is one of the five pull classes, a build whose
  `image.build.complete` row has outcome `error` and a pull class in `details.error_code`. Not
  counted: `timeout`, `start_failed`, `internal`, a 422 policy refusal (no row exists), and a
  success. `timeout` is left out because the same code also covers start and reset. Whether a pull
  timeout should count is an open question for the owner, see section 9.
- Window: 600 s, sliding, measured on the immutable `created_at` for sandboxes and on
  `occurred_at` for audit rows. A delete or any later state change rewrites `updated_at` and does
  not touch `created_at`, so cleaning up old failed sandboxes neither raises nor lowers the count.
  The cost is that a pull failing more than 600 s after its create is not counted.
- In flight: sandbox rows in `pending` or `creating` that name a registry reference (same filter as
  above: `snapshot` non-NULL and without the `SNAPSHOT_ID_PREFIX`), and snapshot rows in `pending`
  with a `spec_hash`, each hold a slot. Rows created before the window are ignored, so a stuck row
  cannot lock the org out for good (the reconciler and the job lease end it).
- Refusal: failures plus in-flight at or above 10 raises `RateLimited` with message text in the
  style of the register message and `retry_after_s` = the time until the oldest counted failure
  leaves the window, at least 1 s when only in-flight rows hold the slots. The 429 is raised
  before the row, the job and the reservation are written.
- Idempotent replays are answered from the stored result before admission, so a replay is not
  limited.
- Switch: `SANDFORT_RATE_LIMIT_ENABLED` set to false skips the query and the check. `ImageBuildService`
  needs the setting passed in, as the sandbox service already has it.
- Docs to update in the implementing round: `docs/security.md` ("Register limit" section),
  `docs/connect-guide.md` and the OpenAPI description of the 429 on create and build.

## 7. Test list for the implementing round

Write these first and see them fail. Use a fake clock and the fake driver, with SQLite and, for
the lock, the existing Postgres test fixtures.

Window edges
1. Nine failed pulls in the window allow the tenth named create, ten refuse the eleventh.
2. A failure at exactly 600 s old no longer counts, one at 599 s still counts, and `Retry-After`
   equals the seconds until the oldest counted failure leaves (ceil, at least 1).
3. Deleting an errored sandbox does not lower the count.
3b. Ten errored sandboxes created before the window and destroyed inside it do not count, and the
    next named create is admitted (the delete rewrites `updated_at`, the window reads `created_at`).
3c. A pull that fails more than 600 s after its create is not counted.
4. With only in-flight rows holding slots, `Retry-After` is 1.

Create
5. A create naming an image that fails with each of the five classes counts, and with `timeout`,
   `start_failed` and `internal` does not.
6. A create that names no reference is never refused and never queried (assert the query count).
6b. Creates by snapshot id, and by the name of an existing snapshot, more than 10 at once, are never
    refused, hold no slot and are never queried. This holds for a registered snapshot, whose
    `image_ref` is a `repo@digest` pin and not a `sandfort-snapshot:` tag.
6c. A create that names a snapshot name matching no snapshot falls through to the reference path
    and is counted.
7. A policy 422 (registry not allowed, host literal) creates no row and does not count.
8. A success does not reset the count, and the window slides on its own.
9. In flight: pending and creating rows that name a reference hold slots, so 10 concurrent creates
   cannot all pass (50 concurrent requests, exactly the limit is admitted).
10. A stuck `creating` row older than the window stops holding a slot.
11. A warm pool claim (no pull) is not counted and not refused.
12. The refusal writes no sandbox row, no job and no quota reservation.
13. An idempotent replay of an earlier create answers the stored result even when the org is now
    limited.

Build
14. A build whose base pull fails writes `details.error_code` in the audit row for each of the
    five classes and counts, and a build step failure (no pull class) does not.
15. A pending build holds a slot, 10 pending builds refuse the next one with 429.
15b. Build admission issues exactly one audit query, and its plan uses
    `ix_audit_events_org_id_action_occurred_at`.
15c. A build whose policy check refuses the base image (`Unprocessable`) writes no
    `details.error_code` and is not counted. A `DriverNotFound` for the base image is written as
    `image_not_found`.
16. A tenant deleting its `error` snapshots does not lower the count.
17. A cached build (ready snapshot with the same spec hash) makes no pull and is not limited.
18. The build 422 for a base image outside the allowed registries is not counted.

Scope and mode
19. Per-org isolation: failures in org A never refuse org B.
20. Two keys of one org share the count, and a session and a key of the same org share it too.
21. Jobs mode: the failure is written by the worker and the next admission by another api process
    sees it (two app instances over one database).
22. Inline mode: the same count applies with jobs off.
23. Restart: a new app over the same database keeps the count.
24. `SANDFORT_RATE_LIMIT_ENABLED` set to false: no refusal after 50 failures and no count query.
25. The error body is the standard envelope, code `RATE_LIMITED`, `Retry-After` header and
    `details.retry_after_s`, same as register.
26. The five-class constant equals the list in the domain comment, and `_fail` and
    `driver_error_code` agree on the code for each typed pull error.
27. Postgres: two concurrent creates at count 9 cannot both pass (lock order with `lock_quota`
    is respected, no deadlock with the audit lock).
28. Migration `0033` upgrades and downgrades, and both indexes exist.

## 8. Out of scope

- Collapsing the error classes into one code, so that a tenant cannot tell a missing repository
  from a private one. That is an owner decision. Both SDKs pin the codes and a parity test fixes
  them, so changing them is a contract change.
- Registry credentials per tenant, and any change to the registry allowlist or the dockerd egress
  guard (B278 steps 2 to 4).
- A limit on the generic per-key request rate.
- Counting `timeout`, start failures or reset failures.

## 9. Open points for the owner

1. Whether a pull `timeout` should count. It is a reachability signal, and the code is shared with
   start and reset, so counting it needs a way to tell the phase.
2. Whether org scope is acceptable, or a per-key limit like register is wanted. Per key means
   option 2 or 2b and a migration with new columns or a table.
3. Whether the 10 in 600 s of register is also right for create and build, or whether creates
   need a looser number because named creates are a normal workload.

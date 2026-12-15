# Security

This page answers the questions a security team asks before a pilot. Each statement is
checked against the server source, `docs/architecture.md`, [operations] or `deploy/`.
Where a protection does not exist, the same section says so. Sandfort is version `0.1.0`
and has no production references; read this page as a description of the code, not as an
assurance.

For a reviewer who works from a list of questions, [the sandbox review
checklist](https://docs.sandfort.dev/sandbox-review-checklist.html) answers seven groups of
them with one repository path each and states the losses in the open.

Paths such as `docs/architecture.md`, `SECURITY.md` and `deploy/` are repository paths, not
published pages: read them in the source repository, the docs site does not serve them.

## 1. Threat model summary

Users and AI agents submit code that Sandfort runs inside sandboxes. That code may be buggy
or hostile. The platform tries to do three things with it:

- keep it contained: one sandbox should not reach the host, the control plane, other
  sandboxes or the platform's secrets;
- keep it resource-bounded: CPU, memory, processes and disk are capped per sandbox (the
  process cap works differently on each tier, see section 2);
- keep the actions around it auditable: lifecycle and toolbox calls are recorded per
  organization.

Hiding the sandbox from the code inside it is not a goal. Code in a sandbox can tell that it
runs in Sandfort and on which tier: gVisor reports its own kernel string, Kata a guest kernel
of its own, and Sandfort adds files, a PID 1 and environment variables of its own (the list is
in [isolation-tiers], "Contained, not hidden"). The tiers contain untrusted code. They do not
make the sandbox undetectable, so Sandfort is not a tool for detonating or analysing evasive
malware that checks for sandbox traces.

The production driver is the Docker driver, and each sandbox runs on one of three isolation
tiers, chosen per sandbox (`isolation` on create). The `container` tier (runc) and the `gvisor`
tier (runsc) share the host kernel: under `gvisor` a user-space kernel handles the sandbox's
system calls, which narrows what reaches the host kernel but is not a hardware boundary. The
`microvm` tier (Kata Containers) gives each sandbox its own guest kernel in a lightweight VM and
needs KVM. On the hosted beta the `microvm` tier runs on nested KVM, and a hypervisor or Kata bug
is in scope for that tier. A kernel or runtime escape from a `container` or `gvisor` sandbox is
therefore in scope for the host, and the controls below reduce that risk without removing it.
The Firecracker driver
in the tree is a skeleton exercised against a mock agent and is not supported
(`src/sandfort/drivers/firecracker/driver.py`).

Tiers are mapped to Docker runtimes by the isolation tier map,
`SANDFORT_ISOLATION_RUNTIMES` (for example `container=runc,gvisor=runsc,microvm=kata`), and the
default tier is `SANDFORT_DEFAULT_ISOLATION`; see [isolation-tiers]. The runtimes must be
installed and registered on each node. Without a map, the only tier is the default one on
`SANDFORT_CONTAINER_RUNTIME` (empty means the daemon's default runtime). In `prod` the server
refuses to start when a configured runtime is not among the daemon's runtimes.

Not covered by this page's protections: a malicious operator or database administrator, a
compromised Docker daemon, and anyone who already holds control of a sandbox node.

## 2. Sandbox isolation as configured by the Docker driver

The container settings are built in `src/sandfort/drivers/docker/hardening.py` and asserted
by unit tests. Every sandbox gets:

| Control | Setting |
|---|---|
| Capabilities | `cap_drop=ALL` |
| Added back | `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETUID`, `SETGID`, `KILL`, `NET_BIND_SERVICE` |
| Privilege | `privileged=False`, `no-new-privileges:true`, `init=True` |
| Processes | `pids_limit=512` (`container`, `microvm`) or 1536 plus an `nproc` ulimit of 512 (`gvisor`), and what they bound differs per tier (see below) |
| CPU | `nano_cpus` from the requested millicores |
| Memory | `mem_limit` from the request, `memswap_limit` equal to it (no swap) |
| Shared memory | `shm_size` is the smaller of 64 MiB and a quarter of memory |
| Open files | `nofile` soft and hard limit 4096 |
| Logs | `local` log driver, 10 MB per file, 3 files |
| Docker socket | not mounted into sandboxes |

What the table does not say:

- **The process limit bounds guest processes on the `container` and `gvisor` tiers (`microvm`
  has none).** On `gvisor` it is an `nproc` ulimit of 512 per uid, and a fork loop stops with
  `EAGAIN` while the sandbox keeps running (measured on the hosted beta on 2026-11-27). On
  `microvm` a fork loop ends the whole VM, not refused at the 513th process (measured
  2026-11-26). The measurement, the caveats, the upstream reasons and the live tests are in
  [isolation-tiers], "Process limits per tier".
- **Seccomp is optional, and two kits set it.** `deploy/seccomp.json` is
  derived from the moby v28.3.3 default profile, with some syscalls removed and extra rules
  on `clone` arguments (see its `_comment`). The driver passes it as a `security_opt` only
  when `SANDFORT_SECCOMP_PROFILE_PATH` points at it. The default is empty, which keeps
  Docker's own default profile. The file is read and validated once at startup.
  - `deploy/k8s/`: the ConfigMap (`configmap.yaml`) sets
    `SANDFORT_SECCOMP_PROFILE_PATH=/etc/sandfort/seccomp/seccomp.json`, and `api.yaml`
    mounts the `sandfort-seccomp` ConfigMap, which kustomize generates from
    `deploy/seccomp.json`, at `/etc/sandfort/seccomp`. Apply the kit with the load
    restrictor lifted (`deploy/k8s/kustomization.yaml`, `deploy/k8s/README.md`).
  - `deploy/selfhost/compose.yml`: sets
    `SANDFORT_SECCOMP_PROFILE_PATH=/etc/sandfort/seccomp/seccomp.json` (line 35) and bind-mounts
    `../seccomp.json` read-only at that path (line 40).
  - `deploy/compose.prod.yml` and `deploy/Dockerfile`: neither sets the path or mounts the
    profile. To use it with compose, add the setting and a bind mount of the file yourself.
  - The driver passes the profile as a security option for every runtime once the path is set
    (`src/sandfort/drivers/docker/hardening.py`): the daemon passes it, but under `runsc` it is
    not applied to the sandboxed processes' syscalls the way `runc` applies it. On the `gvisor`
    tier gVisor's own Sentry filters the syscalls, and the host-side `runsc` processes run
    under gVisor's own seccomp filters ([isolation-tiers]). The Kubernetes kit defaults to
    `gvisor` (`SANDFORT_DEFAULT_ISOLATION`), so the profile there covers the `container` tier.
  - Seccomp does not block `ptrace`. The profile allows it for kernels 4.8 and later, as
    Docker's default profile does (`deploy/seccomp.json`, the rule that names `ptrace`,
    `process_vm_readv` and `process_vm_writev`). A refused trace inside a sandbox comes from
    something else: the dropped capabilities (`CAP_SYS_PTRACE` is not in the add-list above),
    the host's Yama setting on the `container` tier (`kernel.yama.ptrace_scope` was 1 on the beta
    host on 2026-11-26, and Sandfort does not set it), or the runtime boundary on `gvisor` and
    `microvm`.
  - The Kubernetes `api` manifest (`deploy/k8s/api.yaml`) also sets `seccompProfile` to
    `RuntimeDefault` in the pod `securityContext` of the API pod itself. That is a different
    thing from the sandbox profile above: it confines the API process, not the sandboxes.
- **User-namespace remapping and the cgroup parent are opt-in; no AppArmor profile is set.**
  Remapping (`userns-remap`) is a Docker daemon option that is daemon-wide; Sandfort does not
  turn it on, but it reads whether it is active and acts on it. Three server settings
  (`src/sandfort/config.py`): `SANDFORT_USERNS_HOST_TIERS` (default `microvm`; a blank value
  removes the opt-out) lists the tiers created with the host user namespace, because Kata
  cannot run remapped; `SANDFORT_REQUIRE_USERNS_REMAP` (default `false`) makes `prod` refuse
  to start without remapping; `SANDFORT_CGROUP_PARENT` (default empty; must be a systemd slice
  name such as `sandfort.slice`) sets the cgroup parent of every sandbox. Without remapping,
  container root maps to host root for every tier; with it, the tiers not in the opt-out list
  run remapped. Details, validation and the gate texts: `docs/architecture.md`, "Container
  hardening"; node steps in [operations]. The driver sets no AppArmor option, so the
  daemon's default applies where AppArmor is enabled, and no setting feeds the `user` field.
- **Setuid and setgid bits are inert on the `container` tier, and not measured on the
  others.** Every sandbox is created with `no-new-privileges:true` and `cap_drop=ALL` plus the
  add-list above (`NO_NEW_PRIVILEGES` in `src/sandfort/drivers/docker/hardening.py`). Under
  runc the kernel then ignores setuid and setgid bits on exec, and a probe on the `container`
  tier during the hosted beta evaluation showed no change of the effective uid. The `gvisor`
  and `microvm` tiers have not been measured, so this page makes no claim for them. `SETUID`
  and `SETGID` stay in the add-list, so code can still switch its own uid or gid.
- **Disk limits need host support.** The driver sets `storage_opt.size` from `disk_gib`
  when `SANDFORT_ENVIRONMENT=prod`. Docker honours it on `overlay2` over XFS mounted with
  `pquota`, or on btrfs or zfs. The startup check reads `docker info`, which does not show
  mount options, so XFS without `pquota` passes the check and then fails at sandbox create.
  Outside `prod` the driver sets no disk limit unless `SANDFORT_ENFORCE_DISK_QUOTA=true`, which
  enforces it in any environment (the hosted beta uses it; see [isolation-tiers], "Disk
  size").
- **`prod` refuses to start on a weak host.** The startup self-check (`check_isolation` in
  `src/sandfort/api/app.py`) refuses the start when disk quota support is missing, when the
  configured runtime is not registered with the daemon, or when
  `SANDFORT_EGRESS_ACKNOWLEDGED` is not `true`. In `dev` these findings are only logged.
  Two daemon-level findings follow different rules. The user-namespace remapping finding
  refuses a `prod` start only when `SANDFORT_REQUIRE_USERNS_REMAP=true`; with the flag off it
  is logged as a warning (`isolation advisory (does not refuse startup)`), and outside `prod`
  it is logged and tolerated. The default-runtime finding (the daemon default runtime is not
  one of the runtimes the tiers use, so tenant image builds run on it) is advisory in every
  environment: a warning, never a refusal. Both texts are in `docs/architecture.md`,
  "Container hardening".

### Network

All networked sandboxes join the bridge network `sf-net`, created with inter-container
traffic disabled (`enable_icc=false`). Three controls sit on top of that.

- **Cloud metadata and private ranges.** The driver itself does not filter addresses. The
  block comes from `deploy/host-setup.sh`, which installs iptables rules in `DOCKER-USER`
  that reject traffic from the sandbox bridge to `169.254.0.0/16` (including the metadata
  address `169.254.169.254`), `100.64.0.0/10` (carrier-grade NAT space), the Azure wire server
  `168.63.129.16`, and the RFC 1918 ranges. The `100.64.0.0/10` rule covers `100.100.100.0` to
  `100.100.100.255`, so `100.100.100.100` is rejected like any other address in the range. It
  also rejects new connections from sandboxes to the host's own address on the bridge. Without
  the script none of this applies. The egress canary that the driver runs probes
  `169.254.169.254:80`, the bridge gateway on port 22 and `10.255.255.254:80` on every managed
  network, plus `1.1.1.1:443` on the allowlist network (`targets_for` in
  `src/sandfort/drivers/docker/egress_probe.py`). None of these is in `100.64.0.0/10`. With a DNS
  sink configured, one more canary on the allowlist network checks that a public name does not
  resolve (`src/sandfort/drivers/docker/egress_probe_dns.py`).
- **Full block per sandbox.** `network.block_all` at create time runs the sandbox with
  Docker network mode `none`. It takes precedence over everything else, and combining it
  with an egress allowlist is refused.
- **Egress allowlist.** `egress_allowlist` at create time (at most 16 host names by default)
  puts the sandbox on a second bridge, `sf-egress-net`, whose firewall chain admits only the
  egress proxy address (`SF_EGRESS_PROXY`). The proxy is a separate process,
  `python -m sandfort.egress.proxy`, that checks signed tokens made with
  `SANDFORT_EGRESS_SECRET`. If the proxy address or secret is not configured, an allowlisted
  create is refused with 409 and never runs with open egress. When sandboxes are created by
  jobs (multi-node), an allowlisted create goes only to nodes whose heartbeat reports the
  egress stack. Jobs mode has no reset, so the egress token is not refreshed there: an
  allowlisted jobs sandbox that outlives `SANDFORT_EGRESS_TOKEN_TTL_S` (7 days by default)
  loses egress. A host listed in `egress_tls` is refused with 403 by a proxy of round 114 or
  later that runs without `SANDFORT_EGRESS_TLS_SECRET`, which is every released proxy: the
  operations guide says not to set that secret on the proxy until phase 1h. A proxy started
  with the secret (round 115 code, not enabled on any released deployment) runs the TLS bridge
  for those hosts instead. There the client SNI must name the CONNECT host, and each request
  inside the tunnel must carry a `Host` header (and an absolute-form target, if it uses one)
  naming the CONNECT host and port and fit the entry's methods and path prefixes, or it is
  answered 400 or 403 and the tunnel closes. A body on GET, HEAD or OPTIONS and a `Forwarded`
  or `X-Forwarded-Host` header are refused there too, and so are method override headers
  (`X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`) when the entry lists methods
  and `X-Original-URL` or `X-Rewrite-URL` when it lists path prefixes. A method or path carried
  in the query or the body, and a POST, PUT, PATCH or DELETE body that the host reads as a
  second request, are up to the host and not checked. For every other entry, and for an `egress_tls` host
  on a proxy without the secret, the check compares the CONNECT name only, so another admitted
  name (a domain rule or another host entry), a CIDR rule or an IP-literal CONNECT, or a
  different SNI or Host inside an opaque tunnel can reach the same server and is not refused.

Limits of the network controls, stated in `deploy/host-setup.sh` and [operations]:

- The script supports Linux hosts with the iptables backend and a `DOCKER-USER` chain. It
  refuses to run elsewhere, and Docker's nftables firewall backend is not supported. Docker
  Desktop is out of scope.
- The server cannot read the rules, but in `prod` its egress probe tests them at startup
  (a canary container on each managed network tries to get out) and refuses to start when a
  target is reachable. `SANDFORT_EGRESS_ACKNOWLEDGED=true` turns that refusal into a logged
  warning, and it is required only when the probe is switched off. Setting it without running
  the script removes the protection while passing the check.
- IPv6 is filtered only for `fe80::/10` and `fc00::/7`, and only if `ip6tables` exists.
  Public IPv6 destinations are not filtered.
- A sandbox without `block_all` and without an allowlist can reach the public internet. On a
  host where `deploy/host-setup.sh` ran (round 98 or later), each such sandbox address on
  `sf-net` holds at most `SF_SANDBOX_CONN_LIMIT` tracked flows at once (default 512). TCP, UDP
  and ICMP count together, and IPv4 and IPv6 count separately. The next new flow is rejected
  with a TCP reset (`Connection refused`) or ICMP admin-prohibited. Half-open, closing and
  recent UDP flows, DNS included, count until conntrack expires them.
- Image builds on `docker0` and sandboxes on `sf-egress-net` get no host connection cap. The
  egress proxy bounds only concurrent CONNECT tunnels on `sf-egress-net`, not the rate of new
  flows and not DNS packets to the sink, so neither bridge has a host conntrack bound.
- An address that a deleted sandbox used can start with that sandbox's flows still counted,
  for up to the conntrack timeouts (about two minutes for half-open and closing flows).
- The default `SF_EGRESS_PROXY` is `127.0.0.1`, which admits no real destination. Set it to
  the proxy host's address. A proxy on the Docker host itself needs its own INPUT rule.

### Image build runtime

Tenant image builds do not run on a sandbox tier runtime. They run on the Docker daemon's
default runtime, with Docker's default capabilities, no pids limit and no seccomp profile. When
a tier offers a strong runtime (a name containing `runsc` or `kata`) but the daemon default
runtime is not one of them, the capability check reports a build-runtime finding
(`src/sandfort/drivers/docker/capabilities.py`). Nothing is reported while no tier offers a
strong runtime.

- **Production gate.** With `SANDFORT_ENVIRONMENT=prod` and `SANDFORT_REQUIRE_BUILD_RUNTIME`
  on, that finding refuses startup. The setting defaults to `true` when read from the
  environment. Outside prod the finding is a logged warning.
- **Fix.** Set the daemon's `default-runtime` to the strong runtime. Setting
  `SANDFORT_REQUIRE_BUILD_RUNTIME=false` starts the server anyway and accepts that tenant
  builds run with the weaker defaults.

## 3. What is outside the sandbox boundary

- **The Docker socket.** It is never mounted into a sandbox. It is mounted into the server
  pod: `deploy/k8s/api.yaml` mounts `/var/run/docker.sock` and carries a warning that this
  grants host-level control of the node. `deploy/k8s/worker.yaml` is intentionally empty and
  mounts nothing; the supported topology is one pod with `SANDFORT_ROLE=all`. The api
  manifest keeps the pod on a dedicated node with a `nodeSelector`
  (`sandfort.dev/sandbox-node: "true"`) and a matching toleration of the
  `sandfort.dev/sandbox-node=true:NoSchedule` taint. [operations] recommends
  running sandbox workloads on dedicated nodes.
- **Namespace access is node root.** `deploy/k8s/namespace.yaml` sets pod security admission
  to `privileged` for the `sandfort` namespace, because the server pod uses `hostNetwork`
  and a `hostPath` socket. Anyone who is allowed to create pods in the `sandfort` namespace is
  effectively root on the node.
- **Socket holder threat statement.** The socket is never mounted into a sandbox, but any
  code execution in the server process is node root: the process holds the Docker client,
  and the daemon runs as root. Planned mitigations, in order and without dates: a Docker
  daemon authorization plugin next, a node agent later. Neither exists in this repository
  yet, so today the controls are the dedicated node, the namespace access above, and the
  sandbox hardening.
- **Platform environment variables.** Names starting with `SANDFORT_` are reserved. A
  create request that sets one is rejected (422), and the driver rejects them again. The
  server's own settings are not passed to sandboxes, and a test checks that no `SANDFORT_*`
  variable is visible inside one. This protects the server's secrets from sandbox code. It
  does not stop a sandbox from reading anything that was deliberately put into it.
- **Git credentials.** A credential sent with a git call is written to a temporary helper
  for that one operation and removed in a `finally` step
  (`src/sandfort/toolbox/git_credentials.py`). It is not stored, and tests check that the
  token is absent from process environments, audit rows and stored logs.
  - **Any credential handed to a sandbox is disclosed to the code running there.** The
    helper and the git binary both live in the sandbox filesystem. Code in the sandbox can
    read the token while the operation runs, or replace `git` with a program that copies
    the token out. Code can also keep running between calls and wait for the next
    credentialed operation, so one leaked token is not limited to one call. Treat every
    token you send as given to the sandbox code.
  - **Push and pull are bound to the caller's url.** A credentialed push or pull must
    carry `remote_url`. The server reads the repository's remote and refuses with 422
    `UNPROCESSABLE` when its scheme, host or path differs from `remote_url`. Host names
    compare without regard to case and paths compare exactly. The server then lists the
    repository's own git config and refuses with 422 when it sets a key under `url.`,
    `http.`, `protocol.`, `credential.`, `include.`, `includeIf.`, `gpg.`, `hook.` or
    `bundle.`, or sets `core.askPass`, `core.gitProxy`, `core.sshCommand`, `core.worktree`,
    `core.alternateRefsCommand`, `fetch.bundleURI`, `pull.twohead`, `pull.octopus`, a merge
    driver, a branch's `mergeOptions`, or a remote's `proxy`, `receivepack`, `uploadpack` or
    `vcs`. The `hook.` section holds config-based hooks (`hook.<name>.command` with
    `hook.<name>.event`, git 2.54 and newer), which run a program during a pull and which the
    hooks path pin does not cover. A bundle uri makes git fetch a bundle first from a path of
    the sandbox's choice on the bound host. Since round 113 the helper is bound to the path
    as well (see below), so the refusal is a second barrier there. It also refuses any `remote.<name>.*` key whose name contains `:`. Git looks a url
    argument up as a remote name first, so a remote named after `remote_url` could point
    the call at another path, and git itself does not accept such names. The answer does
    not name the key or its value. Git then runs against `remote_url` itself. A
    submodule's own config is not checked, so a credentialed push or pull runs with
    `--no-recurse-submodules` and does not fetch, update or push submodules.
    `core.worktree` is refused because it can point git at a work tree of the sandbox's
    choice, and the listing drops values, so the guard cannot tell an in-repo path from
    another one. A submodule checkout's git dir (`.git/modules/<name>`) always sets it, so a
    `path` that is a submodule checkout cannot be pushed or pulled with a credential: the
    call answers 422 and the message says so (round 113, decision B116). The superproject
    can be, and a call without a credential is not affected.
    The same listing refuses a `remote.<name>.fetch` that is not the identity mapping
    `refs/heads/<n>` to `refs/remotes/<name>/<n>` (git 2.56 and newer update a remote's
    tracking ref through it during a push), without echoing the value, as a snapshot check
    that a process still running in the sandbox can outdate and that does not guard an
    uncredentialed push (round 114, B130). After that check, and before the remote call, a
    credentialed push or pull also sweeps the other remotes (round 116, B132). With
    `git update-ref --no-deref -d`, so never through a symref, the server deletes
    `refs/remotes/<y>/<branch>` of every other configured remote `y` whose `url` or
    `pushurl` may name the same repository as `remote_url`, and every symbolic ref under
    `refs/remotes/` that `git for-each-ref` lists. That includes a remote's `HEAD`
    (`refs/remotes/origin/HEAD` after a clone), which `git remote set-head <remote> <branch>`
    puts back. A remote name that starts with `-` or `+`, or that is itself `refs/<x>` or
    `HEAD`, is swept like any other, because git accepts it and the delete argument always
    starts with `refs/remotes/`. The matching remotes' refs are deleted by name, so a
    dangling symref there goes too, although `git for-each-ref` does not list a symref whose
    target is missing. This match is looser than the bound-url check on purpose: host case,
    a default port, userinfo, a query, a fragment, path case, trailing slashes and a `.git`
    suffix are ignored, because deleting one tracking ref too many only costs a refetch. More
    than 16 matching remotes, more than 64 symbolic refs under `refs/remotes/`, a ref listing
    cut by the output cap, a matching remote name that is not valid UTF-8, or a ref listing
    that is not valid UTF-8 answer 422 with field `remote_url` before anything is deleted.
    So a second remote with the pushed
    url and a symref planted under its own `refs/remotes/<y>/` can no longer make a git 2.56
    push move another local branch. Two limits stay. An uncredentialed push or pull with
    `remote_url` lists no config and runs no sweep. A process still running in the sandbox
    can plant a symref again between the sweep and the remote call (the live-process class,
    B13).
  - **`credential.allowed_host` names the one host the credential may be used for.** The
    field is optional (round 116, B87). It is `host` or `host:port`, ASCII only, at most 255
    characters, with no scheme, userinfo, path or whitespace (422 on the field otherwise).
    When it is set, the clone `url`, or the push or pull `remote_url`, must name that host
    and port, or the call answers 422 `VALIDATION_ERROR` located at
    `credential.allowed_host`, before anything runs in the sandbox. Host names compare
    without regard to case, and the url scheme's default port is left out on both sides, so
    `git.example.com:443` equals `git.example.com` for an https url and
    `git.example.com:8443` does not. A url whose host the server cannot read plainly (not
    ASCII, a backslash or a second `@` in the authority, an `@` after a `?` or `#` before
    the first `/`, an scp-like `user@host:path`) never matches. The url git is given ends
    its userinfo at the first `/`, `?` or `#` as well, so it names the host the check read. The answer echoes neither the token nor the url. The check is for a caller
    that builds the url from untrusted input, for example from an agent's output, and takes
    the token from elsewhere. It compares the url in the request only. It does not stop code
    in the sandbox from reading the token during the call, as described above, and for a
    push or pull it adds a host check in front of the remote check, which already binds the
    call to `remote_url`. Without the field nothing changes.
  - **With `remote_url` the refs are explicit.** A push or pull that carries `remote_url`
    must also name `branch`, a plain branch name (422 with field `branch` otherwise, also
    for a refspec, a full ref or `HEAD`). The name is looked up under `refs/heads/` only,
    so a tag name fails with 409. A push sends `refs/heads/<branch>:refs/heads/<branch>`.
    After the helper is removed the server runs
    `git update-ref --no-deref refs/remotes/<remote>/<branch> refs/heads/<branch>`, so
    `git/status` counts against the pushed commit. A pull with a credential runs in two
    steps (round 115, B97b). Under the helper the server runs `git fetch` of
    `+refs/heads/<branch>:refs/remotes/<remote>/<branch>`, with the same pins, url and
    `--no-recurse-submodules` as the single `git pull` before it, which also writes
    `FETCH_HEAD`. After the helper is removed it merges `FETCH_HEAD` into the current
    branch, or rebases onto it, the way `git pull` decides: `branch.<current branch>.rebase`
    before `pull.rebase`, then `pull.ff`, and when neither a rebase key nor `pull.ff` is set,
    git's own refusal of a diverged history (409, `exit_code` 128, nothing merged). An
    unborn branch takes the fetched commit, whatever the config, as `git pull` does. That
    step runs with the hardening pins and no `GIT_ASKPASS`, and without a proxy, also on a
    sandbox with an `egress_allowlist`. So the merge or rebase, `filter.*` drivers (Git
    LFS included), merge drivers and anything else git runs in that step run with the
    helper already removed, and a private Git LFS endpoint answers the smudge with an
    error. A value of `pull.rebase`, `branch.<name>.rebase` or `pull.ff` that git does not
    accept answers 422, before the helper exists when git would refuse it whatever branch
    is checked out. A pull without a credential is still one `git pull`. The
    repository's `push.default` and the current branch's upstream no longer choose which
    branch such a call pushes or merges. Repository config cannot add to a push either:
    `push.followTags` is pinned to `false` and `push.pushOption` to empty (an empty value
    clears the configured list, checked on git 2.39), so a credentialed push sends no tag
    and no push option from the repository config (round 113, B119). Code in the sandbox
    can rewrite `refs/remotes/*` at any time, so the tracking ref serves `git/status` and
    is not a boundary. Before a pull fetches into it, the server deletes the tracking ref
    without following a symbolic ref (`git update-ref --no-deref -d`, in an exec with no
    helper), so a symbolic ref planted there before the call cannot make the fetch move
    another branch. The delete and the fetch are separate execs, so a process that is still
    running in the sandbox can plant the symbolic ref again between them (the live-process
    class, B13) (round 113, B120). If the fetch fails, the tracking ref is gone until the next
    successful pull or push. A remote given as a url has no tracking ref, and calls without `remote_url`
    still hand git the remote name and the branch as given.
  - **What the credentialed git call pins.** Every git exec of a credentialed clone, push
    or pull (and the remote lookup and config listing before a push or pull) runs as
    `env -u <name>... git -c <setting>...`. `env -u` removes `GIT_CONFIG`,
    `GIT_CONFIG_COUNT`, `GIT_CONFIG_PARAMETERS`, `GIT_EXEC_PATH`, `GIT_TEMPLATE_DIR`,
    `GIT_ALLOW_PROTOCOL`, `GIT_SSL_NO_VERIFY` and `GIT_TRACE_REDACT`, and also the names that
    choose which repository git works on: `GIT_DIR`, `GIT_WORK_TREE`, `GIT_COMMON_DIR`,
    `GIT_OBJECT_DIRECTORY`, `GIT_ALTERNATE_OBJECT_DIRECTORIES`, `GIT_INDEX_FILE`,
    `GIT_NAMESPACE`, `GIT_CEILING_DIRECTORIES` and `GIT_DISCOVERY_ACROSS_FILESYSTEM`. It
    does so whether the image or the create request set them. So config passed through the
    environment is neither checked nor used, the check and the call read the config of the
    repository named by `path` and not of one the environment points at, and git uses its
    own helpers. The global and system config are replaced by `/dev/null`. The `-c` settings,
    which win over the repository config, turn off the credential helpers, file hooks (the hooks
    path is `/dev/null`, under which no file can exist), fsmonitor, every proxy except the
    sandbox's own egress proxy (an empty `http.proxy` also makes git ignore `https_proxy` and the
    other proxy variables, and on a sandbox with an `egress_allowlist` this pin is left out, see
    below),
    `core.alternateRefsCommand`, commit, tag and push signing, `push.followTags` and
    `push.pushOption`, merge signature checks,
    automatic gc and maintenance, and the use of a bundle uri that the server advertises
    (`transfer.bundleURI=false`, which does not cover `fetch.bundleURI` from the repository
    config, so that key is refused above). They set every gpg program to `/dev/null`, so no `gpg`
    runs, also not one planted on `PATH` when a signed tag is merged. They force TLS
    verification and allow only the https transport (and http when the url is http).
    `GIT_EDITOR` and `GIT_SEQUENCE_EDITOR` are set to `:`, git's no-op editor, so a pull
    with `pull.rebase=interactive` opens no editor. A credentialed clone passes
    `--template=` and so copies no template config or hooks into the new repository, and
    it reads no repository config. Every credentialed exec pins `credential.useHttpPath=true`,
    so git prints the repository path in its password prompt, and the helper answers only
    git's exact password prompt for that host and path, with the credential's username or
    no username. A url or promisor remote at another path of the same host, a bundle uri
    included, therefore gets no answer, and neither does a remote that redirects to another
    path (git prompts with the path it was redirected to). A host that redirects a url
    without `.git` to the url with `.git` (GitLab does) is such a case: give `remote_url`
    the url with the suffix. The helper also answers the Git LFS endpoint of the bound
    repository, `<path>/info/lfs` (and `<path>.git/info/lfs` when the bound path has no
    `.git` suffix), because git-lfs asked for the credential of that endpoint during the
    smudge step of a pull (round 113). Since round 115 that step runs after the helper is
    removed, so a pull no longer reaches this answer. It is the same repository, so nothing
    else is answered. For a clone it also answers
    for the username written in the clone url. A url rewrite, proxy, TLS or transport
    setting, a bundle uri, or a command-running key listed here (config-based hooks
    included), written into the repository, submodule or template config before the call
    therefore cannot send the token to another host, through another proxy, to another path
    on the bound host through a bundle fetch, or to a program git starts. A `filter.*` driver is the
    exception, see the next item. `GIT_` names are not reserved at
    sandbox create. The credentialed calls clear the `GIT_` names listed above instead,
    which also covers an image's `ENV`. Every exec of the call (the helper install and
    removal, the remote lookup, the config listing and the git call) also fixes the names
    that pick and load programs: `PATH` is set to `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`
    (Docker's default), and `LD_PRELOAD`, `LD_LIBRARY_PATH` and `LD_AUDIT` are set empty.
    A `PATH` or loader name from the image `ENV` or the create env therefore no longer
    chooses the `sh`, `env`, `git`, `mkdir`, `cat` or `rm` that these execs run, or loads
    code into them, also for a sandbox that does not run as root. These calls need `env`
    (coreutils or busybox) and `git` in one of those directories. An image that has git
    only elsewhere (for example under `/opt/conda/bin` or in a Nix profile) answers a
    credentialed call with 409 `CONFLICT` and `error.details.reason` `git_missing`. The
    remote lookup that `remote_url` adds to a call without a credential uses the same fixed
    `PATH`, and every other call without a credential still uses the image `PATH`.
  - **What the binding does not cover.** Code that runs during the call can change the
    repository config after the check, read the helper or replace `git`, as described
    above. The same holds for files git uses on its own, which a root sandbox can
    rewrite: the `git` binary, the programs in its exec path (for example
    `git-remote-https`) and the system CA bundle. Filter settings (`filter.*`) are not
    refused or pinned, because repositories that use Git LFS set them. A
    `filter.<name>.smudge`, `.clean` or `.process` command in the repository config,
    applied through any attributes source (`.gitattributes`, `.git/info/attributes`, a
    file named by `core.attributesFile`, `attr.tree` or `GIT_ATTR_SOURCE`), therefore runs
    during a pull (merge, rebase or checkout) as the sandbox user. Since round 115 (B97b) a
    credentialed pull is two steps: the fetch runs under the helper, and the merge or rebase
    runs after the helper is removed. So `filter.*` commands, the Git LFS smudge included,
    run without the credential, and an LFS object behind an endpoint that needs the token
    fails the pull with git's error (409). A diverged history with none of
    `branch.<current>.rebase`, `pull.rebase` or `pull.ff` set answers 409 with `exit_code`
    128 after the fetch has run, as `git pull` does. Before round 115 the filter had the
    helper in reach, and config and an attributes file written before the call were enough
    to send the token to any host the sandbox reaches. The red-team case for it
    (`filter_smudge`) passes since then (round 116, B69, in
    `tests/test_toolbox_git_redteam_r110.py`). A process that keeps running in the sandbox
    during the fetch can still reach the helper, as described above. A clone runs no
    filter, since it
    reads no config. Environment names that are not cleared still apply: `GIT_SSL_CAINFO`
    and `GIT_SSL_CAPATH`. `PATH`, `LD_PRELOAD`, `LD_LIBRARY_PATH` and `LD_AUDIT` from the
    image `ENV` or the create env no longer apply, see the previous item, but a root sandbox
    can still write a program into a directory of the fixed `PATH`, as it can rewrite the
    `git` binary. The glibc names that load code or files from a place the sandbox picks,
    `GCONV_PATH`, `LOCPATH`, `NLSPATH`, `LD_DEBUG_OUTPUT` and `LD_BIND_NOW` are cleared (`env -u`)
    on every credentialed exec; other glibc names are left alone. Proxy variables from the image or the create env do not apply. On a
    sandbox without an `egress_allowlist`, and on one created with an empty list (blocked), the
    empty `http.proxy` pin turns off every proxy for a credentialed call, also one set in the
    environment. On a sandbox with an `egress_allowlist`, whose only way out is its egress proxy,
    the call leaves that pin out and sets `http_proxy`, `https_proxy`, `HTTP_PROXY`,
    `HTTPS_PROXY`, `no_proxy` and `NO_PROXY` to the values the server stored for the sandbox at
    create or reset, so a credentialed clone, push or pull goes through that proxy and the
    allowlist applies to it. The repository config cannot name another proxy for a push or pull
    (the `http` section is refused) and a clone reads none. The proxy accepts only `CONNECT`, so
    a credentialed call to an `http://` remote fails there with 405. Elsewhere a credentialed
    clone, push or pull to an `http://` url on a host that is not loopback still runs in this
    release and the api logs one warning line (action and host, never the token), unless the
    body sets `allow_insecure_http`. A later release refuses it (round 114, B74 phase 1). A git
    url that carries a password in its userinfo (`https://user:secret@host/r.git`, in `url`,
    `remote` or `remote_url`) answers 422 naming the field and never echoes the password, and
    `credential.username` and `credential.token` are capped at 256 and 8192 characters (round
    114, B74 and B90). The proxy credential in
    those variables is the one the sandbox's code already sees. A partial clone's promisor
    remote (`remote.<x>.promisor`, `extensions.partialclone`) at another path on the bound
    host gets no token for a lazy fetch, since the helper answers only the prompt for the
    bound path (round 113, B98, checked on git 2.39 with a real lazy fetch). The lazy fetch
    then fails to authenticate, and the pull fails if it needed the object.
  - **A snapshot taken during the operation can contain the token.** The helper lives in
    `/tmp/.sandfort-git/`, which is part of the sandbox root filesystem, and a snapshot
    commit (`POST /v1/snapshots/from-sandbox`) pauses the container but copies that
    filesystem as it is. A snapshot committed while a credentialed clone, push or pull is
    running (up to 600 seconds) holds the helper file with the token in it. So does every
    sandbox created from that snapshot and the archive of its export, for as long as the
    snapshot exists. The server does not block this: the commit runs as a background job
    that can run in another process than the git call (for example a `worker` role
    process), so the git call cannot see it. The same holds when removing the helper
    failed. After a successful operation the git call then answers an error and a helper
    may be left behind: 502 `DRIVER_ERROR` for a plain driver failure, and 409, 404 or 504
    when the driver error is a conflict, a missing object or a timeout. After a failed
    operation the failed removal is only written to the server log and the call keeps its
    own error, so the answer does not say that a helper may remain. Do not create a
    snapshot of a sandbox while a credentialed git call on it is running. Wait until the
    call has returned. Treat a snapshot taken during such a call, or after such a call
    that returned any error, as holding the token, delete it, and revoke the token.
  - **Mitigation.** Send only short-lived tokens scoped to the one repository and the
    least permission the operation needs (read-only for clone and pull). Revoke or let
    them expire right after the call. Do not send a credential to a sandbox that runs code
    you would not give that token to. Uncredentialed push and pull by remote name are
    unchanged.
- **Volumes and snapshots.** Their contents are whatever sandbox code wrote. Treat them as
  untrusted data.
- **No encryption at rest beyond the host's.** Sandfort encrypts one thing at rest: webhook
  signing secrets, when `SANDFORT_WEBHOOK_SECRET_KEY` is set (see "Webhook secrets" in
  section 4, `src/sandfort/webhooks/secret_box.py`). Sandbox filesystems, snapshots, volumes,
  command logs and the database are stored the way the host's disk and database store them.
  Use an encrypted disk or volume on the host if you need encryption at rest.

### Preview content

A preview serves whatever the sandbox code answers, so its content is tenant-controlled and
untrusted.

- **Separate origins, same site.** Each preview has its own host,
  `<port>-<sandbox-id>.<preview domain>` (`preview_host` in `src/sandfort/proxy/routing.py`),
  so the browser gives it its own origin, storage and script scope. All previews are still
  same-site with each other and with the other hosts under the same registrable domain,
  unless the preview domain has its own Public Suffix List entry. The hosted beta's preview
  domain has none yet.
- **Cookies reach other previews.** Script in a preview page can set a cookie for the parent
  domain with `document.cookie`, and the browser then sends it to every other preview under
  that domain. The proxy removes `Domain` only from the `Set-Cookie` headers the sandbox
  sends (`strip_cookie_domain` in `src/sandfort/proxy/tokens.py`), which does not stop script
  in the page, and it forwards every cookie except its own token cookie to the app
  (`_request_headers` in `src/sandfort/proxy/app.py`). So one tenant can plant a cookie that
  another tenant's preview app receives. The token cookie is safe from this, because its
  `__Host-` prefix makes browsers refuse a parent-domain cookie of that name. Do not base a
  decision that matters on a cookie value a preview app receives.
- **No CSP or framing headers on app answers.** The proxy adds no `Content-Security-Policy`,
  `X-Frame-Options` or `frame-ancestors` to what the app returns. Only the pages the proxy
  serves itself carry a `Content-Security-Policy` with `frame-ancestors 'none'`: the web
  terminal page (`src/sandfort/proxy/terminal.py`) and the preview handoff page at
  `/__sandfort/preview` (`src/sandfort/proxy/handoff.py`). A default policy would break dev
  servers and a default deny would break embedding, so neither ships. Protection against
  clickjacking is the app's job: set `frame-ancestors` or `X-Frame-Options` in the app itself.
- **Preview tokens and shared caches.** A private sandbox's preview needs a token bound to its
  org, sandbox and port. The proxy reads it from the `Sandfort-Preview-Token` header, the
  `sandfort_preview_token` query parameter or the `__Host-` cookie, in that order, checks only
  the first one present and forwards none of them to the app. A request that only the cookie
  authorizes is refused when its `Sec-Fetch-Site` is neither `same-origin` nor `none`, or when
  its `Origin` is not exactly one serialized origin whose scheme, host and port equal the served
  preview origin (`fetch_metadata_consistent` in `src/sandfort/proxy/tokens.py`,
  `src/sandfort/proxy/origins.py`). The proxy also strips look-alikes of the token that never
  authenticate (another case, a `;` separator, a header named `Sandfort_Preview_Token`, the
  parameter inside a forwarded header) before forwarding. A forwarded header that holds
  Go-escaped JSON (`\u0026` for `&`) or a doubly encoded URL (`%253F`, `%2526`, `%253B`) is
  stripped too, while base64 or a third round of percent encoding keeps such a look-alike.
  `browser_url` keeps the token in the URL fragment of `/__sandfort/preview`, so it is in no
  request line, but the link as shared and the browser history can still hold it. Every
  proxied answer of a private sandbox carries a `Cache-Control` that starts with `private` and
  keeps the app's other directives minus `public`, `s-maxage` and `proxy-revalidate`, a `Vary`
  that names `Cookie` and `Sandfort-Preview-Token`, and no header a CDN reads instead of
  `Cache-Control` (`CDN-Cache-Control` and any other name ending in `-cache-control`,
  `Surrogate-Control`, `Edge-Control`), so
  a shared cache that follows these headers does not hand it to a request without the token
  (`src/sandfort/proxy/caching.py`). The viewer's browser may still cache it. An answer to a URL
  that names the token parameter, or a look-alike of it, gets `Cache-Control: no-store` and
  loses the same CDN headers.
- **Sandbox apps do not steer the edge or the upstream connection.** Every `X-Accel-*` header
  from the app is dropped on every preview answer, so sandbox code cannot ask an nginx edge for
  an internal redirect or a cache lifetime. Only `X-Accel-Buffering: no` is relayed, for
  server-sent events. A request target that is not a path starting with `/` answers 400 before
  any connection, and the upstream URL is built from its parts and checked to name the sandbox
  endpoint, so a target such as `@evil.example/x` cannot pick another host. Paths with `.` or
  `..` segments and paths under `/__sandfort/` other than the handoff path answer 400, so the
  handoff POST body never reaches the app (`src/sandfort/proxy/paths.py`).
- **Accepted limits of the preview handoff.** A service worker that the app registers on its
  preview host can read the handoff's fragment token and POST body, because the proxy forwards
  service worker scripts. The token only opens that same sandbox and port, which the app's code
  already runs in, so the proxy does not block service workers, which dev servers use. A sandbox
  app's `Set-Cookie` header cannot plant, overwrite or clear the viewer's `__Host-` preview
  cookie, because the proxy drops it. Script on the preview host can still set a cookie of that
  name for a viewer who has none, which at most logs the viewer out of that preview. The proxy's
  own cookie is `HttpOnly`, so script cannot overwrite or clear it.

## 4. Control plane

**API keys.** A key has the form `sf_<env>_<prefix8>_<secret43>`, with the secret drawn from
`secrets.token_urlsafe(32)`. The plaintext is returned once. The database stores the lookup
prefix and `v1$<salt>$<HMAC-SHA256(pepper, salt || key)>` with a random salt per key, and
verification is constant-time (`src/sandfort/auth/api_keys.py`). The pepper comes from
`SANDFORT_API_KEY_PEPPER` and is empty by default, so it must be set.

**Scopes and roles.** Each key carries scopes and each route requires scopes; a missing
scope is a 403. Human members have the role `admin`, `developer` or `viewer`, and each role
maps to a set of scopes. Repository methods take `org_id` as a required argument, so
queries are scoped to one organization.

**Key rotation and cascade.** A key records the key that minted it (`created_by`). Revoking a
key (`DELETE /v1/api-keys/{id}`) revokes only that key by default. Its live descendants
(children, grandchildren, and so on) stay valid unless the request sets `cascade=true`, in the
JSON body or the query string. The response always lists those descendants under `dependants`
and carries a `cascade` flag: with `cascade=true` they were just revoked, otherwise they are
still alive. Rotate by minting the new key with an admin key that is not the old key (for
example the key from your one-time link), then revoking the old one without cascade; the new
key survives. A replacement minted by the old key dies if anyone later runs
`revoke --cascade` on the old id, because the cascade also runs for a key that is already
revoked, to clean up its remaining children. If you revoke a key because it leaked, use
`cascade=true`, or every key it minted keeps working. A child key also may not expire later
than the key that minted it (see the next paragraph). Source:
`src/sandfort/services/api_key_admin.py`.

**Child expiry bound.** A key minted by a key that has an `expires_at` must set its own
`expires_at`, and it may not be later than the creator's. Otherwise the create is refused with
422 and `details.max_expires_at` names the bound. A child key therefore never outlives a
creator that expires.

**SSO.** `POST /v1/auth/sso/exchange` verifies an OIDC identity token and returns a signed
session token (`sfs_...`, HMAC-SHA-256 under `SANDFORT_SESSION_SECRET`, at least 32
characters). Its lifetime is configurable between 60 seconds and 24 hours. Verification
accepts RS256 only and checks signature, issuer, audience, expiry, `email_verified`, and a
header type of `JWT`. The key set URL must be `https` (plain `http` only for localhost).
SSO is bound to one organization (`SANDFORT_OIDC_ORG_ID`), and the user must already be a
member.

**SCIM.** Off by default (`SANDFORT_SCIM_ENABLED`). A SCIM token (`sf_scim_...`) belongs to
one organization, is hashed like an API key, is shown once, works only on `/scim/v2`, and
has a `max_role` ceiling: it cannot create or promote a member above that role. An
organization may hold at most 5 active tokens. Tokens do not expire; rotate by minting a
new one and revoking the old one. Removing a member through SCIM does not revoke API keys
that person created earlier.

**Webhook secrets.** A webhook signing secret (`whsec_...`) is shown once and stored encrypted
with a Fernet key (`SANDFORT_WEBHOOK_SECRET_KEY`). Production (`SANDFORT_ENVIRONMENT=prod`)
refuses to start without the key. Outside prod an empty key stores new secrets in plaintext.
Details are in
[the governance page](https://docs.sandfort.dev/governance.html), section "Webhooks". The
repository's security policy, with the reporting
channel and the supported versions, is `SECURITY.md` at the repository root.

**Limits to plan around:**

- **No built-in TLS.** The server runs uvicorn without TLS options (`deploy/Dockerfile`,
  `src/sandfort/main.py`), and the Kubernetes Service is `ClusterIP`. API keys, session
  tokens and sandbox data travel in clear text unless you terminate TLS in front of the API.
- **`/metrics` is open by default.** An optional bearer token (`SANDFORT_METRICS_TOKEN`)
  guards it when set; the runbook says to keep it cluster-internal either way, because the
  token travels in clear text without TLS in front.
- **The node-to-node hop is not encrypted.** With cross-node routing, a request for a
  sandbox on another node is forwarded over plain HTTP. The hop carries a route token
  (HMAC-SHA-256 under `SANDFORT_ROUTING_SECRET`, valid 30 seconds, no principal) that proves
  the sender is a platform node, and the owning node still authenticates the forwarded API
  key. The API key, file contents and command output cross the internal network
  unencrypted, so a private network or an encrypted overlay between nodes is a requirement.
- **No fine-grained revocation for sessions.** Session tokens are stateless and valid
  until they expire; the runbook documents that a removed member's token stops working
  because the membership check fails.
- **No SCIM groups, no per-tenant SSO.** See [operations].
- **Failed authentication is not limited by default.** A well-formed but wrong key costs one
  key lookup by prefix and one HMAC before the 401 (two of each on a toolbox route). Nothing
  counts those failures unless `SANDFORT_AUTH_FAILURE_LIMIT_PER_MINUTE` is set
  (`src/sandfort/api/middleware/auth_failure_limit.py`). The limit counts per client address,
  so behind a proxy it needs `SANDFORT_FORWARDED_ALLOW_IPS` set to that proxy, or one client
  locks out every client behind the same proxy. A caller whose peer address uvicorn trusts for
  `X-Forwarded-For` (every peer under `*`) can set its own forwarded address and is not held
  by it. An IPv6 client counts as its /64 (an IPv6 address that carries an IPv4 address as that
  IPv4 address, an address in the local-use prefix `64:ff9b:1::/48` as itself), so a caller
  rotating addresses inside one /64 shares one count, while a caller with many /64 prefixes or
  many IPv4 addresses gets a fresh count on each. A block refuses every request that carries an
  `Authorization` header from the key, a valid key included, so any host in the same /64 (an
  instance in one cloud subnet, a pod on one node) can keep the others refused without holding
  a credential: leave the limit off, or put it at the edge, when clients share a /64. The counts
  are per api process. Requests already in flight when an address reaches the limit still run.
  Keys carry 256 random bits, so the limit is about load on the key lookup path, not about
  guessing a key.

### Registry pulls

**What names a registry.** Three request fields name an image and so a registry: `snapshot` on
sandbox create, `image` on `POST /v1/snapshots` (the pull is synchronous), and `base_image` on
image builds. dockerd pulls from the host network namespace.

**Allowlist.** `SANDFORT_ALLOWED_REGISTRIES` is a comma separated list of `host[:port]`. The
single entry `*` accepts any registry and may not be combined with another entry. A `prod`
start refuses an empty list (a preflight finding, and `doctor` reports FAIL in `prod`). Outside
`prod` the doctor reports WARN for an empty list and WARN for `*`.

**IP-literal and loopback hosts.** With an empty list or `*`, a registry named by an IP literal
or a loopback name gets the same 422, with the same text, as an unlisted registry. This covers
IPv4 in dotted, short, integer and hex forms whose last label is numeric (`10.0.0.5`, `127.1`,
`2130706433`, `0x7f.1`), bracketed IPv6 (`[::1]`, `[fe80::1]`), `localhost`, `*.localhost`,
`ip6-localhost`, `ip6-loopback`, and the RHEL-family `/etc/hosts` aliases
`localhost.localdomain`, `localhost4`, `localhost6`, `localhost4.localdomain4` and
`localhost6.localdomain6`. Listing the host by name in the allowlist allows it. A bracketed
IPv6 registry cannot be listed (the entry fails the host pattern and the server does not
start), so it cannot be allowed: give it a DNS name.
Source: `src/sandfort/services/image_policy.py`.

**Stored snapshot images.** A create by snapshot id (or by a snapshot name, which resolves to
the id) checks the image the snapshot row stores against the current list, with the same
rules and the same 422. Local `sandfort-snapshot:` images written by commits and builds are
exempt. `sandfort-server` with role `all` or `api` logs one warning at start with the count of
ready snapshot rows whose stored image the current rules refuse, IP-literal and loopback hosts
included under `*` or an empty list. The line carries no org, snapshot id or image text, and
the check never refuses the start. Source: `src/sandfort/services/sandbox_snapshot_resolution.py`,
`src/sandfort/stored_image_refs_check.py`.

**Host guard.** `deploy/dockerd-egress-guard.sh` is sourced by `deploy/host-setup.sh` and adds
the chain `SANDFORT-DOCKERD-OUT` (IPv4 and IPv6) on `OUTPUT`. It matches the cgroups listed in
`SF_DOCKERD_GUARD_CGROUPS`, by default `system.slice/docker.service
system.slice/containerd.service`, and rejects new TCP connections to `127.0.0.0/8`,
`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`, `::1/128`,
`fc00::/7`, `fe80::/10` and `::ffff:0:0/96`, and to any address of the host itself. Exempt are
TCP port 53, the default bridge, `br-+` and the CIDRs in `SF_DOCKERD_GUARD_ALLOW`. The sandbox
and allowlist bridges (`sf-br0`, `sf-br1`) get no exemption. `SF_DOCKERD_GUARD=0` turns it off.
It needs cgroup v2 and the iptables cgroup match. Like every `host-setup.sh` rule, it holds only
on hosts where the script ran. It must run again after a reboot and after every docker or
containerd restart, because the cgroup match does not follow a recreated cgroup and the guard
then matches nothing, without a message.

**Register limit.** 10 failed image pulls by one key within 600 s on `POST /v1/snapshots` give
429 `RATE_LIMITED` with `Retry-After`. The counts live in the memory of each api process.
`SANDFORT_RATE_LIMIT_ENABLED=false` turns the limit off.

**Limits.**

- A DNS name that resolves to a loopback or private address is not refused by the API: no
  lookup is made. Only the host guard or the allowlist stops it.
- dockerd resolves registry hosts through `/etc/hosts` on the host. A name there that the API
  does not know, such as the host's own hostname (Debian maps it to `127.0.1.1`), is not
  refused by the API. Only the host guard or the allowlist stops it.
- The error codes `image_not_found`, `registry_unreachable`, `registry_tls_error` and
  `image_access_denied` still differ, and so does the latency of a pull. A tenant can still
  learn whether a host is reachable and the HTTP status class of paths on allowed registries.
- Pulls for sandbox create and image builds run in jobs, and the register limit does not count
  them.
- Registry redirects that dockerd follows are bounded only by the host guard.

### Egress traffic summary reports

This is in release `0.1.0b98` (tag `v0.1.0-beta.98`, backlog B5, round 120). It is off until an
operator sets it up, and no file under `deploy/` sets the variables that turn it on. The egress
proxy reports per-sandbox decision counts to
`POST /internal/egress/v1/reports`, and a closer turns them into `sandbox.egress_summary` audit
rows (`docs/governance.md`, Egress traffic summaries, and `docs/operations.md`). The route is off
until `SANDFORT_EGRESS_REPORT_ROUTE_ENABLED` is set and needs `SANDFORT_EGRESS_SECRET`. The
rows are counts. They are a lower bound of what the proxy decided, not a record of every request.

Who can do what to the report path:

- **Code in a sandbox** (A) picks target names and rates. A decision is counted for a sandbox
  only after its egress credential verified. A can try to hide denied attempts by making the
  proxy lose counts, and what the proxy discards shows as `lost` or, when it cannot be
  attributed to a sandbox, as incomplete rows. A cannot stop the report loop, because counting
  never waits on the network. Tally eviction needs more than 65536 active sandboxes on one node.
  A sandbox whose allowlist names the public api host reaches the route as an unauthenticated
  caller (E below). A can also leave a connection with an unfinished request open when the
  proxy stops. That connection is cancelled in the first wait of the stop and the proxy then
  sends no `final` report. The stop looks unclean, so the stop window is marked incomplete for
  every sandbox of that proxy, in every organization, and so is the first window of every proxy
  process first seen in the next 24 hours, on any node (there is no node binding). It marks rows
  and never hides or changes a count.
- **The network between proxy and api, without the secret** (B) can drop, delay, replay inside
  the MAC window and inject unsigned answers. Only a MAC-verified answer body changes the
  proxy's state, whatever the status code says, so B can delay reports. A delay that ends in a
  closed window ends as `carried` counts in an incomplete row. A shorter delay (up to about 61
  seconds) can move a body's counts across a window edge with no mark. B cannot move a reported
  loss out of its window. A request header is accepted once per api process, and a replay to
  the same process gets an unsigned 401. A copy that reaches another api replica inside the
  freshness window is accepted there once and is classified as a resend or a lower sequence
  number, so it counts nothing. Replicas whose clocks differ by more than a few seconds can turn
  a late replay into a conflict that marks rows incomplete. B can hold a
  body read place for 10 seconds per header it observes, and with the headers of 16 proxies in 10
  seconds fill the read places of one api process, so honest reports get an unsigned 503 and
  resend. B can drop every report of a freshly started proxy. Nothing of that process is then
  acknowledged, the api has no record of it, and nothing is marked.
- **A holder of `SANDFORT_EGRESS_SECRET`** (C) can already mint egress tokens for any sandbox. On
  this path C can also:
  - add counts and `lost` to the row of any sandbox with an allowlist, in any organization, if
    the sandbox exists or was deleted in the last 24 hours, and set `carried_from` up to 7 days
    back;
  - mark the rows of any proxy process incomplete;
  - turn another proxy's counts into `lost` by using its instance id, which makes a conflict. That
    proxy then reports the decisions as `lost` under a new instance. Rows of other sandboxes it
    reported can stay complete;
  - move one body of another proxy by at most 65 seconds across a window edge, by sending the
    same content first;
  - keep the 16 body read places and the 4 apply places of an api process full, so honest
    reports get an unsigned 503 and their rows end up carried or incomplete;
  - set `final` on another proxy's instance, so the silence and successor rules no longer see
    it;
  - forge signed answers on the path. A forged ack makes a proxy drop bodies with no mark
    anywhere, so only missing rows remain. A forged ack plus a filler body under the victim's
    sequence number leaves rows that are complete with lower counts;
  - create reporter records without limit until they age out after 7 days, and cause up to 1024
    sandbox lookups and bucket writes per body with no rate limit, which slows the closer and
    the database and fills log lines.

  C cannot erase a stored loss before its rows are written and cannot put text into a row.
  Every stored count saturates at 2^53 - 1.
- **Another organization on the same deployment** (D) cannot read your rows or counts. D can see
  incompleteness that another tenant caused: one proxy process serves every organization on its
  node, so its losses mark the rows of every sandbox it reported. From `complete` and
  `carried_from` D can also learn when a proxy process somewhere in the deployment restarted or
  lost data.
- **A caller without the secret** (E) gets one header parse and one HMAC, then an unsigned 401.
  The request header carries the SHA-256 of the body and the MAC covers it, so no body byte is
  read, no place is taken and no database is touched before the MAC verified. The report path is
  exempt from the text guard's body read for that reason. The api's access log lets one line a
  minute through for a refusal of the report route (an unsigned 401, 408, 413 or 503, or a 405
  for a method other than POST) and puts the number of held back lines on the next line that
  passes as `suppressed`, and the HTTP metrics still count every request. A second sampler
  does the same for a refusal (401, 405, 408, 413 or 503) on `/internal/egress/v1/policies`
  and `/internal/egress/v2/policies` and for the 307 that a path under `/internal/egress/`
  with a trailing slash draws. Those refusals and those 307s share one line a minute, so the
  line that passes can carry a `suppressed` count of the other kind, and the HTTP metrics are
  the per-route source. A policy refusal writes no log line of its own. Every other route and
  every other 307 still write one line per request. A held back count is written only with the
  next such line. The ingress controller's
  own access log, where it is on, is not bounded by that, so refused requests can still grow it.
- **Any peer that can reach the proxy port** needs no credential for one thing: a connection
  left with an unfinished request when the proxy stops is cancelled in the first wait of the
  stop, and the proxy then sends no `final` report. That stop looks unclean, so the stop window
  is marked incomplete for every sandbox of that proxy, in every organization, and so is the
  first window of every proxy process first seen in the next 24 hours, on any node. It marks
  rows and never hides or changes a count.

There is no node binding. One shared secret protects the path, and no node identity is on the
wire. The hop has no confidentiality: the report names sandbox ids and counts and goes over the
policy URL, so use a private network or TLS between proxy and api, as for the policy route. The
route must not be reachable from outside:

- The shipped `sandfort-api` Ingress answers 404 for `/internal/` with the same `server-snippet`
  that hides `/metrics` (`deploy/k8s/ingress.yaml`). The snippet needs snippet annotations to be
  allowed on the ingress-nginx controller, and recent releases turn them off by default. It was
  not verified whether a controller that forbids them rejects the Ingress or drops the
  annotation, so where they are off, block `/internal/` another way. The rule is on the api
  Ingress only, because on the preview Ingress it would hide a sandbox app's own `/internal/`
  paths.
- In the Kubernetes kit the api pod runs with `hostNetwork` (`deploy/k8s/api.yaml`), so node port
  8000 bypasses the Ingress and serves `/internal/` to the node network, and to a sandbox on a
  host without the `host-setup.sh` input guard. Firewall node port 8000. Behind it only the
  routes' own MACs protect the path.
- A sandbox allowlist that names the public api host reaches the route as E. With the shipped
  Ingress rule that gets 404.

What the summary does not do: it has no data about node-level refusals, never holds host names,
addresses, ports or credentials, and does not prove that nothing was lost. A report for a sandbox
that was deleted is taken for 24 hours after the deletion and then ignored.

## 5. Audit and tamper evidence

The audit log is chained per organization. Each row stores `prev_hash` and
`hash = HMAC-SHA256(key, prev_hash + canonical(row))`, where `key` is
`SANDFORT_AUDIT_CHAIN_KEY` (at least 32 bytes) and the canonical form covers the fixed
fields of the row (`src/sandfort/services/audit_chain.py`). With no key set the hash is plain
`sha256` over the same input; `prod` refuses to start in that state unless
`SANDFORT_UNKEYED_AUDIT_CHAIN_ACKNOWLEDGED=true` accepts the unkeyed chain explicitly. Audit rows are written in the
same transaction as the change they describe. The rule is one event per mutating call, with
named exceptions. A test walks every mutating route the app registers and fails when one has
neither an audited case nor a reasoned exemption (`tests/test_audit_route_coverage_r96.py`).
A call refused after a valid key usually writes a `request.denied` row instead. A create or
start refused for host capacity writes `sandbox.create_refused` or `sandbox.start_refused`, and a
create refused by the key's `max_sandboxes` cap writes `sandbox.create_refused` with `reason`
`key_cap`. Repeats are merged to one row per action, API key and reason per 60 seconds, the
suppressed ones counted in `refusals_coalesced`. Some refusals leave no row: a body that is not
valid JSON, a `RATE_LIMITED` 429, and a missing, malformed or unknown key (see the governance
page). A call that fails after it was accepted adds a failure row (`sandbox.failed`,
`sandbox.reset_failed`). Read (`GET`) calls write no rows, except the few that read sandbox
content and the reads of the audit log (`audit.exported` for each export, `audit.read` at most
once per key and route per hour for a list, a verify or a listing of the issue reports of a
sandbox, see the governance page). Details are redacted: no request bodies, and `stdin`,
`command`, `args`, `cmd`, `code` and `token` keep a digest keyed with a key derived from
`SANDFORT_AUDIT_CHAIN_KEY` and the organization, plus the byte length, or the byte length alone
without that key (limits on the governance page). `stdin`, and the `args` of a code run for an
organization in `SANDFORT_EXEC_TRANSCRIPT_ORG_IDS`, are keyed since round 119 (B192), the other
keys since round 122 (B199), under a separate key bound to the field's place in the details, so
a label named like one of these keys never gives the digest of an exec input. Rows written
before keep their unsalted `redacted-sha256:` digest
and are not rewritten, so a guessable value in such a row can still be confirmed by hashing a
guess. Credentials are dropped. A row also stores the
client `ip` and `user_agent`; both are
stored unhashed and are not part of the hash, so they are readable by anyone with `audit:read`.
The full list of actions and the exceptions are on
[the governance page](https://docs.sandfort.dev/governance.html), section Audit.

Two admin commands work on the chain:

```sh
python -m sandfort.admin_cli audit-verify   # re-computes every chain; exit 3 if any row fails
python -m sandfort.admin_cli audit-export   # ndjson with hash fields; --org-id, --output
python -m sandfort.admin_cli audit-verify --head export.ndjson   # also check signed heads
```

`audit-verify` reports a hash mismatch, a broken link or a missing hash, and exits 3 when
there is any finding, so it can run from cron or CI.

Keyed chain. With `SANDFORT_AUDIT_CHAIN_KEY` set, a database writer without the key cannot
recompute the hashes of a rewritten history, so `audit-verify` fails on it. Rows written
before the key was set stay unkeyed. `SANDFORT_AUDIT_CHAIN_ACCEPT_UNKEYED` (default `true`)
lets verify accept and count them, but only before the first keyed row: an unkeyed row after
a keyed one is a finding, and so is a chain whose newest row is unkeyed while the key is
set, whatever the flag says. To migrate: set the key and restart, make one audited write per
org, run `audit-verify` and check it exits 0, then set the flag to `false`. Details are in
[the governance page](https://docs.sandfort.dev/governance.html), section Audit. Hashes read
from the database are compared as bytes in
constant time.

Signed head. With the key set, `audit-export` ends each org's rows with one trailer line of
type `audit_head` (newest row id, its hash, an HMAC over them, and on newer servers the content
binding `row_count`, `first_row_id` and `export_sha256`). Consumers of the export
must skip that line. `audit-verify --head <file>` checks the signature and that the live
chain still reaches the head row, which catches deleting the newest rows.

Ed25519 signature. With `SANDFORT_AUDIT_SIGNING_KEY` set as well, the head also carries `alg`,
`public_key`, `signed_at` (UTC, to the second) and `signature`. The HMAC needs the secret chain
key; the signature needs only the public key, so an auditor with no secret can check it.
`GET /v1/status` (no key needed) publishes `audit_public_key` and `audit_key_fingerprint`
(first 16 hex of sha256 over the raw public key), both `null` unless heads are signed. Pin the
fingerprint out of band, from the release notes or the operator's own channel, not from the
server that is being checked; the `public_key` inside a trailer is not a trust anchor.

`sandfort audit verify-head <file>` checks an export against that key. With a content-bound
head it proves that the signature verifies, that the file is exactly the rows the server signed
(SHA-256, row count and first row), that the last row is the row the head names with the head's
hash, and that each row's `prev_hash` is the hash of the row before it. An edited row then fails
as `content_mismatch` and a removed row as `count_mismatch`. It does not prove that the
database was unchanged before the export, because the server signs the rows it holds at export
time, and an older genuine export still verifies (compare `signed_at`). A legacy head, from an
older server, signs only the last row: it does not prove the rows before it, so a row edited
without touching its hashes passes. Row hashes are keyed, so a client cannot recompute them.
Only the
server-side check (`sandfort audit verify`, `audit-verify`, `GET /v1/audit-events/verify`)
proves the full chain. Details: governance page, section Audit.

The log is tamper-evident, not a guarantee against edits. The key lives outside the database, so
someone with only write access to the audit table cannot forge a consistent history. Someone who
holds the key as well, or any writer while the key is unset (plain SHA-256), can edit rows and
recompute the hashes, and `audit-verify` would then pass. Verification starts from the first row's
stored `prev_hash`, so pruning a prefix by retention is not flagged. To get stronger evidence,
export regularly and keep the exports somewhere the database operators cannot write.

## 6. Operational hardening checklist

Walk this list before a pilot.

- [ ] Run sandboxes on dedicated nodes. The Docker socket gives control of the node.
- [ ] Put a private network or an encrypted overlay between nodes if you use cross-node
      routing, and do not expose `SANDFORT_NODE_INTERNAL_URL` ports to clients.
- [ ] Terminate TLS in front of the API. The server does not.
- [ ] Pin the edge transport policy in the controller instead of relying on its defaults (TLS
      versions with `ssl-protocols`, the HSTS keys, the http to https redirect). See the
      subsection Edge transport policy in `docs/operations.md` for the ConfigMap keys and the
      `curl` and `openssl` probe to run after every controller upgrade and before each release.
- [ ] Keep `/metrics` reachable only from inside the cluster (and set
      `SANDFORT_METRICS_TOKEN` if it must cross a boundary).
- [ ] Use a Docker storage setup that supports disk quotas (`overlay2` on XFS with
      `pquota`) and verify a create succeeds in `prod`.
- [ ] Run `deploy/host-setup.sh` on every sandbox node after the Docker daemon starts, on
      every boot and after every docker or containerd restart (the registry pull guard does
      not follow a restarted daemon), then set `SANDFORT_EGRESS_ACKNOWLEDGED=true`. Set `SF_EGRESS_PROXY` if you
      use egress allowlists.
- [ ] Decide which isolation tiers to offer and the default: map tiers to runtimes with
      `SANDFORT_ISOLATION_RUNTIMES` (for example `container=runc,gvisor=runsc,microvm=kata`)
      and pick `SANDFORT_DEFAULT_ISOLATION`. Without a map, the only tier runs on
      `SANDFORT_CONTAINER_RUNTIME` (empty is the daemon default). Also decide on the seccomp
      profile (`SANDFORT_SECCOMP_PROFILE_PATH`): the Kubernetes kit sets it, the compose file
      does not, and `runsc` does not enforce it. No runtime map or profile is set by the
      server defaults.
- [ ] Set `SANDFORT_API_KEY_PEPPER`, `SANDFORT_SESSION_SECRET` and the other secrets from a
      secret manager. Never use defaults.
- [ ] Back up the database (`pg_dump`, per the runbook) and store the pepper with it.
- [ ] Keep the pepper stable. Changing it invalidates every API key and every SCIM token.
- [ ] Run `audit-verify` on a schedule and keep `audit-export` files off the database host.

## 7. Reporting a vulnerability

Sandfort is in a design-partner phase. If you suspect a vulnerability, report it privately
to the maintainer and do not open a public issue. `SECURITY.md` at the repository root
states the scope and the supported versions (the latest `v0.1.0-beta.N` tag). Send the report
by email to `office@sandfort.dev`, the public contact address, with "Security" in the subject
and no details in any public place. If you are a design partner, you can use the security or
support contact in your agreement instead. Once the repository is public, GitHub private
vulnerability reporting is an additional channel. There is no published key for
encrypted reports. Sandfort has no certifications: no SOC 2 report, no ISO 27001
certificate and no third-party penetration test.

[isolation-tiers]: https://docs.sandfort.dev/isolation-tiers.html
[operations]: https://docs.sandfort.dev/operations.html
